//! Offline comparison of register dependencies, memory address expressions,
//! memory widths and nominal stack adjustments from the iced fixture text.
use super::*;
use Access::*;
use Register as R;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Default)]
pub(super) struct Audit {
    sizes: BTreeMap<String, u16>,
    compared: usize,
    direct: usize,
    registers: usize,
    addresses: usize,
    evaluated: usize,
    stack: usize,
    stack_direct: usize,
    partial: usize,
    partial_direct: usize,
    uncertain: [usize; 6],
    possible: [usize; 3],
    nonempty: [usize; 2],
    repeat_queries: [usize; 3],
    state_transfers: usize,
    reasons: BTreeMap<&'static str, usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct AddressKey {
    segment: u16,
    base: u16,
    index: u16,
    scale: u8,
    disp: i64,
    bits: u8,
    vsib: u8,
    width: u16,
    access: u8,
}

#[derive(Default, Debug, Clone, PartialEq, Eq)]
struct Dependencies {
    regs: BTreeSet<(u16, char)>,
    mem: BTreeSet<AddressKey>,
    stack: Option<i64>,
}

fn register(name: &str, mode: u32) -> R {
    let name = match name {
        "xsp" => match mode {
            16 => "sp",
            32 => "esp",
            _ => "rsp",
        },
        "xbp" => match mode {
            16 => "bp",
            32 => "ebp",
            _ => "rbp",
        },
        _ => name,
    };
    for (first, bank) in [
        (1, "al cl dl bl spl bpl sil dil"),
        (33, "ax cx dx bx sp bp si di"),
        (65, "eax ecx edx ebx esp ebp esi edi"),
        (97, "rax rcx rdx rbx rsp rbp rsi rdi"),
        (129, "ah ch dh bh"),
        (253, "es cs ss ds fs gs"),
    ] {
        if let Some(pos) = bank.split_ascii_whitespace().position(|v| v == name) {
            return R::from_id(first + pos as u16).unwrap();
        }
    }
    let num = name
        .find(|c: char| c.is_ascii_digit())
        .unwrap_or_else(|| panic!("{name}"));
    let (kind, rest) = name.split_at(num);
    let idx = rest.trim_end_matches(['l', 'w', 'd']).parse().unwrap();
    let sys = if mode == 64 { 64 } else { 32 };
    match kind {
        "r" => R::gpr(
            idx,
            match rest.as_bytes().last() {
                Some(b'l') => 8,
                Some(b'w') => 16,
                Some(b'd') => 32,
                _ => 64,
            },
        ),
        "xmm" => R::xmm(idx),
        "ymm" => R::ymm(idx),
        "zmm" | "vmm" => R::zmm(idx),
        "st" => R::st(idx),
        "mm" => R::mm(idx),
        "k" => R::opmask(idx),
        "tmm" => R::tmm(idx),
        "cr" => R::cr(idx, sys),
        "dr" => R::dr(idx, sys),
        "tr" => R::tr(idx),
        "bnd" => R::bnd(idx),
        _ => panic!("{name}"),
    }
    .unwrap()
}

fn direction(key: &str) -> Option<Access> {
    Some(match key {
        "r" => Read,
        "w" => Write,
        "rw" => ReadWrite,
        "cr" => ConditionalRead,
        "cw" => ConditionalWrite,
        "rcw" => ReadConditionalWrite,
        _ => return None,
    })
}

// Keep the raw exact count independent. For known differences, transform
// only the particular component that the two models represent differently.
fn difference(
    i: &Instruction<'_>,
    s: UsageSummary,
    want: &Dependencies,
    got: &Dependencies,
) -> &'static str {
    let mut adjusted = want.clone();
    let reason = match i.mnemonic {
        "leave" | "pop" if want.stack.is_some() => {
            assert_ne!(s.unknown & UNKNOWN_STACK, 0);
            // The fixture uses zero for LEAVE and the nominal slot size
            // for POP. The final stack pointer itself is data-dependent.
            assert_eq!(want.mem.len(), 1);
            let slot = want.mem.first().unwrap();
            assert_eq!(slot.access, Read as u8);
            assert_eq!(slot.segment, R::SS.id());
            assert_eq!(slot.disp, 0);
            if i.mnemonic == "leave" {
                assert_eq!(slot.base, register("xbp", i.profile.mode).id());
                assert_eq!(want.stack, Some(0));
            } else {
                assert_eq!(slot.base, register("xsp", i.profile.mode).id());
                assert!(matches!(i.operands(), [Operand::Reg(37 | 69 | 101)]));
                assert_eq!(want.stack, Some(i64::from(slot.width / 8)));
            }
            adjusted.stack = None;
            "dynamic SP"
        }
        "call" | "jmp" if far_offset_bits(i).is_some() => {
            // A far call saves CS. A far jump only replaces it. The fixture
            // lacks both dependencies. Keep its explicit pointer and stack.
            if i.mnemonic == "call" {
                assert!(adjusted.regs.insert((R::CS.id(), 'r')));
            } else if i.profile.mode != 64 {
                assert_ne!(s.unknown & UNKNOWN_STACK, 0);
            }
            assert!(adjusted.regs.insert((R::CS.id(), 'w')));
            "far target selector"
        }
        "retf" | "iret" | "iretd" | "iretq" => {
            assert!(adjusted.regs.insert((R::CS.id(), 'w')));
            if i.mnemonic == "iretd" && i.profile.mode == 64 {
                // iced lists both ESP (loaded) and RSP (popped). The register
                // set here already collapses the extending write to RSP.
                assert!(adjusted.regs.remove(&(R::ESP.id(), 'w')));
                "IRETD stack and CS"
            } else {
                "return selector"
            }
        }
        "vpaddsetcd" | "vpsubsetbd" | "vpsubrsetbd" if i.modifiers & MASK == 0 => {
            let Operand::Reg(k) = i.operands[1] else {
                unreachable!()
            };
            assert!(adjusted.regs.remove(&(k, 'r')));
            "KNC carry"
        }
        "insertq" => {
            let Operand::Reg(r) = i.operands[0] else {
                unreachable!()
            };
            assert!(adjusted.regs.insert((r, 'r')));
            "retained INSERTQ bits"
        }
        "fxsave" | "fxsave64" | "fxrstor" | "fxrstor64" => {
            let dir = if i.mnemonic.starts_with("fxsave") {
                'r'
            } else {
                'w'
            };
            for id in (133..=148).chain(237..=252) {
                adjusted.regs.insert((id, dir));
            }
            "FX state"
        }
        "xsave" | "xsave64" | "xsaveopt" | "xsaveopt64" | "xsavec" | "xsavec64" | "xsaves"
        | "xsaves64" | "xrstor" | "xrstor64" | "xrstors" | "xrstors64" => {
            assert_eq!(i.profile.mode, 64);
            assert_eq!(
                s.unknown,
                UNKNOWN_REGISTERS | UNKNOWN_CONDITION | UNKNOWN_WIDTH
            );
            // iced stops at the selection mask and address. The fixture
            // profile also admits R16-31, ZMM0-31, k0-7, ST, MM and TMM.
            let dir = if i.mnemonic.starts_with("xrstor") {
                'W'
            } else {
                'R'
            };
            for id in (113..=128).chain(197..=252).chain(261..=268) {
                assert!(adjusted.regs.insert((id, dir)));
            }
            "XSAVE state"
        }
        "undoc" if knc_form(i).is_some() => {
            assert_ne!(s.unknown & UNKNOWN_REGISTERS, 0);
            let mask = ((i.modifiers & MASK) >> 16) as u8;
            assert_ne!(mask, 0);
            assert!(adjusted.regs.remove(&(R::opmask(mask).unwrap().id(), 'r')));
            "KNC undocumented"
        }
        "vmlaunch" | "vmresume" => {
            assert!(want.regs.is_empty());
            assert!(matches!(i.bytes, [0x0f, 0x01, 0xc2 | 0xc3]));
            let sp = if i.profile.mode == 64 { R::RSP } else { R::ESP };
            for r in [sp, R::ES, R::CS, R::SS, R::DS, R::FS, R::GS] {
                assert!(adjusted.regs.insert((r.id(), 'W')));
            }
            "VM entry state"
        }
        "vmrun" => {
            assert!(matches!(
                i.bytes,
                [0x0f, 0x01, 0xd8] | [0x67, 0x0f, 0x01, 0xd8]
            ));
            let a = if i.bytes[0] == 0x67 {
                if i.profile.mode == 32 { R::AX } else { R::EAX }
            } else {
                R::gpr(0, i.profile.mode as u16).unwrap()
            };
            assert_eq!(want.regs, BTreeSet::from([(a.id(), 'r')]));
            let bits = if i.profile.mode == 64 { 64 } else { 32 };
            for r in [
                R::gpr(0, bits).unwrap(),
                R::gpr(4, bits).unwrap(),
                R::ES,
                R::CS,
                R::SS,
                R::DS,
            ] {
                adjusted.regs.insert((r.id(), 'r'));
                assert!(adjusted.regs.insert((r.id(), 'W')));
            }
            "VMRUN host and guest state"
        }
        "xabort" => {
            assert_eq!(i.bytes, [0xc6, 0xf8, 0x5a]);
            assert_eq!(i.profile.mode, 64);
            assert!(want.regs.is_empty());
            assert_eq!(s.stack_delta, None);
            assert_eq!(
                s.unknown,
                UNKNOWN_REGISTERS | UNKNOWN_CONDITION | UNKNOWN_STACK
            );
            assert!(adjusted.regs.insert((R::RAX.id(), 'W')));
            "XABORT status"
        }
        "rsm" => {
            assert_eq!(i.bytes, [0x0f, 0xaa]);
            assert_eq!(i.profile.mode, 64);
            assert!(want.regs.is_empty());
            assert_eq!(s.stack_delta, None);
            assert_eq!(
                s.unknown,
                UNKNOWN_REGISTERS | UNKNOWN_MEMORY | UNKNOWN_STACK
            );
            for j in 0..16 {
                assert!(adjusted.regs.insert((R::gpr(j, 64).unwrap().id(), 'w')));
            }
            for seg in [R::ES, R::CS, R::SS, R::DS, R::FS, R::GS] {
                assert!(adjusted.regs.insert((seg.id(), 'w')));
            }
            "RSM saved state"
        }
        "syscall" | "sysenter" => {
            for segment in [R::CS, R::SS] {
                assert!(adjusted.regs.insert((segment.id(), 'w')));
            }
            "entry selectors"
        }
        "skinit" => {
            assert_ne!(s.unknown & UNKNOWN_REGISTERS, 0);
            let cr0 = R::cr(0, if i.profile.mode == 64 { 64 } else { 32 })
                .unwrap()
                .id();
            assert!(adjusted.regs.contains(&(cr0, 'w')));
            assert!(adjusted.regs.insert((cr0, 'r')));
            "SKINIT retains CR0 bits"
        }
        "shld" | "shrd" if zero_count(i) => {
            // OPEN PRODUCT BUG pin, as in check_info.rs: Varcha drops the
            // destination write of a masked zero count.
            if let Operand::Mem(_) = i.operands[0] {
                adjusted.mem = want
                    .mem
                    .iter()
                    .map(|m| {
                        assert_eq!(m.access, ReadWrite as u8);
                        AddressKey {
                            access: Read as u8,
                            ..*m
                        }
                    })
                    .collect();
            } else {
                let writes: Vec<_> = want.regs.iter().filter(|r| r.1 == 'w').copied().collect();
                assert_eq!(writes.len(), 1);
                assert!(adjusted.regs.remove(&writes[0]));
            }
            "OPEN BUG zero-count double shift"
        }
        _ if padlock_info(i).is_some() => {
            assert_ne!(s.unknown & UNKNOWN_CONDITION, 0);
            assert_ne!(s.unknown & UNKNOWN_MEMORY, 0);
            adjusted.vendor(i)
        }
        _ if string_info(i).is_some() => {
            let info = string_info(i).unwrap();
            assert_ne!(info.repeat, Repeat::Once);
            adjusted.mem = want
                .mem
                .iter()
                .map(|m| {
                    assert_eq!(m.width, 0);
                    AddressKey {
                        width: info.element_bits.into(),
                        ..*m
                    }
                })
                .collect();
            if info.repeat == Repeat::UnspecifiedF2 {
                let counter = R::gpr(1, info.address_bits.into()).unwrap();
                let write = if i.profile.mode == 64 && counter == R::ECX {
                    R::RCX
                } else {
                    counter
                };
                assert!(adjusted.regs.remove(&(counter.id(), 'r')));
                assert!(adjusted.regs.remove(&(write.id(), 'W')));
                assert_ne!(s.unknown & UNKNOWN_CONDITION, 0);
                "unspecified F2"
            } else {
                "REP element width"
            }
        }
        _ => {
            assert!(
                i.modifiers & MASK != 0
                    || i.mnemonic.contains("maskmov")
                    || i.mnemonic.contains("gather"),
                "{i:?}"
            );
            adjusted.mem = want
                .mem
                .iter()
                .map(|m| {
                    let access = match m.access {
                        1 => ConditionalRead,
                        2 => ConditionalWrite,
                        _ => panic!("{i:?} {m:?}"),
                    };
                    AddressKey {
                        access: access as u8,
                        ..*m
                    }
                })
                .collect();
            if i.mnemonic.contains("gather") && i.modifiers & MASK == 0 {
                // regs/vex-gather-dest in the iced effects client. SDM Vol. 2C
                // VGATHERDPS, VPGATHERDD and the other VEX gathers: elements
                // whose mask bit is clear keep their destination value.
                let Operand::Reg(d) = i.operands[0] else {
                    unreachable!()
                };
                assert!(adjusted.regs.remove(&(d, 'r')));
                assert!(adjusted.regs.insert((d, 'R')));
                "VEX gather destination"
            } else {
                "masked memory"
            }
        }
    };
    assert_eq!(&adjusted, got, "{reason} {i:?}");
    reason
}

impl Dependencies {
    // A second comparison at shared granularity. Preserve every register,
    // direction, address and ordinary width. REP has no fixed total size.
    // This does not participate in the direct comparison or exceptions.
    fn possible(&self, repeat: bool) -> Self {
        Self {
            stack: self.stack,
            regs: self
                .regs
                .iter()
                .map(|&(id, a)| (id, a.to_ascii_lowercase()))
                .collect(),
            mem: self
                .mem
                .iter()
                .map(|m| {
                    let access = match m.access {
                        x if x == ConditionalRead as u8 => Read as u8,
                        x if x == ConditionalWrite as u8 => Write as u8,
                        x if x == ReadConditionalWrite as u8 || x == ConditionalReadWrite as u8 => {
                            ReadWrite as u8
                        }
                        x => x,
                    };
                    AddressKey {
                        access,
                        width: if repeat { 0 } else { m.width },
                        ..*m
                    }
                })
                .collect(),
        }
    }

    // Keep comparisons of every unaffected field, even when the vendor
    // selector has a different operation in the older fixture. Derive
    // address width from mode and prefix independently of PadLockInfo.
    fn vendor(&mut self, i: &Instruction<'_>) -> &'static str {
        let mode = i.profile.mode;
        let bits = match (mode, i.modifiers & ADDR_OVERRIDE != 0) {
            (16, false) | (32, true) => 16,
            (64, false) => 64,
            _ => 32,
        };
        let gpr = |j| R::gpr(j, bits).unwrap().id();
        let result = |j| R::gpr(j, if mode == 64 { 64 } else { bits }).unwrap().id();
        let full = |j| R::gpr(j, if mode == 64 { 64 } else { 32 }).unwrap().id();
        let es = R::ES.id();
        let mem = |n, access| AddressKey {
            segment: es,
            base: gpr(n),
            index: 0,
            scale: 1,
            disp: 0,
            bits: bits as u8,
            vsib: 0,
            width: 0,
            access: access as u8,
        };
        match i.mnemonic {
            "montmul" if !i.available => {
                assert_ne!(bits, 32);
                let mut nominal = Self::default();
                if mode != 64 {
                    nominal.regs.insert((es, 'R'));
                }
                nominal.regs.extend([
                    (gpr(6), 'R'),
                    (R::EAX.id(), 'R'),
                    (full(1), 'r'),
                    (full(0), 'W'),
                    (full(1), 'W'),
                    (full(2), 'W'),
                ]);
                nominal.mem.insert(mem(6, ConditionalRead));
                assert_eq!(*self, nominal);
                *self = Self::default();
                "invalid MONTMUL"
            }
            "montmul" => {
                assert_eq!(bits, 32);
                for n in [0, 6] {
                    assert!(self.regs.remove(&(gpr(n), 'R')));
                    assert!(self.regs.insert((gpr(n), 'r')));
                }
                if mode != 64 {
                    assert!(self.regs.insert((es, 'r')));
                }
                assert!(self.mem.remove(&mem(6, ConditionalRead)));
                assert!(self.mem.insert(mem(6, Read)));
                assert!(self.mem.insert(mem(6, ConditionalWrite)));
                "Montgomery context"
            }
            "montmul2" | "xmodexp" => {
                assert_eq!(*self, Self::default());
                if mode != 64 {
                    self.regs.extend([(es, 'r'), (es, 'R')]);
                }
                for n in [0, 1, 2, 3, 6, 7] {
                    self.regs.insert((gpr(n), 'r'));
                }
                self.mem.extend([
                    mem(0, Read),
                    mem(2, Read),
                    mem(3, Read),
                    mem(6, ConditionalRead),
                    mem(6, Write),
                    mem(7, Write),
                ]);
                "new modular operations"
            }
            "sm3" => {
                assert!(self.regs.remove(&(gpr(0), 'r')));
                assert!(self.regs.insert((gpr(0), 'R')));
                "SM3 zero count"
            }
            "sm4" => {
                assert!(self.mem.insert(mem(2, ConditionalWrite)));
                "SM4 feedback"
            }
            "xstore" => {
                assert!(self.regs.insert((full(2), 'W')));
                if i.modifiers & HINT_F3 == 0 {
                    if mode != 64 {
                        assert!(self.regs.remove(&(es, 'r')));
                        assert!(self.regs.insert((es, 'R')));
                    }
                    assert!(self.regs.remove(&(result(7), 'w')));
                    assert!(self.regs.insert((result(7), 'W')));
                    assert!(self.mem.remove(&mem(7, Write)));
                    assert!(self.mem.insert(mem(7, ConditionalWrite)));
                }
                "XSTORE quality and readiness"
            }
            "xrng2" => {
                assert!(self.regs.remove(&(full(0), 'W')));
                assert!(self.regs.remove(&(R::EDX.id(), 'R')));
                assert!(self.regs.insert((gpr(0), 'R')));
                assert!(self.regs.insert((gpr(2), 'R')));
                assert!(self.regs.insert((result(2), 'W')));
                "XRNG2 controls"
            }
            "xcryptcbc" | "xcryptcfb" => {
                assert!(self.regs.insert((result(0), 'W')));
                "VIA feedback pointer"
            }
            _ => panic!("new vendor difference {i:?}"),
        }
    }

    fn reg(&mut self, access: Access, r: u16, write: u16) {
        let read = match access {
            Read | ReadWrite | ReadConditionalWrite => Some('r'),
            ConditionalRead | ConditionalReadWrite => Some('R'),
            _ => None,
        };
        let store = match access {
            Write | ReadWrite => Some('w'),
            ConditionalWrite | ReadConditionalWrite | ConditionalReadWrite => Some('W'),
            _ => None,
        };
        if let Some(kind) = read {
            self.regs.insert((r, kind));
        }
        if let Some(kind) = store {
            self.regs.insert((write, kind));
        }
    }

    fn actual(i: &Instruction<'_>) -> (Self, UsageSummary) {
        let (deps, summary) = Self::actual_count(i, None);
        assert_eq!(summary.effects, i.effects);
        (deps, summary)
    }

    fn actual_count(i: &Instruction<'_>, count: Option<u64>) -> (Self, UsageSummary) {
        let mut deps = Self::default();
        let visit = |item| match item {
            Usage::Register(v) => deps.reg(
                v.access,
                v.register.id(),
                v.zero_extends_to.unwrap_or(v.register).id(),
            ),
            Usage::Memory(v) if v.access != Address => {
                let m = v.memory;
                deps.mem.insert(AddressKey {
                    segment: v.segment.unwrap().id(),
                    base: m.base,
                    index: m.index,
                    scale: if m.index == 0 { 1 } else { m.scale },
                    disp: m.target.map_or(m.displacement, |x| x as i64),
                    bits: v.address_bits,
                    vsib: v.vsib_bits,
                    width: m.width,
                    access: v.access as u8,
                });
            }
            _ => {}
        };
        let summary = match count {
            None => usage(i, visit),
            Some(n) => usage_with_repeat(i, i.profile.mode, n, visit),
        }
        .unwrap_or_else(|e| panic!("{e:?} {i:?}"));
        deps.stack = summary.stack_delta;
        (deps, summary)
    }

    // The pinned REP rows use the mode's default address size. The
    // counter role and all active data directions come from the fixture.
    // SDM REP, REPE and REPNE test the count before the first iteration.
    fn repeat(
        &self,
        i: &Instruction<'_>,
        attrs: &str,
        loc: &str,
        ordinary: &Self,
        summary: UsageSummary,
    ) -> usize {
        let mode = i.profile.mode;
        let counter = field(attrs, "rcw=").map(|name| register(name, mode));
        let unspecified = i.bytes.contains(&0xf2) && field(attrs, "fw=").is_none();
        let kind = if counter.is_none() {
            0
        } else if unspecified {
            1
        } else {
            2
        };
        let mut active = self.possible(true);
        // iced gives REP a variable total width. Derive the element size
        // independently from the fixture's legacy opcode and prefix bytes.
        let width = if i.bytes.last().unwrap() & 1 == 0 {
            8
        } else if i.bytes.contains(&0x48) {
            64
        } else if (mode == 16) != i.bytes.contains(&0x66) {
            16
        } else {
            32
        };
        active.mem = active
            .mem
            .iter()
            .map(|m| AddressKey { width, ..*m })
            .collect();
        active.stack = Some(0);
        for count in [0, 1, 2, 1 << 16, 1 << 32, u64::MAX] {
            let (got, actual) = Self::actual_count(i, Some(count));
            if kind != 2 {
                assert_eq!(&got, ordinary, "{loc}");
                assert_eq!(actual, summary, "{loc}");
                continue;
            }
            let r = counter.unwrap();
            assert_eq!(r.bits() as u32, mode);
            assert_eq!((actual.unknown, actual.stack_delta), (0, Some(0)));
            if count & (u64::MAX >> (64 - r.bits())) == 0 {
                let mut skipped = Self {
                    stack: Some(0),
                    ..Default::default()
                };
                skipped.reg(Read, r.id(), r.id());
                assert_eq!(got, skipped, "{loc} {count}");
                assert_eq!(actual.effects, Effects::default(), "{loc}");
            } else {
                assert_eq!(got, active, "{loc} {count}");
                assert_eq!(actual.effects, i.effects, "{loc}");
            }
        }
        kind
    }
}

impl Audit {
    pub(super) fn new(root: &Path) -> Self {
        let sizes = fs::read_to_string(root.join("MemorySizeInfo.txt")).unwrap();
        let sizes = sizes
            .lines()
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
            .map(|s| {
                let mut fields = s.split(',').map(str::trim);
                let name = fields.next().unwrap();
                let bytes = fields.next().unwrap().parse::<u16>().unwrap();
                (name.to_owned(), bytes * 8)
            })
            .collect();
        Self {
            sizes,
            ..Self::default()
        }
    }

    fn memory(&self, value: &str, mode: u32, access: Access) -> AddressKey {
        let (expr, ty) = value.split_once(';').unwrap();
        let (seg, rest) = expr.split_once(':').unwrap();
        let mut a = AddressKey {
            segment: register(seg, mode).id(),
            base: 0,
            index: 0,
            scale: 1,
            disp: 0,
            bits: mode as u8,
            vsib: 0,
            width: self.sizes[ty],
            access: access as u8,
        };
        let mut parts = rest.split('|');
        for term in parts.next().unwrap().split('+') {
            if let Some(x) = term.strip_prefix("0x") {
                a.disp = u64::from_str_radix(x, 16).unwrap() as i64;
            } else if let Ok(n) = term.parse::<i64>() {
                a.disp = n;
            } else {
                let (reg, scale) = term.split_once('*').unwrap_or((term, "1"));
                let r = register(reg, mode);
                if a.base == 0 && !term.contains('*') {
                    a.base = r.id();
                    a.bits = r.bits() as u8;
                } else {
                    a.index = r.id();
                    a.scale = scale.parse().unwrap();
                }
            }
        }
        for suffix in parts {
            if let Some(v) = suffix.strip_prefix("vsib") {
                a.vsib = v.parse().unwrap();
            } else {
                a.bits = suffix.parse().unwrap();
            }
        }
        a
    }

    fn expected(&self, attrs: &str, mode: u32) -> Dependencies {
        let mut d = Dependencies::default();
        for word in attrs.split_ascii_whitespace() {
            let Some((key, value)) = word.split_once('=') else {
                continue;
            };
            if key == "stack" {
                d.stack = Some(value.parse().unwrap());
                continue;
            }
            if let Some(access) = direction(key) {
                for name in value.split(';') {
                    let (lo, hi) = name.split_once('-').unwrap_or((name, name));
                    for id in register(lo, mode).id()..=register(hi, mode).id() {
                        d.reg(access, id, id);
                    }
                }
            } else if let Some(a) = key.strip_suffix('m').and_then(direction) {
                d.mem.insert(self.memory(value, mode, a));
            }
        }
        d
    }
    pub(super) fn check(&mut self, i: &Instruction<'_>, attrs: &str, loc: &str, details: bool) {
        self.compared += 1;
        let want = self.expected(attrs, i.profile.mode);
        let (mut got, summary) = Dependencies::actual(i);
        if field(attrs, "fr=") == Some("d") {
            self.repeat_queries[want.repeat(i, attrs, loc, &got, summary)] += 1;
        }
        // Every reported expression, including address-only events, must
        // accept a complete set of values without a second instruction read.
        usage(i, |item| {
            let Usage::Memory(m) = item else { return };
            let mask = u64::MAX >> (64 - m.address_bits);
            let origin = m.memory.target.unwrap_or(m.memory.displacement as u64);
            let actual = m.virtual_address(0, |_, _, _| Some(0));
            assert_eq!(actual, Ok(origin & mask), "{loc} {m:?} {i:?}");
            self.evaluated += 1;
        })
        .unwrap();
        // The fixture uses 32-bit ESP as the POP destination base on a
        // 16-bit stack. Its nominal addresses are correct without a carry
        // out of SP. Both operand sizes must flag the possible wrap.
        if i.profile.mode == 16
            && matches!(
                i.bytes,
                [0x67, 0x8f, 0x44, 0x24, 0x10] | [0x66, 0x67, 0x8f, 0x44, 0x24, 0x10]
            )
        {
            assert_eq!(summary.unknown, UNKNOWN_MEMORY, "{loc}");
            assert_eq!(want, got, "{loc}");
        }
        // These are also ordinary FFI inputs. The mnemonic cache is optional.
        let mut bare = *i;
        bare.mnemonic = "";
        let (again, after) = Dependencies::actual(&bare);
        assert_eq!(got, again, "{loc}");
        assert_eq!(summary, after, "{loc}");
        if matches!(
            i.mnemonic,
            "vmlaunch"
                | "vmresume"
                | "vmrun"
                | "vmcall"
                | "vmmcall"
                | "vmgexit"
                | "seamcall"
                | "seamret"
                | "tdcall"
        ) {
            assert_eq!(summary.stack_delta, None, "{loc}");
            assert_eq!(
                summary.unknown,
                UNKNOWN_REGISTERS | UNKNOWN_MEMORY | UNKNOWN_STACK | UNKNOWN_CONDITION,
                "{loc}"
            );
            assert!(got.mem.is_empty(), "{loc}");
            self.state_transfers += 1;
        }
        if want.stack.is_none() {
            got.stack = None;
        }
        self.stack += usize::from(want.stack.is_some());
        self.stack_direct += usize::from(want.stack.is_some() && want.stack == got.stack);
        self.nonempty[0] += usize::from(!got.regs.is_empty() || !want.regs.is_empty());
        self.nonempty[1] += usize::from(!got.mem.is_empty() || !want.mem.is_empty());
        let repeat = string_info(i).is_some_and(|s| s.repeat != Repeat::Once);
        let a = want.possible(repeat);
        let b = got.possible(repeat);
        self.possible[0] += usize::from(a == b);
        self.possible[1] += usize::from(a.regs == b.regs);
        self.possible[2] += usize::from(a.mem == b.mem);
        self.partial += usize::from(summary.unknown != 0);
        self.partial_direct += usize::from(summary.unknown != 0 && want == got);
        for (n, total) in self.uncertain.iter_mut().enumerate() {
            *total += usize::from(summary.unknown & (1 << n) != 0);
        }
        if details && summary.unknown != 0 {
            println!(
                "PARTIAL {} {loc} ::: {} | {attrs}",
                i.mnemonic, summary.unknown
            );
        }
        self.registers += usize::from(want.regs == got.regs);
        self.addresses += usize::from(want.mem == got.mem);
        if want == got {
            self.direct += 1;
            return;
        }
        let reason = difference(i, summary, &want, &got);
        *self.reasons.entry(reason).or_default() += 1;
        if details {
            println!(
                "DIFF {} {loc} {reason} ::: {} | +{:?} -{:?} | +{:?} -{:?} | {:?} {:?}",
                i.mnemonic,
                summary.unknown,
                got.regs.difference(&want.regs).collect::<Vec<_>>(),
                want.regs.difference(&got.regs).collect::<Vec<_>>(),
                got.mem.difference(&want.mem).collect::<Vec<_>>(),
                want.mem.difference(&got.mem).collect::<Vec<_>>(),
                got.stack,
                want.stack
            );
        }
    }
    pub(super) fn finish(self) {
        assert_eq!(self.repeat_queries, [94, 48, 88]);
        assert_eq!(self.state_transfers, 20);
        assert_eq!(self.evaluated, 6152);
        println!("{} evaluated address events", self.evaluated);
        println!(
            "usage: {} compared, {} direct, {} registers, {} memory, {} stack rows, {} marked partial",
            self.compared, self.direct, self.registers, self.addresses, self.stack, self.partial
        );
        println!("{:?}", self.reasons);
        println!(
            "usage: {} direct stack, {} direct partial, by uncertainty bit {:?}, nonempty register and memory rows {:?}",
            self.stack_direct, self.partial_direct, self.uncertain, self.nonempty
        );
        println!(
            "usage possible directions: {} combined, {} registers, {} memory",
            self.possible[0], self.possible[1], self.possible[2]
        );
        assert_eq!(
            (self.stack_direct, self.partial, self.partial_direct),
            (325, 633, 367)
        );
        assert_eq!(self.uncertain, [354, 461, 123, 350, 294, 3]);
        assert_eq!(self.nonempty, [12100, 5365]);
        assert_eq!(self.possible, [12189, 12222, 12431]);
        assert_eq!(
            (
                self.compared,
                self.direct,
                self.registers,
                self.addresses,
                self.stack
            ),
            (12467, 11694, 12197, 11888, 337)
        );
        assert_eq!(
            self.reasons,
            BTreeMap::from([
                ("masked memory", 385),
                ("VEX gather destination", 16),
                ("OPEN BUG zero-count double shift", 24),
                ("REP element width", 88),
                ("unspecified F2", 48),
                ("dynamic SP", 12),
                ("far target selector", 16),
                ("return selector", 20),
                ("IRETD stack and CS", 1),
                ("KNC carry", 6),
                ("retained INSERTQ bits", 1),
                ("FX state", 4),
                ("XSAVE state", 12),
                ("KNC undocumented", 61),
                ("SKINIT retains CR0 bits", 3),
                ("VM entry state", 4),
                ("VMRUN host and guest state", 6),
                ("XABORT status", 1),
                ("RSM saved state", 1),
                ("entry selectors", 4),
                ("VIA feedback pointer", 12),
                ("Montgomery context", 3),
                ("new modular operations", 12),
                ("SM3 zero count", 6),
                ("SM4 feedback", 6),
                ("XRNG2 controls", 6),
                ("XSTORE quality and readiness", 12),
                ("invalid MONTMUL", 3)
            ])
        );
    }
}
