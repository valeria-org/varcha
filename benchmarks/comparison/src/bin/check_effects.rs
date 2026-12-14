//! Optional per-form comparison of Varcha's instruction effects with iced's
//! `InstructionInfoFactory`. Every form of the default profile in 16-, 32-
//! and 64-bit mode is built as a register and a memory representative,
//! encoded at address zero and decoded by both engines from the same bytes.
//! RFLAGS, registers, memory and stack use are normalized and compared, and
//! every difference is assigned to a reviewed class. The bytes are data and
//! are never executed.
//!
//! Normalization:
//! * Accesses are unioned per register and per memory location. A read is
//!   always or conditional, and so is a write.
//! * iced folds a write of a 32-bit GPR in 64-bit code into the 64-bit
//!   register and a write of XMM/YMM/ZMM under VEX, EVEX or XOP into the ZMM
//!   register (its `add_register`). Varcha reports the low register and
//!   `zero_extends_to`. The read part is compared at the reported register
//!   and the write part at `zero_extends_to`, which reproduces iced's fold.
//!   Partial writes without zero extension (AX, AL, legacy SSE) stay narrow
//!   on both sides.
//! * SP, ESP and RSP and memory based on them form the stack aspect, with
//!   iced's `stack_pointer_increment` against Varcha's `stack_delta`. All
//!   other registers, including SS, belong to the register aspect.
//! * Varcha `Address` events (LEA, inert NOPs) have no data transfer, like
//!   iced's `NoMemAccess`, and are excluded from memory.
//! * Displacements are masked to the address width. Without an index the
//!   scale is one. Widths are compared in bytes.
use iced::{
    CodeSize, Decoder, DecoderOptions as D, InstructionInfoFactory, OpAccess, Register as IR,
    RflagsBits as F,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use varcha::State;
use varcha::x86::{
    self, Access, Encoding, OpcodeMap, OperandShape, Register, UifAccess, Usage, X87Condition,
};

/// Read and write strength: 0 none, 1 conditional, 2 always.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct Rw {
    read: u8,
    write: u8,
}

impl Rw {
    const fn new(read: u8, write: u8) -> Self {
        Self { read, write }
    }
    fn union(self, o: Self) -> Self {
        Self::new(self.read.max(o.read), self.write.max(o.write))
    }
    fn text(self) -> String {
        if self == Self::default() {
            return "-".into();
        }
        let r = ["", "cr", "r"][usize::from(self.read)];
        let w = ["", "cw", "w"][usize::from(self.write)];
        format!("{r}{w}")
    }
}

fn iced_rw(a: OpAccess) -> Rw {
    match a {
        OpAccess::Read => Rw::new(2, 0),
        OpAccess::CondRead => Rw::new(1, 0),
        OpAccess::Write => Rw::new(0, 2),
        OpAccess::CondWrite => Rw::new(0, 1),
        OpAccess::ReadWrite => Rw::new(2, 2),
        OpAccess::ReadCondWrite => Rw::new(2, 1),
        _ => Rw::default(),
    }
}

fn varcha_rw(a: Access) -> Rw {
    match a {
        Access::Read => Rw::new(2, 0),
        Access::Write => Rw::new(0, 2),
        Access::ReadWrite => Rw::new(2, 2),
        Access::ConditionalRead => Rw::new(1, 0),
        Access::ConditionalWrite => Rw::new(0, 1),
        Access::ReadConditionalWrite => Rw::new(2, 1),
        Access::ConditionalReadWrite => Rw::new(1, 1),
        Access::Address => Rw::default(),
    }
}

/// iced's register names in lower case. `None` is empty.
fn iname(r: IR) -> String {
    if r == IR::None {
        String::new()
    } else {
        format!("{r:?}").to_ascii_lowercase()
    }
}

/// Varcha register IDs spelled like iced's names. Control and debug
/// registers lose their 32/64-bit ID distinction, which iced lacks.
fn vname(r: Register) -> String {
    const W: [&str; 8] = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"];
    const B: [&str; 8] = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"];
    let id = r.id();
    let k = usize::from(r.index());
    match id {
        1..=128 if k < 8 => match r.bits() {
            8 => B[k].into(),
            16 => W[k].into(),
            32 => format!("e{}", W[k]),
            _ => format!("r{}", W[k]),
        },
        1..=128 => {
            let suffix = match r.bits() {
                8 => "l",
                16 => "w",
                32 => "d",
                _ => "",
            };
            format!("r{k}{suffix}")
        }
        129..=132 => ["ah", "ch", "dh", "bh"][usize::from(id - 129)].into(),
        133..=228 => {
            let kind = match r.bits() {
                128 => 'x',
                256 => 'y',
                _ => 'z',
            };
            format!("{kind}mm{k}")
        }
        229..=236 => format!("k{k}"),
        237..=244 => format!("st{k}"),
        245..=252 => format!("mm{k}"),
        253..=260 => {
            ["es", "cs", "ss", "ds", "fs", "gs", "sreg6", "sreg7"][usize::from(id - 253)].into()
        }
        261..=268 => format!("tmm{k}"),
        _ if r.is_cr() => format!("cr{k}"),
        _ if r.is_dr() => format!("dr{k}"),
        _ if r.is_tr() => format!("tr{k}"),
        _ if r.is_bnd() => format!("bnd{k}"),
        _ if r == Register::BSR0 => "bsr0".into(),
        _ => format!("r#{id}"),
    }
}

fn stack_pointer(name: &str) -> bool {
    matches!(name, "sp" | "esp" | "rsp")
}

const FLAG_NAMES: [(u32, &str); 9] = [
    (x86::OF, "OF"),
    (x86::SF, "SF"),
    (x86::ZF, "ZF"),
    (x86::AF, "AF"),
    (x86::CF, "CF"),
    (x86::PF, "PF"),
    (x86::DF, "DF"),
    (x86::IF, "IF"),
    (x86::AC, "AC"),
];

/// iced RflagsBits in Varcha's EFLAGS positions. The remaining iced bits
/// (UIF and the x87 C0-C3) are returned separately.
fn rflags(bits: u32) -> (u32, u32) {
    let mut out = 0;
    let mut rest = bits;
    for (from, to) in [
        (F::OF, x86::OF),
        (F::SF, x86::SF),
        (F::ZF, x86::ZF),
        (F::AF, x86::AF),
        (F::CF, x86::CF),
        (F::PF, x86::PF),
        (F::DF, x86::DF),
        (F::IF, x86::IF),
        (F::AC, x86::AC),
    ] {
        if bits & from != 0 {
            out |= to;
            rest &= !from;
        }
    }
    (out, rest)
}

fn flag_names(bits: u32) -> String {
    FLAG_NAMES
        .iter()
        .filter(|(b, _)| bits & b != 0)
        .map(|(_, n)| *n)
        .collect::<Vec<_>>()
        .join(",")
}

/// iced C0-C3 in X87Condition positions.
fn x87_bits(bits: u32) -> u16 {
    let mut out = 0;
    for (from, to) in [
        (F::C0, X87Condition::C0),
        (F::C1, X87Condition::C1),
        (F::C2, X87Condition::C2),
        (F::C3, X87Condition::C3),
    ] {
        if bits & from != 0 {
            out |= to;
        }
    }
    out
}

fn x87_names(bits: u16) -> String {
    let names: Vec<&str> = [
        (X87Condition::C0, "C0"),
        (X87Condition::C1, "C1"),
        (X87Condition::C2, "C2"),
        (X87Condition::C3, "C3"),
    ]
    .iter()
    .filter(|(b, _)| bits & b != 0)
    .map(|(_, n)| *n)
    .collect();
    if names.is_empty() {
        "-".into()
    } else {
        names.join(",")
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct MemKey {
    base: String,
    index: String,
    scale: u8,
    disp: u64,
    bits: u8,
    segment: String,
    vsib: u8,
    width: u32,
}

impl MemKey {
    fn text(&self) -> String {
        let mut parts = Vec::new();
        if !self.base.is_empty() {
            parts.push(self.base.clone());
        }
        if !self.index.is_empty() {
            parts.push(format!("{}*{}", self.index, self.scale));
        }
        if self.disp != 0 || parts.is_empty() {
            parts.push(format!("{:#x}", self.disp));
        }
        let mut s = format!(
            "{}:[{}] a{} w{}",
            self.segment,
            parts.join("+"),
            self.bits,
            self.width
        );
        if self.vsib != 0 {
            write!(s, " vsib{}", self.vsib).unwrap();
        }
        s
    }
    fn address(&self) -> (&str, &str, u8, u64) {
        (&self.base, &self.index, self.scale, self.disp)
    }
}

fn mask(bits: u8) -> u64 {
    if bits == 0 || bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

/// The normalized effects reported by one engine.
#[derive(Default, Debug)]
struct Side {
    /// Read, written, cleared, set and undefined in EFLAGS positions.
    flags: [u32; 5],
    /// x87 C0-C3 as read, written, cleared, set and undefined.
    x87: [u16; 5],
    uif: u32,
    regs: BTreeMap<String, Rw>,
    mem: BTreeMap<MemKey, Rw>,
    stack_regs: BTreeMap<String, Rw>,
    stack_mem: BTreeMap<MemKey, Rw>,
    delta: Option<i64>,
    unknown: u32,
}

impl Side {
    fn reg(&mut self, name: String, rw: Rw) {
        if rw == Rw::default() {
            return;
        }
        let map = if stack_pointer(&name) {
            &mut self.stack_regs
        } else {
            &mut self.regs
        };
        let e = map.entry(name).or_default();
        *e = e.union(rw);
    }
    fn mem(&mut self, key: MemKey, rw: Rw) {
        let map = if stack_pointer(&key.base) {
            &mut self.stack_mem
        } else {
            &mut self.mem
        };
        let e = map.entry(key).or_default();
        *e = e.union(rw);
    }
    fn nonempty(&self) -> [bool; 4] {
        [
            self.flags.iter().any(|&f| f != 0),
            !self.regs.is_empty(),
            !self.mem.is_empty(),
            !self.stack_regs.is_empty() || !self.stack_mem.is_empty() || self.delta != Some(0),
        ]
    }
}

fn code_bits(c: CodeSize) -> u8 {
    match c {
        CodeSize::Code16 => 16,
        CodeSize::Code32 => 32,
        CodeSize::Code64 => 64,
        _ => 0,
    }
}

fn iced_side(r: &iced::Instruction, factory: &mut InstructionInfoFactory) -> Side {
    let mut s = Side::default();
    let masks = [
        r.rflags_read(),
        r.rflags_written(),
        r.rflags_cleared(),
        r.rflags_set(),
        r.rflags_undefined(),
    ];
    for (k, m) in masks.into_iter().enumerate() {
        let (mapped, rest) = rflags(m);
        s.flags[k] = mapped;
        s.x87[k] = x87_bits(rest);
        if rest & F::UIF != 0 {
            s.uif |= 1 << k;
        }
    }
    let info = factory.info(r);
    for u in info.used_registers() {
        s.reg(iname(u.register()), iced_rw(u.access()));
    }
    for m in info.used_memory() {
        let bits = code_bits(m.address_size());
        let index = iname(m.index());
        s.mem(
            MemKey {
                base: iname(m.base()),
                scale: if index.is_empty() { 1 } else { m.scale() as u8 },
                index,
                disp: m.displacement() & mask(bits),
                bits,
                segment: iname(m.segment()),
                vsib: (m.vsib_size() * 8) as u8,
                width: m.memory_size().size() as u32,
            },
            iced_rw(m.access()),
        );
    }
    s.delta = Some(i64::from(r.stack_pointer_increment()));
    s
}

#[derive(Default)]
struct Folds {
    gpr: usize,
    vector: usize,
    other: usize,
    address_registers: usize,
}

fn varcha_side(i: &varcha::Instruction<'_>, folds: &mut Folds) -> Result<Side, varcha::Error> {
    let mut s = Side::default();
    let e = x86::analyze(i, None);
    s.flags = [e.read, e.written, e.cleared, e.set, e.undefined];
    if let Some(c) = x86::x87_condition(i) {
        s.x87 = [c.read, c.written, c.cleared, 0, c.undefined];
    }
    match x86::fixed01_op(i).and_then(x86::Fixed01::uif) {
        Some(UifAccess::Read) => s.uif = 1,
        Some(UifAccess::Clear) => s.uif = 1 << 2,
        Some(UifAccess::Set) => s.uif = 1 << 3,
        None => {}
    }
    let mut regs = Vec::new();
    let mut mems = Vec::new();
    let summary = x86::usage(i, |u| match u {
        Usage::Register(v) => regs.push(v),
        Usage::Memory(m) => mems.push(m),
    })?;
    for v in regs {
        let rw = varcha_rw(v.access);
        if v.access == Access::Address {
            folds.address_registers += 1;
        }
        if rw.read != 0 {
            s.reg(vname(v.register), Rw::new(rw.read, 0));
        }
        if rw.write != 0 {
            let target = v.zero_extends_to.unwrap_or(v.register);
            if target != v.register {
                if target.bits() == 64 && v.register.bits() == 32 {
                    folds.gpr += 1;
                } else if target.bits() == 512 {
                    folds.vector += 1;
                } else {
                    folds.other += 1;
                }
            }
            s.reg(vname(target), Rw::new(0, rw.write));
        }
    }
    for m in mems {
        if m.access == Access::Address {
            continue;
        }
        let mm = m.memory;
        let bits = m.address_bits;
        let name = |id: u16| {
            if id == 0 {
                String::new()
            } else {
                Register::from_id(id).map(vname).unwrap_or_default()
            }
        };
        let index = name(mm.index);
        s.mem(
            MemKey {
                base: name(mm.base),
                scale: if index.is_empty() { 1 } else { mm.scale.max(1) },
                index,
                disp: mm.target.unwrap_or(mm.displacement as u64) & mask(bits),
                bits,
                segment: m.segment.map(vname).unwrap_or_default(),
                vsib: m.vsib_bits,
                width: u32::from(mm.width / 8),
            },
            varcha_rw(m.access),
        );
    }
    s.delta = summary.stack_delta;
    s.unknown = summary.unknown;
    Ok(s)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Aspect {
    Flags,
    Registers,
    Memory,
    Stack,
}

const ASPECT_LETTERS: [char; 4] = ['F', 'R', 'M', 'S'];

/// One elementary difference.
#[derive(Clone, Debug)]
enum Atom {
    /// Flag bits that have the same pair of descriptions. A description
    /// lists r (read), w (written), 0 (cleared), 1 (set), u (undefined).
    Flag {
        bits: u32,
        iced: String,
        varcha: String,
    },
    /// A register with its union access on each side.
    Reg {
        stack: bool,
        name: String,
        iced: Rw,
        varcha: Rw,
    },
    /// A memory location. Unmatched keys are paired by address expression.
    Mem {
        stack: bool,
        iced: Option<(MemKey, Rw)>,
        varcha: Option<(MemKey, Rw)>,
    },
    Delta {
        iced: Option<i64>,
        varcha: Option<i64>,
    },
}

impl Atom {
    fn aspect(&self) -> Aspect {
        match self {
            Self::Flag { .. } => Aspect::Flags,
            Self::Reg { stack: false, .. } => Aspect::Registers,
            Self::Mem { stack: false, .. } => Aspect::Memory,
            _ => Aspect::Stack,
        }
    }
    fn text(&self) -> String {
        match self {
            Self::Flag { bits, iced, varcha } => {
                format!("flags {}: iced={iced} varcha={varcha}", flag_names(*bits))
            }
            Self::Reg {
                name, iced, varcha, ..
            } => format!("reg {name}: iced={} varcha={}", iced.text(), varcha.text()),
            Self::Mem { iced, varcha, .. } => {
                let side = |s: &Option<(MemKey, Rw)>| {
                    s.as_ref().map_or("-".to_owned(), |(k, rw)| {
                        format!("{} {}", k.text(), rw.text())
                    })
                };
                format!("mem iced={} varcha={}", side(iced), side(varcha))
            }
            Self::Delta { iced, varcha } => format!(
                "stack delta: iced={} varcha={}",
                iced.map_or("-".into(), |d| d.to_string()),
                varcha.map_or("unknown".into(), |d| d.to_string())
            ),
        }
    }
}

fn flag_desc(s: &Side, bit: u32) -> String {
    let mut d = String::new();
    for (k, c) in [(0, 'r'), (1, 'w'), (2, '0'), (3, '1'), (4, 'u')] {
        if s.flags[k] & bit != 0 {
            d.push(c);
        }
    }
    if d.is_empty() {
        d.push('-');
    }
    d
}

fn reg_atoms(stack: bool, a: &BTreeMap<String, Rw>, b: &BTreeMap<String, Rw>, out: &mut Vec<Atom>) {
    let names: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    for name in names {
        let x = a.get(name).copied().unwrap_or_default();
        let y = b.get(name).copied().unwrap_or_default();
        if x != y {
            out.push(Atom::Reg {
                stack,
                name: name.clone(),
                iced: x,
                varcha: y,
            });
        }
    }
}

fn mem_atoms(stack: bool, a: &BTreeMap<MemKey, Rw>, b: &BTreeMap<MemKey, Rw>, out: &mut Vec<Atom>) {
    let mut left = Vec::new();
    let mut right: Vec<(MemKey, Rw)> = b
        .iter()
        .filter(|(k, _)| !a.contains_key(*k))
        .map(|(k, rw)| (k.clone(), *rw))
        .collect();
    for (k, rw) in a {
        match b.get(k) {
            Some(other) if other == rw => {}
            Some(other) => out.push(Atom::Mem {
                stack,
                iced: Some((k.clone(), *rw)),
                varcha: Some((k.clone(), *other)),
            }),
            None => left.push((k.clone(), *rw)),
        }
    }
    for l in left {
        let paired = right
            .iter()
            .position(|r| r.0.address() == l.0.address())
            .map(|p| right.remove(p));
        out.push(Atom::Mem {
            stack,
            iced: Some(l),
            varcha: paired,
        });
    }
    for r in right {
        out.push(Atom::Mem {
            stack,
            iced: None,
            varcha: Some(r),
        });
    }
}

fn atoms(a: &Side, b: &Side) -> Vec<Atom> {
    let mut out = Vec::new();
    let mut groups: BTreeMap<(String, String), u32> = BTreeMap::new();
    for (bit, _) in FLAG_NAMES {
        let (x, y) = (flag_desc(a, bit), flag_desc(b, bit));
        if x != y {
            *groups.entry((x, y)).or_default() |= bit;
        }
    }
    for ((iced, varcha), bits) in groups {
        out.push(Atom::Flag { bits, iced, varcha });
    }
    reg_atoms(false, &a.regs, &b.regs, &mut out);
    mem_atoms(false, &a.mem, &b.mem, &mut out);
    reg_atoms(true, &a.stack_regs, &b.stack_regs, &mut out);
    mem_atoms(true, &a.stack_mem, &b.stack_mem, &mut out);
    if a.delta != b.delta {
        out.push(Atom::Delta {
            iced: a.delta,
            varcha: b.delta,
        });
    }
    out
}

/// A reviewed difference class. `right` names the side believed correct.
struct ClassInfo {
    id: &'static str,
    title: &'static str,
    right: &'static str,
    basis: &'static str,
}

const CLASSES: &[ClassInfo] = &[
    ClassInfo {
        id: "flags/rotate-cl",
        title: "ROL/ROR/RCL/RCR by CL: iced OF undefined, Varcha OF written|undefined",
        right: "Varcha",
        basis: "SDM Vol. 2B RCL/RCR/ROL/ROR, Flags Affected: OF is defined for 1-bit rotates and undefined otherwise. With CL unknown the sound summary is the union; iced drops the defined count-1 result.",
    },
    ClassInfo {
        id: "flags/shift-cl",
        title: "SHL/SAL/SHR by CL: OF written|undefined; CF written|undefined at 8/16 bits",
        right: "Varcha",
        basis: "SDM Vol. 2B SAL/SAR/SHL/SHR: OF is affected only on 1-bit shifts (else undefined); for SHL/SHR CF is undefined when the count is >= the operand size, which a 5-bit masked count can reach for 8/16-bit operands.",
    },
    ClassInfo {
        id: "flags/sar-cl",
        title: "SAR by CL: iced OF undefined, Varcha OF cleared|undefined",
        right: "Varcha",
        basis: "SDM Vol. 2B SAL/SAR/SHL/SHR: for SAR the OF flag is cleared for all 1-bit shifts, undefined for other counts.",
    },
    ClassInfo {
        id: "flags/sar-one",
        title: "SAR by 1 (D0/D1 /7, C0/C1 /7 ib=1): iced OF written, Varcha OF cleared",
        right: "Varcha",
        basis: "SDM Vol. 2B SAL/SAR/SHL/SHR: 'For the SAR instruction, the OF flag is cleared for all 1-bit shifts.'",
    },
    ClassInfo {
        id: "flags/double-shift-cl",
        title: "SHLD/SHRD by CL: OF written|undefined; 16-bit SF,ZF,CF,PF written|undefined",
        right: "Varcha",
        basis: "SDM Vol. 2B SHLD/SHRD: OF is defined only for 1-bit shifts; if the count is greater than the operand size the result and flags are undefined (possible for 16-bit operands with counts 17-31).",
    },
    ClassInfo {
        id: "flags/syscall-legacy",
        title: "SYSCALL/SYSRET in 16/32-bit code: Varcha legacy-mode IF clear/set, iced long-mode R11/FMASK save and restore of all flags",
        right: "model choice (uncertain)",
        basis: "AMD APM Vol. 3 SYSCALL/SYSRET: legacy mode clears IF,RF,VM (SYSCALL) and sets IF (SYSRET); compatibility/long mode saves RFLAGS in R11 and masks with SFMASK. A 16/32-bit profile cannot tell legacy from compatibility mode; Varcha documents the legacy assumption (INSTRUCTION-INFO.md). Intel raises #UD outside 64-bit mode.",
    },
    ClassInfo {
        id: "regs/far-cs",
        title: "Far CALL/JMP, RETF, IRET/IRETD/IRETQ: Varcha writes CS (far CALL also reads it), iced omits CS",
        right: "Varcha",
        basis: "SDM Vol. 2A CALL (far: Push(CS); CS <- selector), JMP (far: CS <- selector), RET (far: CS <- Pop()), IRET (CS <- Pop()).",
    },
    ClassInfo {
        id: "regs/entry-selectors",
        title: "SYSCALL/SYSENTER: Varcha writes CS and SS, iced omits them (iced lists them on SYSRET/SYSEXIT)",
        right: "Varcha",
        basis: "SDM Vol. 2B SYSCALL (CS.Selector <- IA32_STAR[47:32] AND FFFCH; SS.Selector <- IA32_STAR[47:32]+8) and SYSENTER (CS.Selector <- IA32_SYSENTER_CS; SS.Selector <- CS.Selector+8). iced's own fixture lists w=cs;ss only for the returns.",
    },
    ClassInfo {
        id: "regs/rsm-state",
        title: "RSM: Varcha writes the GPRs, ES-GS and the stack pointer restored from SMRAM, iced lists none",
        right: "Varcha",
        basis: "SDM Vol. 3C, SMRAM state save map and RSM (Tables 32-1/32-3): the saved GPRs, selectors and RSP are restored. AMD APM Vol. 2 sec. 10.2.3.",
    },
    ClassInfo {
        id: "regs/vm-entry",
        title: "VMLAUNCH/VMRESUME: Varcha conditionally writes ES-GS and the stack pointer (guest state), iced lists none",
        right: "Varcha",
        basis: "SDM Vol. 3C, VM entries, loading guest state: segment registers and RSP are loaded from the VMCS on a successful entry (conditional on entry success).",
    },
    ClassInfo {
        id: "regs/vmrun",
        title: "VMRUN: Varcha reads and conditionally writes rAX, rSP, ES, CS, SS, DS (host save, guest load); iced reads only the VMCB address",
        right: "Varcha",
        basis: "AMD APM Vol. 2 sec. 15.5.1 VMRUN: host RAX/RSP/segment state is saved and guest RAX, RSP, ES, CS, SS, DS are loaded from the VMCB.",
    },
    ClassInfo {
        id: "regs/skinit-cr0",
        title: "SKINIT: iced writes CR0, Varcha reads and writes CR0 (CD/NW preserved)",
        right: "Varcha",
        basis: "AMD APM Vol. 2 sec. 15.27 SKINIT reinitializes like INIT; Table 14-1 keeps CR0.CD and CR0.NW, so the old CR0 is an input.",
    },
    ClassInfo {
        id: "regs/xsave-state",
        title: "XSAVE*/XRSTOR*: Varcha lists every possible state-component register (cr for saves, cw for restores), iced lists only EDX:EAX",
        right: "Varcha (superset by design)",
        basis: "SDM Vol. 1 ch. 13: XSAVE/XRSTOR transfer the x87, SSE, AVX, AVX-512 (opmask, ZMM_Hi256, Hi16_ZMM), AMX and APX components selected by EDX:EAX AND XCR0. iced marks these save/restore forms and omits the state.",
    },
    ClassInfo {
        id: "regs/fx-state",
        title: "FXSAVE/FXRSTOR: Varcha reads/writes ST0-7, MM0-7 and XMM0-7/15, iced lists none",
        right: "Varcha",
        basis: "SDM Vol. 2A FXSAVE/FXRSTOR: saves/restores the x87 FPU, MMX, XMM and MXCSR state image (Varcha flags UNKNOWN_CONDITION for OSFXSR).",
    },
    ClassInfo {
        id: "regs/xabort-status",
        title: "XABORT: Varcha conditionally writes EAX (RAX in 64-bit), iced lists none",
        right: "Varcha",
        basis: "SDM Vol. 2D XABORT: inside an RTM region the abort processing writes the status (with imm8 in bits 31:24) to EAX; outside it is a NOP.",
    },
    ClassInfo {
        id: "regs/insertq-dest",
        title: "INSERTQ xmm, xmm, imm8, imm8: iced writes the destination, Varcha reads and writes it",
        right: "Varcha",
        basis: "AMD APM Vol. 4 INSERTQ: no other bits of the destination's low quadword are modified, so the old destination is an input.",
    },
    ClassInfo {
        id: "regs/prefetchrst2",
        title: "0F 18 /4: iced decodes a reserved NOP with no uses, Varcha PREFETCHRST2 reads the address registers",
        right: "Varcha",
        basis: "Intel ISA Extensions Reference (MOVRS): PREFETCHRST2 m8 is 0F 18 /4. iced predates it. Like other prefetches only the address registers (and the segment outside 64-bit mode) are used, no data.",
    },
    ClassInfo {
        id: "stack/iret16-sp",
        title: "IRET with 16-bit operand size in 64-bit mode: Varcha adds a 16-bit SP write (frame reload), iced lists only the RSP pops",
        right: "Varcha in principle (uncertain width)",
        basis: "SDM Vol. 2A IRET, IA-32e mode: SS:RSP is always popped in 64-bit mode. Whether a 16-bit tempRSP clears RSP[63:16] is not stated; Varcha keeps the narrow SP spelling.",
    },
    ClassInfo {
        id: "padlock/montmul",
        title: "MONTMUL: Varcha always reads EAX/ESI/ES and may write the context (r+cw), iced only conditional reads",
        right: "Varcha (uncertain, vendor documents)",
        basis: "VIA PadLock Programming Guide 1.66 sec. 5.1 and Zhaoxin PadLock reference sec. 4.3: the bit size and context are read for a nonzero size; the context includes writable scratch.",
    },
    ClassInfo {
        id: "padlock/montmul2-xmodexp",
        title: "F3 0F A6 F0/F8: iced decodes a VIA undocumented placeholder with no uses, Varcha models Zhaoxin MONTMUL2/XMODEXP operands",
        right: "Varcha (uncertain, vendor documents)",
        basis: "Zhaoxin PadLock instruction set reference: MONTMUL2 and XMODEXP read rAX, rBX, rDX, rSI and store through rDI, sized by rCX.",
    },
    ClassInfo {
        id: "padlock/sm3",
        title: "SM3 (CCS_HASH): iced always reads the accumulator, Varcha reads it conditionally (zero count is a no-op)",
        right: "Varcha (uncertain)",
        basis: "Zhaoxin GMI reference sec. 2.1: SM3 with a zero count performs no operation.",
    },
    ClassInfo {
        id: "padlock/sm4",
        title: "SM4 (CCS_ENCRYPT): the feedback block at [rDX] is conditionally read and written in Varcha, only read in iced",
        right: "Varcha (uncertain)",
        basis: "Zhaoxin GMI reference sec. 2.2: SM4 chaining modes store the updated feedback.",
    },
    ClassInfo {
        id: "padlock/xstore",
        title: "XSTORE: Varcha adds possible rDX changes and, without REP, conditional rDI/ES/store",
        right: "Varcha (uncertain)",
        basis: "VIA PadLock 1.66 sec. 2.1 (XSTORE may store zero bytes without advancing EDI); Zhaoxin PadLock reference secs. 1.1-1.3 (control output in DX).",
    },
    ClassInfo {
        id: "padlock/xcrypt-feedback",
        title: "XCRYPTCBC/XCRYPTCFB: Varcha adds a conditional rAX update (feedback pointer), iced only reads rAX",
        right: "Varcha (uncertain)",
        basis: "VIA PadLock 1.66, ACE CBC/CFB: the IV/feedback pointer in rAX can be updated to the last block.",
    },
    ClassInfo {
        id: "padlock/xrng2",
        title: "F3 0F A7 F8 (XRNG2 / iced XSTORE_ALT): different control inputs and outputs",
        right: "Varcha (uncertain)",
        basis: "Zhaoxin PadLock reference: XRNG2 takes its controls in AX/DX and reports through DX; iced models the VIA alternate XSTORE (EDX read, EAX written).",
    },
    ClassInfo {
        id: "flags/interrupt",
        title: "INT n/INT1/INT3/INTO: iced reports no RFLAGS use, Varcha reads the flags image and may clear IF (and AC in 16-bit code)",
        right: "Varcha",
        basis: "SDM Vol. 2A INT n/INTO/INT3/INT1: the processor pushes (E)FLAGS; delivery through an interrupt gate clears IF, a trap gate keeps it, and real-address-mode delivery also clears AC. TF, NT, RF and VM are outside the tracked set.",
    },
    ClassInfo {
        id: "flags/vm-entry",
        title: "VMLAUNCH/VMRESUME/VMRUN: Varcha writes every tracked flag (guest RFLAGS), iced lists the VMfail constants or reads only",
        right: "Varcha",
        basis: "SDM Vol. 3C 27.3.2.3: VM entry loads RFLAGS from the guest-state area, VMfail writes CF or ZF; AMD APM Vol. 2 sec. 15.5.1: VMRUN saves the host RFLAGS and loads the guest RFLAGS from the VMCB.",
    },
    ClassInfo {
        id: "regs/vex-gather-dest",
        title: "VEX gathers: iced reads the destination, Varcha reads it conditionally and writes it",
        right: "Varcha",
        basis: "SDM Vol. 2C VGATHERDPS/VPGATHERDD etc.: elements whose mask bit is clear keep their destination value, and the bits above the vector length are always cleared.",
    },
    ClassInfo {
        id: "mem/vex-gather",
        title: "VEX gathers: iced memory read, Varcha conditional read",
        right: "Varcha",
        basis: "SDM Vol. 2C VGATHERDPS/VPGATHERDD etc.: only elements whose mask bit is set are loaded; the mask is cleared as elements complete.",
    },
    ClassInfo {
        id: "mem/vex-maskmov",
        title: "VMASKMOVPS/PD, VPMASKMOVD/Q: iced unconditional, Varcha conditional memory read/write",
        right: "Varcha",
        basis: "SDM Vol. 2C VMASKMOV/VPMASKMOV: elements whose mask MSB is zero are not loaded (zeroed) or not stored.",
    },
    ClassInfo {
        id: "mem/byte-maskmov",
        title: "MASKMOVQ/MASKMOVDQU/VMASKMOVDQU: iced memory write, Varcha conditional write",
        right: "Varcha",
        basis: "SDM Vol. 2B MASKMOVDQU/MASKMOVQ: only bytes whose mask MSB is set are written.",
    },
    ClassInfo {
        id: "stack/interrupt",
        title: "INT n/INT1/INT3/INTO: iced stack increment 0, Varcha unknown",
        right: "Varcha",
        basis: "SDM Vol. 2A INT n/INTO/INT3/INT1: the processor pushes (E)FLAGS, CS and (E)IP and may switch stacks on a privilege change; iced's stack_pointer_increment does not model interrupts.",
    },
    ClassInfo {
        id: "stack/leave",
        title: "LEAVE: iced stack increment 0 (documented convention), Varcha unknown",
        right: "Varcha",
        basis: "SDM Vol. 2A LEAVE: RSP <- RBP, then pop RBP. The final RSP depends on RBP, so no fixed increment exists; iced documents 0 for LEAVE.",
    },
    ClassInfo {
        id: "stack/sysenter-sysexit",
        title: "SYSENTER/SYSEXIT(Q): iced stack increment 0, Varcha unknown (new stack pointer)",
        right: "Varcha",
        basis: "SDM Vol. 2B SYSENTER (RSP <- IA32_SYSENTER_ESP) and SYSEXIT (RSP <- RCX/ECX). Both sides list the stack-pointer write.",
    },
    ClassInfo {
        id: "stack/state-transfer",
        title: "VMX/SVM/TDX/SEAM transitions, SKINIT, RSM, XABORT: iced stack increment 0, Varcha unknown",
        right: "Varcha",
        basis: "These replace the context (SDM Vol. 3C VM entries/exits and RSM; AMD APM Vol. 2 secs. 15.5, 15.27; XABORT restores the XBEGIN checkpoint); iced reports 0 because they are not push/pop instructions.",
    },
];

fn info(id: &str) -> Option<&'static ClassInfo> {
    CLASSES.iter().find(|c| c.id == id)
}

/// The reviewed class of one difference, or None for an unreviewed one.
fn classify(mode: u32, m: &str, a: &Atom) -> Option<&'static str> {
    let gather = m.starts_with("vgather") || m.starts_with("vpgather");
    let id = match a {
        Atom::Flag { bits, iced, varcha } => {
            let pair = (iced.as_str(), varcha.as_str());
            let of = *bits == x86::OF;
            match m {
                "rol" | "ror" | "rcl" | "rcr" if of && pair == ("u", "wu") => "flags/rotate-cl",
                "shl" | "sal" | "shr"
                    if (of && pair == ("u", "wu")) || (*bits == x86::CF && pair == ("w", "wu")) =>
                {
                    "flags/shift-cl"
                }
                "sar" if of && pair == ("u", "0u") => "flags/sar-cl",
                "sar" if of && pair == ("w", "0") => "flags/sar-one",
                "shld" | "shrd"
                    if (of && pair == ("u", "wu"))
                        || (*bits == x86::SF | x86::ZF | x86::CF | x86::PF
                            && pair == ("w", "wu")) =>
                {
                    "flags/double-shift-cl"
                }
                "syscall" | "sysret" if mode != 64 => "flags/syscall-legacy",
                "int" | "int1" | "int3" | "into" if matches!(pair, ("-", "r" | "r0")) => {
                    "flags/interrupt"
                }
                "vmlaunch" | "vmresume" if matches!(pair, ("-" | "0", "w")) => "flags/vm-entry",
                "vmrun" if pair == ("r", "rw") => "flags/vm-entry",
                _ => return None,
            }
        }
        Atom::Reg {
            stack,
            name,
            iced,
            varcha,
        } => {
            let only = *iced == Rw::default();
            match m {
                "call" | "jmp" | "retf" | "iret" | "iretd" | "iretq"
                    if name == "cs" && only && varcha.write == 2 =>
                {
                    "regs/far-cs"
                }
                "iret" if *stack && mode == 64 && name == "sp" && only => "stack/iret16-sp",
                "syscall" | "sysenter" if matches!(name.as_str(), "cs" | "ss") && only => {
                    "regs/entry-selectors"
                }
                "rsm" if only && *varcha == Rw::new(0, 2) => "regs/rsm-state",
                "vmlaunch" | "vmresume" if only && *varcha == Rw::new(0, 1) => "regs/vm-entry",
                "vmrun" if varcha.write == 1 => "regs/vmrun",
                _ if gather && *iced == Rw::new(2, 0) && *varcha == Rw::new(1, 0) => {
                    "regs/vex-gather-dest"
                }
                "skinit" if name == "cr0" => "regs/skinit-cr0",
                _ if (m.starts_with("xsave") && *varcha == Rw::new(1, 0)
                    || m.starts_with("xrstor") && *varcha == Rw::new(0, 1))
                    && only =>
                {
                    "regs/xsave-state"
                }
                _ if (m.starts_with("fxsave") && *varcha == Rw::new(2, 0)
                    || m.starts_with("fxrstor") && *varcha == Rw::new(0, 2))
                    && only =>
                {
                    "regs/fx-state"
                }
                "xabort" if matches!(name.as_str(), "eax" | "rax") && only => "regs/xabort-status",
                "insertq" if *iced == Rw::new(0, 2) && *varcha == Rw::new(2, 2) => {
                    "regs/insertq-dest"
                }
                "prefetchrst2" if only && *varcha == Rw::new(2, 0) => "regs/prefetchrst2",
                _ => padlock(m)?,
            }
        }
        Atom::Mem { iced, varcha, .. } => match (iced, varcha) {
            (Some((x, p)), Some((y, q))) if x == y => {
                match (p.text().as_str(), q.text().as_str()) {
                    ("r", "cr") if gather => "mem/vex-gather",
                    ("r", "cr") | ("w", "cw")
                        if m.contains("maskmovp") || m.contains("pmaskmov") =>
                    {
                        "mem/vex-maskmov"
                    }
                    ("w", "cw") if matches!(m, "maskmovq" | "maskmovdqu" | "vmaskmovdqu") => {
                        "mem/byte-maskmov"
                    }
                    _ => padlock(m)?,
                }
            }
            _ => padlock(m)?,
        },
        Atom::Delta { iced, varcha } => {
            if *iced != Some(0) || varcha.is_some() {
                return None;
            }
            match m {
                "leave" => "stack/leave",
                "int" | "int1" | "int3" | "into" => "stack/interrupt",
                "sysenter" | "sysexit" | "sysexitq" => "stack/sysenter-sysexit",
                "vmcall" | "vmlaunch" | "vmresume" | "vmrun" | "vmmcall" | "vmgexit" | "tdcall"
                | "seamcall" | "seamret" | "skinit" | "rsm" | "xabort" => "stack/state-transfer",
                _ => return None,
            }
        }
    };
    Some(id)
}

fn padlock(m: &str) -> Option<&'static str> {
    Some(match m {
        "montmul" => "padlock/montmul",
        "montmul2" | "xmodexp" => "padlock/montmul2-xmodexp",
        "sm3" => "padlock/sm3",
        "sm4" => "padlock/sm4",
        "xstore" => "padlock/xstore",
        "xcryptcbc" | "xcryptcfb" => "padlock/xcrypt-feedback",
        "xrng2" => "padlock/xrng2",
        _ => return None,
    })
}

/// Shape of an unreviewed difference, used as its provisional class name.
fn unreviewed(a: &Atom) -> String {
    let shape = match a {
        Atom::Flag { iced, varcha, .. } => format!("flags iced={iced} varcha={varcha}"),
        Atom::Reg {
            name, iced, varcha, ..
        } => format!("reg {name} iced={} varcha={}", iced.text(), varcha.text()),
        Atom::Mem { iced, varcha, .. } => match (iced, varcha) {
            (Some((_, p)), Some((_, q))) => format!("mem iced={} varcha={}", p.text(), q.text()),
            (Some((_, p)), None) => format!("mem iced-only {}", p.text()),
            (None, Some((_, q))) => format!("mem varcha-only {}", q.text()),
            (None, None) => "mem".into(),
        },
        Atom::Delta { .. } => "stack delta".into(),
    };
    format!(
        "UNREVIEWED {}: {shape}",
        ASPECT_LETTERS[a.aspect() as usize]
    )
}

#[derive(Default)]
struct Totals {
    forms: usize,
    representatives: usize,
    encoded: usize,
    duplicate: usize,
    redecoded: usize,
    unavailable: usize,
    iced_invalid: usize,
    iced_length: usize,
    iced_other: usize,
    iced_option: usize,
    usage_error: usize,
    compared: usize,
    identical: usize,
    aspect_ok: [usize; 4],
    nonempty: [usize; 4],
    folds: Folds,
}

#[derive(Default)]
struct Class {
    instructions: usize,
    aspects: BTreeSet<char>,
    modes: BTreeSet<u32>,
    mnemonics: BTreeMap<String, usize>,
    /// (mode, mnemonic, example line) in discovery order.
    candidates: Vec<(u32, String, String)>,
}

impl Class {
    /// Up to three examples, preferring a new mnemonic and a new mode.
    fn examples(&self) -> Vec<&str> {
        let mut chosen: Vec<usize> = Vec::new();
        for pass in 0..3 {
            for (k, (mode, mnemonic, _)) in self.candidates.iter().enumerate() {
                let new_mnemonic = chosen.iter().all(|&j| self.candidates[j].1 != *mnemonic);
                let new_mode = chosen.iter().all(|&j| self.candidates[j].0 != *mode);
                let fits = match pass {
                    0 => new_mnemonic && new_mode,
                    1 => new_mnemonic,
                    _ => new_mode,
                };
                if chosen.len() < 3 && !chosen.contains(&k) && fits {
                    chosen.push(k);
                }
            }
        }
        chosen.sort_unstable();
        chosen
            .iter()
            .map(|&k| self.candidates[k].2.as_str())
            .collect()
    }
}

const OPTIONS: [(u32, &str); 24] = [
    (D::AMD, "AMD"),
    (D::MPX, "MPX"),
    (D::KNC, "KNC"),
    (D::CYRIX, "CYRIX"),
    (D::CYRIX_DMI, "CYRIX_DMI"),
    (D::CYRIX_SMINT_0F7E, "CYRIX_SMINT_0F7E"),
    (D::OLD_FPU, "OLD_FPU"),
    (D::MOV_TR, "MOV_TR"),
    (D::UMOV, "UMOV"),
    (D::XBTS, "XBTS"),
    (D::CMPXCHG486A, "CMPXCHG486A"),
    (D::PCOMMIT, "PCOMMIT"),
    (D::LOADALL286, "LOADALL286"),
    (D::LOADALL386, "LOADALL386"),
    (D::CL1INVMB, "CL1INVMB"),
    (D::JMPE, "JMPE"),
    (D::UDBG, "UDBG"),
    (D::ALTINST, "ALTINST"),
    (D::NO_PAUSE, "NO_PAUSE"),
    (D::NO_WBNOINVD, "NO_WBNOINVD"),
    (D::NO_MPFX_0FBC, "NO_MPFX_0FBC"),
    (D::NO_MPFX_0FBD, "NO_MPFX_0FBD"),
    (D::FORCE_RESERVED_NOP, "FORCE_RESERVED_NOP"),
    (D::NO_INVALID_CHECK, "NO_INVALID_CHECK"),
];

/// iced's decode of the same bytes with the same length, trying
/// `DecoderOptions::NONE` first and then each single dialect option.
/// On failure, whether the plain decode was valid with another length.
fn iced_decode(mode: u32, bytes: &[u8]) -> Result<(iced::Instruction, &'static str), bool> {
    for (option, name) in [(D::NONE, "")].into_iter().chain(OPTIONS) {
        let r = Decoder::with_ip(mode, bytes, 0, option).decode();
        if !r.is_invalid() && r.len() == bytes.len() {
            return Ok((r, name));
        }
    }
    Err(!Decoder::with_ip(mode, bytes, 0, D::NONE)
        .decode()
        .is_invalid())
}

/// Encoding space of a form iced cannot decode.
fn space(i: &varcha::Instruction<'_>) -> String {
    let Ok(o) = x86::op_info_for(i) else {
        return "no op_info".into();
    };
    let encoding = match o.encoding {
        Encoding::Legacy => "legacy",
        Encoding::Rex2 => "REX2 (APX)",
        Encoding::Vex => "VEX",
        Encoding::Evex if o.map == OpcodeMap::Map4 => "EVEX (APX)",
        Encoding::Evex => "EVEX",
        Encoding::Xop => "XOP",
        Encoding::D3Now => "3DNow!",
        Encoding::Mvex => "MVEX",
        _ => "other",
    };
    let map = match o.map {
        OpcodeMap::Primary => "map 0",
        OpcodeMap::Map0F | OpcodeMap::Map0F0F => "0F",
        OpcodeMap::Map0F38 => "0F38",
        OpcodeMap::Map0F3A => "0F3A",
        OpcodeMap::Map4 => "map 4",
        OpcodeMap::Map5 => "map 5",
        OpcodeMap::Map6 => "map 6",
        OpcodeMap::Map7 => "map 7",
        _ => "xop",
    };
    format!("{encoding} {map}")
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

/// Spellings that name the same operation in both libraries.
fn same_operation(varcha: &str, iced: &str) -> bool {
    varcha == iced
        || matches!(
            (varcha, iced),
            ("popf", "popfd" | "popfq") | ("pushf", "pushfd" | "pushfq")
        )
        || varcha.starts_with("cmp") && varcha.ends_with("xadd") && iced.ends_with("xadd")
}

#[derive(Default)]
struct Report {
    totals: BTreeMap<u32, Totals>,
    classes: BTreeMap<String, Class>,
    options: BTreeMap<(u32, &'static str, String), usize>,
    spelling: BTreeMap<(String, String), usize>,
    undecodable: BTreeMap<(u32, String), (usize, BTreeSet<&'static str>)>,
    x87: [usize; 3],
    x87_diff: BTreeMap<(String, String), usize>,
    uif: [usize; 2],
    unavailable: Vec<String>,
}

impl Report {
    fn record(&mut self, mode: u32, list: &[Atom], line: &str, mnemonic: &str) -> String {
        let mut names = BTreeMap::<String, BTreeSet<char>>::new();
        for a in list {
            let name = classify(mode, mnemonic, a).map_or_else(|| unreviewed(a), str::to_owned);
            names
                .entry(name)
                .or_default()
                .insert(ASPECT_LETTERS[a.aspect() as usize]);
        }
        for (name, aspects) in &names {
            let e = self.classes.entry(name.clone()).or_default();
            e.instructions += 1;
            e.aspects.extend(aspects);
            e.modes.insert(mode);
            *e.mnemonics.entry(mnemonic.to_owned()).or_default() += 1;
            e.candidates
                .push((mode, mnemonic.to_owned(), line.to_owned()));
        }
        names.into_keys().collect::<Vec<_>>().join(" | ")
    }

    fn x87(&mut self, s: &Side, v: &Side, mnemonic: &str) {
        if s.x87 != [0; 5] || v.x87 != [0; 5] {
            self.x87[0] += 1;
            if s.x87 == v.x87 {
                self.x87[1] += 1;
            } else {
                self.x87[2] += 1;
                let text = |x: &[u16; 5]| {
                    x.iter()
                        .map(|&b| x87_names(b))
                        .collect::<Vec<_>>()
                        .join("/")
                };
                *self
                    .x87_diff
                    .entry((
                        mnemonic.to_owned(),
                        format!("iced {} varcha {}", text(&s.x87), text(&v.x87)),
                    ))
                    .or_default() += 1;
            }
        }
        if s.uif != 0 || v.uif != 0 {
            self.uif[usize::from(s.uif != v.uif)] += 1;
        }
    }
}

fn main() {
    let details = std::env::args().skip(1).any(|a| a == "--details");
    let mut factory = InstructionInfoFactory::new();
    let mut report = Report::default();
    if details {
        println!(
            "DIFF\tmode\tform\tmnemonic\ticed-code\tbytes\taspects\tvarcha-unknown\tdifferences\tclasses"
        );
    }
    for mode in [16u32, 32, 64] {
        let mut p = x86::DEFAULT;
        p.mode = mode;
        let mut t = Totals::default();
        let mut seen = BTreeSet::new();
        for code in x86::forms(p) {
            t.forms += 1;
            for shape in [OperandShape::Register, OperandShape::Memory] {
                let Ok(rep) = x86::representative(p, code, shape) else {
                    continue;
                };
                t.representatives += 1;
                let mut buf = [0u8; 16];
                let Ok(n) = x86::encode(&rep, 0, &mut buf) else {
                    continue;
                };
                t.encoded += 1;
                let bytes = &buf[..n];
                if !seen.insert(bytes.to_vec()) {
                    t.duplicate += 1;
                    continue;
                }
                let Ok((i, _)) = x86::decode(p, bytes, 0, State::default(), true) else {
                    continue;
                };
                if i.code != code || i.bytes.len() != n {
                    continue;
                }
                t.redecoded += 1;
                if !i.available {
                    t.unavailable += 1;
                    report.unavailable.push(format!(
                        "{mode} {code:#010x} {} {}",
                        i.mnemonic,
                        hex(bytes)
                    ));
                }
                let (r, option) = match iced_decode(mode, bytes) {
                    Ok(pair) => pair,
                    Err(other_length) => {
                        if other_length {
                            t.iced_length += 1;
                        } else {
                            t.iced_invalid += 1;
                        }
                        let e = report.undecodable.entry((mode, space(&i))).or_default();
                        e.0 += 1;
                        e.1.insert(i.mnemonic);
                        continue;
                    }
                };
                let iced_mnemonic = format!("{:?}", r.mnemonic()).to_ascii_lowercase();
                if !option.is_empty() {
                    *report
                        .options
                        .entry((mode, option, format!("{} -> {iced_mnemonic}", i.mnemonic)))
                        .or_default() += 1;
                    if same_operation(i.mnemonic, &iced_mnemonic) {
                        t.iced_option += 1;
                    } else {
                        // A dialect option selects a different operation.
                        t.iced_other += 1;
                        continue;
                    }
                }
                let Ok(v) = varcha_side(&i, &mut t.folds) else {
                    t.usage_error += 1;
                    continue;
                };
                let s = iced_side(&r, &mut factory);
                t.compared += 1;
                if iced_mnemonic != i.mnemonic {
                    *report
                        .spelling
                        .entry((i.mnemonic.to_owned(), iced_mnemonic))
                        .or_default() += 1;
                }
                report.x87(&s, &v, i.mnemonic);
                let (x, y) = (s.nonempty(), v.nonempty());
                for k in 0..4 {
                    t.nonempty[k] += usize::from(x[k] || y[k]);
                }
                let list = atoms(&s, &v);
                let mut differing = [false; 4];
                for a in &list {
                    differing[a.aspect() as usize] = true;
                }
                for (k, d) in differing.iter().enumerate() {
                    t.aspect_ok[k] += usize::from(!d);
                }
                if list.is_empty() {
                    t.identical += 1;
                    continue;
                }
                let line = format!(
                    "{mode} {code:#010x} {} {} {:?}",
                    i.mnemonic,
                    hex(bytes),
                    r.code()
                );
                let names = report.record(mode, &list, &line, i.mnemonic);
                if details {
                    let aspects: String = differing
                        .iter()
                        .zip(ASPECT_LETTERS)
                        .filter(|(d, _)| **d)
                        .map(|(_, c)| c)
                        .collect();
                    println!(
                        "DIFF\t{mode}\t{code:#010x}\t{}\t{:?}\t{}\t{aspects}\t{:#x}\t{}\t{names}",
                        i.mnemonic,
                        r.code(),
                        hex(bytes),
                        v.unknown,
                        list.iter().map(Atom::text).collect::<Vec<_>>().join("; "),
                    );
                }
            }
        }
        report.totals.insert(mode, t);
    }
    print_report(&report);
}

fn print_report(report: &Report) {
    println!(
        "== check_effects: Varcha analyze/usage vs iced InstructionInfoFactory, x86::DEFAULT per mode =="
    );
    println!(
        "mode\tforms\treps\tencoded\tunique\tredecoded\tunavailable\ticed-invalid\ticed-length\ticed-other-op\ticed-option\tcompared\tidentical\tflags-ok\tregs-ok\tmemory-ok\tstack-ok"
    );
    let mut all = Totals::default();
    let mut rows: Vec<(String, &Totals)> = Vec::new();
    for (mode, t) in &report.totals {
        all.forms += t.forms;
        all.representatives += t.representatives;
        all.encoded += t.encoded;
        all.duplicate += t.duplicate;
        all.redecoded += t.redecoded;
        all.unavailable += t.unavailable;
        all.iced_invalid += t.iced_invalid;
        all.iced_length += t.iced_length;
        all.iced_other += t.iced_other;
        all.iced_option += t.iced_option;
        all.usage_error += t.usage_error;
        all.compared += t.compared;
        all.identical += t.identical;
        for k in 0..4 {
            all.aspect_ok[k] += t.aspect_ok[k];
            all.nonempty[k] += t.nonempty[k];
        }
        all.folds.gpr += t.folds.gpr;
        all.folds.vector += t.folds.vector;
        all.folds.other += t.folds.other;
        all.folds.address_registers += t.folds.address_registers;
        rows.push((mode.to_string(), t));
    }
    rows.push(("all".into(), &all));
    for (name, t) in &rows {
        println!(
            "{name}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            t.forms,
            t.representatives,
            t.encoded,
            t.encoded - t.duplicate,
            t.redecoded,
            t.unavailable,
            t.iced_invalid,
            t.iced_length,
            t.iced_other,
            t.iced_option,
            t.compared,
            t.identical,
            t.aspect_ok[0],
            t.aspect_ok[1],
            t.aspect_ok[2],
            t.aspect_ok[3]
        );
    }
    println!("== compared instructions with a non-empty aspect on either side ==");
    println!(
        "mode\tflags\tregs\tmemory\tstack\tusage-errors\tgpr-folds\tvector-folds\tother-folds\taddress-register-events"
    );
    for (name, t) in &rows {
        println!(
            "{name}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            t.nonempty[0],
            t.nonempty[1],
            t.nonempty[2],
            t.nonempty[3],
            t.usage_error,
            t.folds.gpr,
            t.folds.vector,
            t.folds.other,
            t.folds.address_registers
        );
    }
    println!(
        "== representatives unavailable under the profile (still compared when iced decodes them) =="
    );
    for u in &report.unavailable {
        println!("{u}");
    }
    println!("== not decodable by iced with the same length (any option), by Varcha encoding ==");
    for ((mode, space), (n, names)) in &report.undecodable {
        let list: Vec<&str> = names.iter().copied().take(10).collect();
        let more = if names.len() > 10 { " ..." } else { "" };
        println!(
            "{mode}\t{space}\t{n}\t{} mnemonics: {}{more}",
            names.len(),
            list.join(" ")
        );
    }
    println!("== decoded by iced only with a dialect option ==");
    for ((mode, option, pair), n) in &report.options {
        println!("{mode}\t{option}\t{pair}\t{n}");
    }
    println!("== compared with a different iced spelling (same bytes) ==");
    for ((a, b), n) in &report.spelling {
        println!("{a}\t{b}\t{n}");
    }
    println!(
        "== not in the four aspects: x87 C0-C3 vs x87_condition ({} compared, {} equal, {} differ); UIF {} equal, {} differ ==",
        report.x87[0], report.x87[1], report.x87[2], report.uif[0], report.uif[1]
    );
    for ((m, d), n) in &report.x87_diff {
        println!("{m}\t{d} (read/written/cleared/set/undefined)\t{n}");
    }
    println!("== difference classes (instructions per class; an instruction can be in several) ==");
    let mut unreviewed = 0;
    for (name, c) in &report.classes {
        let aspects: String = c.aspects.iter().collect();
        let modes: Vec<String> = c.modes.iter().map(u32::to_string).collect();
        let mn: Vec<String> = c
            .mnemonics
            .iter()
            .map(|(m, n)| format!("{m}:{n}"))
            .collect();
        match info(name) {
            Some(k) => {
                println!(
                    "{}\t{name}\t{aspects}\tmodes {}\t{}",
                    c.instructions,
                    modes.join(","),
                    k.title
                );
                println!("\tright: {}. {}", k.right, k.basis);
            }
            None => {
                unreviewed += c.instructions;
                println!(
                    "{}\t{name}\t{aspects}\tmodes {}",
                    c.instructions,
                    modes.join(",")
                );
            }
        }
        println!("\tmnemonics: {}", mn.join(" "));
        for e in c.examples() {
            println!("\te.g. {e}");
        }
    }
    let differing = report
        .totals
        .values()
        .map(|t| t.compared - t.identical)
        .sum::<usize>();
    println!(
        "== {} classes, {differing} differing instructions, {unreviewed} instruction-class pairs unreviewed ==",
        report.classes.len()
    );
}
