//! Build the ambiguous display names from the external instruction fields,
//! without passing a decoded operand, variant, or form ID to the selector.
use crate::fixture::{field, hex};
use varcha_core::{Instruction, Memory, Operand, Profile};
use varcha_x86::{
    FORCE_RESERVED_NOP, Mnemonic, Modifiers as M, Register, decode_fields, encode, select,
};

#[derive(Default, Debug, Eq, PartialEq)]
pub(super) struct Qualified {
    pub modes: [usize; 3],
    pub forced: usize,
    pub native: usize,
    pub cyrix: usize,
    pub exact: usize,
    pub repeats: usize,
}

pub(super) fn register(name: &str) -> u16 {
    if name.is_empty() {
        return 0;
    }
    if let Some(n) = ["ah", "ch", "dh", "bh"].iter().position(|&s| s == name) {
        return Register::high8(n as u8).unwrap().id();
    }
    if let Some(n) = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"]
        .iter()
        .position(|&s| s == name)
    {
        return Register::gpr(n as u8, 8).unwrap().id();
    }
    let (index, bits) = if name.starts_with('r') && name.as_bytes()[1].is_ascii_digit() {
        let (num, bits) = if let Some(n) = name.strip_suffix('d') {
            (n, 32)
        } else if let Some(n) = name.strip_suffix('w') {
            (n, 16)
        } else if let Some(n) = name.strip_suffix(['b', 'l']) {
            (n, 8)
        } else {
            (name, 64)
        };
        (num[1..].parse().unwrap(), bits)
    } else {
        let (short, bits) = if let Some(n) = name.strip_prefix('r') {
            (n, 64)
        } else if let Some(n) = name.strip_prefix('e') {
            (n, 32)
        } else {
            (name, 16)
        };
        let idx = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"]
            .iter()
            .position(|&n| n == short)
            .unwrap();
        (idx as u8, bits)
    };
    Register::gpr(index, bits).unwrap().id()
}

pub(super) fn iced_arg(arg: &str) -> Operand<'static> {
    let fields = arg.split(';').collect::<Vec<_>>();
    match &fields[..] {
        ["r", name] => Operand::Reg(register(name)),
        ["i8" | "i16" | "i32" | "i32to64", number] => {
            Operand::Imm(if let Some(hex) = number.strip_prefix("0x") {
                u64::from_str_radix(hex, 16).unwrap()
            } else {
                number.parse().unwrap()
            })
        }
        ["m", "ds", base, index, scale, "0", "0", ty] => Operand::Mem(Memory {
            base: register(base),
            index: register(index),
            scale: scale.parse().unwrap(),
            width: ty.strip_prefix("UInt").unwrap().parse().unwrap(),
            ..Default::default()
        }),
        _ => panic!("unexpected iced operand {arg}"),
    }
}

// XED prints different operand orders depending on the assigned opcode.
// Only the bracketed address is common to all these memory spellings.
pub(super) fn address(expr: &str, width: u16, next_ip: u64) -> Operand<'static> {
    let mut m = Memory {
        width,
        scale: 1,
        ..Default::default()
    };
    let mut relative = None;
    for part in expr.replace('-', "+-").split('+').filter(|s| !s.is_empty()) {
        if let Some((index, scale)) = part.split_once('*') {
            m.index = register(index);
            m.scale = scale.parse().unwrap();
        } else if matches!(part, "rip" | "eip") {
            relative = Some(if part == "eip" {
                u32::MAX as u64
            } else {
                u64::MAX
            });
        } else if let Some(hex) = part.trim_start_matches('-').strip_prefix("0x") {
            let n = i64::from_str_radix(hex, 16).unwrap();
            m.displacement = if part.starts_with('-') { -n } else { n };
        } else {
            assert_eq!(m.base, 0);
            m.base = register(part);
        }
    }
    m.target = relative.map(|mask| next_ip.wrapping_add_signed(m.displacement) & mask);
    Operand::Mem(m)
}

// XED omits some reserved register fields entirely. Use the independent
// input's ModRM and REX for both GPR fields. Use its Intel text for memory.
fn xed_args(mode: u32, bytes: &[u8], intel: &str, ip: u64) -> [Operand<'static>; 2] {
    let map = bytes.iter().position(|&b| b == 0x0f).unwrap();
    let prefix = &bytes[..map];
    let rex = prefix
        .last()
        .copied()
        .filter(|b| mode == 64 && (0x40..=0x4f).contains(b))
        .unwrap_or(0);
    let bits = if rex & 8 != 0 {
        64
    } else if (mode == 16) != prefix.contains(&0x66) {
        16
    } else {
        32
    };
    let mr = bytes[map + 2];
    let gpr = |n| Register::gpr(n, bits).unwrap().operand();
    let dst = if mr >= 0xc0 {
        assert!(!intel.contains('['));
        gpr((mr & 7) + ((rex & 1) << 3))
    } else {
        let expr = intel.split_once('[').unwrap().1.split_once(']').unwrap().0;
        address(expr, bits, ip + bytes.len() as u64)
    };
    [dst, gpr(((mr >> 3) & 7) + ((rex & 4) << 1))]
}

fn prefixes(bytes: &[u8]) -> M {
    let mut flags = M::NONE;
    for &b in bytes {
        flags = flags
            | match b {
                0x0f => break,
                0x40..=0x4f => continue,
                0x64 => M::FS,
                0x66 => M::OPERAND_OVERRIDE,
                0x67 => M::ADDRESS_OVERRIDE,
                0xf2 => M::REPNE,
                0xf3 => M::REP,
                _ => panic!("unexpected prefix {b:02x}"),
            };
    }
    flags
}

impl Qualified {
    pub fn iced(&mut self, row: &[&str], p: Profile, bytes: &[u8]) {
        let mut operands = Vec::new();
        let (name, flags) = if row[2] == "Reservednop" {
            let suffix = row[1].rsplit_once('_').unwrap().1;
            for key in ["op0=", "op1="] {
                operands.push(iced_arg(field(row[4], key).unwrap()));
            }
            (format!("reservednop_{suffix}"), prefixes(bytes))
        } else if row[2] == "Undoc" && row[1].starts_with("Cyrix_") {
            assert_eq!(row[3], "0");
            (format!("undoc_{}", &row[1][6..]), M::NONE)
        } else {
            return;
        };
        let canonical = field(row[4], "enc=").map(hex);
        self.check(
            p,
            &name,
            &operands,
            flags,
            bytes,
            canonical.as_deref().unwrap_or(bytes),
        );
    }

    pub fn xed(&mut self, row: &[&str], p: Profile, bytes: &[u8]) {
        if row[10] != "reservednop" {
            return;
        }
        let suffix = row[2].rsplit_once('_').unwrap().1;
        assert!(row[2].starts_with("NOP_") && suffix.starts_with("0F"));
        assert!(matches!(row[14], "exact" | "same"));
        let args = xed_args(p.mode, bytes, row[6], 4096);
        self.check(
            p,
            &format!("reservednop_{}", &suffix[..4]),
            &args,
            prefixes(bytes),
            bytes,
            &hex(row[12]),
        );
    }

    fn check(
        &mut self,
        p: Profile,
        name: &str,
        args: &[Operand<'_>],
        flags: M,
        raw: &[u8],
        canonical: &[u8],
    ) {
        let op = Mnemonic::named(name).unwrap();
        let built = select(p, op, args, flags)
            .unwrap_or_else(|e| panic!("{name} {args:?} {flags:?} {raw:02x?}: {e}"));
        let mut out = [0; 15];
        let n = encode(&built, 4096, &mut out).unwrap();
        assert_eq!(&out[..n], canonical, "{built:?} {raw:02x?}");
        assert!(built.available);
        let source = decode_fields(p, raw, 4096, true).unwrap().0;
        for i in [source, decode_fields(p, &out[..n], 4096, true).unwrap().0] {
            assert_eq!(identity(&i), identity(&built));
            assert_eq!(i.operands(), args, "{i:?}");
        }
        match op {
            Mnemonic::Cyrix(_) => self.cyrix += 1,
            Mnemonic::ReservedNop(_) if p.extensions_hi & FORCE_RESERVED_NOP != 0 => {
                self.forced += 1
            }
            Mnemonic::ReservedNop(_) => self.native += 1,
            _ => unreachable!(),
        }
        self.modes[match p.mode {
            16 => 0,
            32 => 1,
            64 => 2,
            _ => unreachable!(),
        }] += 1;
        self.exact += usize::from(raw == canonical);
        self.repeats += usize::from(flags.bits() & (M::REP | M::REPNE).bits() != 0);
    }
}

fn identity(i: &Instruction<'_>) -> (u32, u64, bool) {
    (i.code, i.modifiers, i.available)
}
