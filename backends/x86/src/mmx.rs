//! Legacy MMX, including SSE and SSSE3 instructions operating on MM registers.
//! The map and opcode are shared with packed XMM forms. Size 8 distinguishes
//! the MMX register class and the group holds pp, REX.W or a shift extension.
use super::*;
use forms::{Form, Slot};

pub(super) fn contains(op: u16, g: u8, size: u8) -> bool {
    size == 8 && g < forms::NONE && matches!(op, 0x200..=0x2ff | 0x600..=0x6ff)
}

pub(super) fn map38(op: u16) -> bool {
    matches!(op, 0x600..=0x60b | 0x61c..=0x61e)
}

const fn packed(b: u8) -> bool {
    matches!(
        b,
        0x60..=0x6b | 0x74..=0x76 | 0xd1..=0xd5 | 0xd8..=0xe5
            | 0xe8..=0xef | 0xf1..=0xf6 | 0xf8..=0xfe
    )
}

/// A packed-integer opcode without a mandatory prefix selects its MMX form.
/// For CVT* 66 selects double precision. F2/F3 D6 bridge MMX and XMM.
pub(super) const fn group(b: u8, os: bool, w: bool, rep: u8) -> Option<u8> {
    match (b, os, rep) {
        (0x2a | 0x2c | 0x2d, _, 0) => Some(os as u8),
        (0xd6, _, 0xf3) => Some(2),
        (0xd6, _, 0xf2) => Some(3),
        (0x6e | 0x7e | 0xc4 | 0xc5 | 0xd7, false, 0) => Some((w as u8) << 2),
        (0x6f..=0x73 | 0x77 | 0x7f | 0xe7 | 0xf7, false, 0) => Some(0),
        (_, false, 0) if packed(b) => Some(0),
        _ => None,
    }
}
pub(super) fn shift(op: u16) -> bool {
    matches!(op, 0x271..=0x273)
}
pub(super) fn wide(f: Form) -> bool {
    f.g == 4 && !shift(f.op)
}

pub(super) fn form(op: u16, g: u8) -> Result<Form> {
    use Slot::*;
    let pair = [Mmx, RmMmx, Empty];
    let gpr = if g == 4 { 8 } else { 4 };
    let (name, slots) = match (op, g) {
        (0x22a, 0 | 1) => (
            if g == 0 { "cvtpi2ps" } else { "cvtpi2pd" },
            [Reg(16), RmMmx, Empty],
        ),
        (0x22c | 0x22d, 0 | 1) => {
            let row = if op == 0x22c {
                ["cvttps2pi", "cvttpd2pi"]
            } else {
                ["cvtps2pi", "cvtpd2pi"]
            };
            (row[g as usize], [Mmx, Rm(16), Empty])
        }
        (0x263, 0) => ("packsswb", pair),
        (0x26e, 0 | 4) => (if g == 0 { "movd" } else { "movq" }, [Mmx, Rm(gpr), Empty]),
        (0x27e, 0 | 4) => (if g == 0 { "movd" } else { "movq" }, [Rm(gpr), Mmx, Empty]),
        (0x26f, 0) => ("movq", pair),
        (0x27f, 0) => ("movq", [RmMmx, Mmx, Empty]),
        (0x270, 0) => ("pshufw", [Mmx, RmMmx, Unsigned(1)]),
        (0x271..=0x273, _) => {
            let shift = match g {
                2 => 0x2d1,
                4 if op != 0x273 => 0x2e1,
                6 => 0x2f1,
                _ => return Err(Error::Invalid),
            };
            let name = vector::recipe(shift + (op - 0x271), 1, 16)?.name;
            (name, [RmMmx, Unsigned(1), Empty])
        }
        (0x277, 0) => ("emms", [Empty; 3]),
        (0x2c4, 0 | 4) => ("pinsrw", [Mmx, Rm(gpr), Unsigned(1)]),
        (0x2c5, 0 | 4) => ("pextrw", [Reg(gpr), RmMmx, Unsigned(1)]),
        (0x2d6, 2) => ("movq2dq", [Reg(16), RmMmx, Empty]),
        (0x2d6, 3) => ("movdq2q", [Mmx, Rm(16), Empty]),
        (0x2d7, 0 | 4) => ("pmovmskb", [Reg(gpr), RmMmx, Empty]),
        (0x2e7, 0) => ("movntq", [RmMmx, Mmx, Empty]),
        (0x2f7, 0) => ("maskmovq", [StringMem(7), Mmx, RmMmx]),
        (0x200..=0x2ff, 0) if packed(op as u8) => (vector::recipe(op, 1, 16)?.name, pair),
        (_, 0) if map38(op) => (map38::form(op, 1, 16)?.name, pair),
        _ => return Err(Error::Operand),
    };
    Ok(Form {
        op,
        g,
        size: 8,
        name,
        slots,
        subop: 0,
    })
}

pub(super) fn validate(f: Form, p: Profile, mods: u64) -> Result<()> {
    if mods & (LOCK | EVEX | NF | NDD) != 0
        || p.mode != 64 && wide(f)
        || mods & REX2 != 0 && (p.mode != 64 || map38(f.op))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

pub(super) fn check_memory(f: Form, ops: &[Operand<'_>]) -> Result<()> {
    let bad = match f.op {
        0x271..=0x273 => !matches!(ops.first(), Some(Operand::Reg(_))),
        0x2c5 | 0x2d6 | 0x2d7 => !matches!(ops.get(1), Some(Operand::Reg(_))),
        0x2e7 => !matches!(ops.first(), Some(Operand::Mem(_))),
        0x2f7 => !matches!(ops.get(2), Some(Operand::Reg(_))),
        _ => false,
    };
    if bad || ops.iter().any(|arg| matches!(arg, Operand::Reg(165..=180))) {
        return Err(Error::Invalid);
    }
    Ok(())
}

pub(super) fn memory_size(f: Form, reg: u8) -> u8 {
    match (f.op, f.g) {
        (0x260..=0x262, _) => 4, // PUNPCKL* reads only the low doubleword
        (0x22c | 0x22d, 0) => 8, // two packed single-precision elements
        (0x2c4, _) => 2,
        _ => reg,
    }
}

pub(super) fn effects(i: &Instruction<'_>, op: u16, g: u8) -> Effects {
    let mut e = Effects::default();
    if op == 0x277 {
        return e;
    }
    e.writes = 1;
    e.reads = match (op, g) {
        (0x22a, 0) => 3, // CVTPI2PS preserves the upper half of the destination
        (
            0x22a
            | 0x22c
            | 0x22d
            | 0x26e
            | 0x26f
            | 0x27e
            | 0x27f
            | 0x2d6
            | 0x2d7
            | 0x2e7
            | 0x61c..=0x61e,
            _,
        ) => 2,
        (0x270 | 0x2c5 | 0x2f7, _) => 6,
        (0x2c4, _) => 7,
        // The register-register subtract and XOR zero idioms do not
        // depend on the input value. Re-evaluate this after edits.
        (0x2d8 | 0x2d9 | 0x2e8 | 0x2e9 | 0x2ef | 0x2f8..=0x2fb, _) if matches!(i.operands()[..], [Operand::Reg(a),Operand::Reg(b)] if a==b) => {
            0
        }
        _ => 3,
    };
    e
}

/// Typed selector for legacy 0F and 0F38 instructions using MM registers.
/// Construction chooses the operand direction, register class, W and the
/// immediate or variable-count shift form. Use `exact` for alternate encodings.
#[cfg(feature = "encode")]
#[repr(u16)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MmxOp {
    Cvtpi2ps = 0x22a,
    Cvtpi2pd = 0x122a,
    Cvttps2pi = 0x22c,
    Cvttpd2pi = 0x122c,
    Cvtps2pi = 0x22d,
    Cvtpd2pi = 0x122d,
    Punpcklbw = 0x260,
    Punpcklwd = 0x261,
    Punpckldq = 0x262,
    Packsswb = 0x263,
    Pcmpgtb = 0x264,
    Pcmpgtw = 0x265,
    Pcmpgtd = 0x266,
    Packuswb = 0x267,
    Punpckhbw = 0x268,
    Punpckhwd = 0x269,
    Punpckhdq = 0x26a,
    Packssdw = 0x26b,
    Movd = 0x26e,
    Movq = 0x26f,
    Pshufw = 0x270,
    Pcmpeqb = 0x274,
    Pcmpeqw = 0x275,
    Pcmpeqd = 0x276,
    Emms = 0x277,
    Pinsrw = 0x2c4,
    Pextrw = 0x2c5,
    Psrlw = 0x2d1,
    Psrld = 0x2d2,
    Psrlq = 0x2d3,
    Paddq = 0x2d4,
    Pmullw = 0x2d5,
    Movq2dq = 0x22d6,
    Movdq2q = 0x32d6,
    Pmovmskb = 0x2d7,
    Psubusb = 0x2d8,
    Psubusw = 0x2d9,
    Pminub = 0x2da,
    Pand = 0x2db,
    Paddusb = 0x2dc,
    Paddusw = 0x2dd,
    Pmaxub = 0x2de,
    Pandn = 0x2df,
    Pavgb = 0x2e0,
    Psraw = 0x2e1,
    Psrad = 0x2e2,
    Pavgw = 0x2e3,
    Pmulhuw = 0x2e4,
    Pmulhw = 0x2e5,
    Movntq = 0x2e7,
    Psubsb = 0x2e8,
    Psubsw = 0x2e9,
    Pminsw = 0x2ea,
    Por = 0x2eb,
    Paddsb = 0x2ec,
    Paddsw = 0x2ed,
    Pmaxsw = 0x2ee,
    Pxor = 0x2ef,
    Psllw = 0x2f1,
    Pslld = 0x2f2,
    Psllq = 0x2f3,
    Pmuludq = 0x2f4,
    Pmaddwd = 0x2f5,
    Psadbw = 0x2f6,
    Maskmovq = 0x2f7,
    Psubb = 0x2f8,
    Psubw = 0x2f9,
    Psubd = 0x2fa,
    Psubq = 0x2fb,
    Paddb = 0x2fc,
    Paddw = 0x2fd,
    Paddd = 0x2fe,
    Pshufb = 0x600,
    Phaddw = 0x601,
    Phaddd = 0x602,
    Phaddsw = 0x603,
    Pmaddubsw = 0x604,
    Phsubw = 0x605,
    Phsubd = 0x606,
    Phsubsw = 0x607,
    Psignb = 0x608,
    Psignw = 0x609,
    Psignd = 0x60a,
    Pmulhrsw = 0x60b,
    Pabsb = 0x61c,
    Pabsw = 0x61d,
    Pabsd = 0x61e,
}

#[cfg(feature = "encode")]
impl MmxOp {
    /// Operands are in Intel order. MASKMOVQ accepts two MM operands, or
    /// the destination memory operand followed by those same registers.
    pub fn build(self, p: Profile, args: &[Operand<'_>]) -> Result<Instruction<'static>> {
        use MmxOp::*;
        check(p)?;
        let key = self as u16 & 0xfff;
        let mm = |arg| matches!(arg, Operand::Reg(id) if Register::from_id(id).is_ok_and(Register::is_mm));
        let gpr64 = |arg| matches!(arg, Operand::Reg(97..=128));
        let (op, g) = match (self, args) {
            (Movd, &[d, _]) => (if mm(d) { 0x26e } else { 0x27e }, 0),
            (Movq, &[d, s]) if gpr64(d) || gpr64(s) => (if mm(d) { 0x26e } else { 0x27e }, 4),
            (Movq, &[Operand::Mem(_), _]) => (0x27f, 0),
            (Pinsrw, &[_, s, _]) => (key, u8::from(gpr64(s)) << 2),
            (Pextrw | Pmovmskb, &[d, ..]) => (key, u8::from(gpr64(d)) << 2),
            (
                Psrlw | Psrld | Psrlq | Psraw | Psrad | Psllw | Pslld | Psllq,
                &[_, Operand::Imm(_)],
            ) => (
                0x270 + (key & 15),
                match key {
                    0x2d1..=0x2d3 => 2,
                    0x2e1 | 0x2e2 => 4,
                    _ => 6,
                },
            ),
            (Maskmovq, &[d, s]) => {
                return construct::make(
                    p,
                    key,
                    0,
                    8,
                    0,
                    &[strings::memory(7, p.mode as u8, 8), d, s],
                );
            }
            _ => (key, (self as u16 >> 12) as u8),
        };
        construct::make(p, op, g, 8, 0, args)
    }
}
