//! EVEX 0F forms with extra register classes, ModRM opcode selectors,
//! narrow moves, immediates or conversion-specific tuple/rounding rules.
use super::*;
use forms::{Form, Slot};

pub(super) const fn contains(op: u16) -> bool {
    matches!(op,0x312|0x313|0x316|0x317|0x32a..=0x32d|0x36e|0x371..=0x373|0x378..=0x37b|0x37e|0x3c2|0x3c4..=0x3c6|0x3d6|0x3e7)
}
pub(super) const fn shift(op: u16) -> bool {
    matches!(op, 0x371..=0x373)
}
pub(super) const fn tail(op: u16) -> bool {
    matches!(op, 0x3c2 | 0x3c4 | 0x3c6)
}
pub(super) const fn gpr_rm(op: u16, pp: u8) -> bool {
    matches!(op, 0x32a | 0x36e | 0x3c4) || op == 0x37b && pp >= 2 || op == 0x37e && pp == 1
}
pub(super) const fn gpr_reg(op: u16, pp: u8) -> bool {
    matches!(op, 0x32c | 0x32d | 0x3c5) || matches!(op, 0x378 | 0x379) && pp >= 2
}
fn has_gpr(op: u16, g: u8) -> bool {
    gpr_reg(op, g & 3) || gpr_rm(op, g & 3)
}
pub(super) fn group(op: u16, pp: u8, w: bool, mr: u8, mode: u32) -> Result<u8> {
    if matches!(op, 0x312 | 0x316) && pp == 0 {
        if w {
            return Err(Error::Invalid);
        }
        // W=0, pp=0 register and memory forms have distinct mnemonics.
        return Ok(if mr >= 0xc0 { 12 } else { 8 });
    }
    let ignore = op == 0x371
        || op == 0x373 && matches!((mr >> 3) & 7, 3 | 7)
        || mode != 64 && has_gpr(op, pp);
    Ok(8 | pp | (u8::from(w && !ignore) << 2))
}
pub(super) fn scalar(op: u16, g: u8) -> bool {
    match op {
        0x312 | 0x316 => g & 3 < 2,
        0x313 | 0x317 | 0x32a | 0x32c | 0x32d | 0x36e | 0x37e | 0x3c4 | 0x3c5 | 0x3d6 => true,
        0x378 | 0x379 | 0x37b | 0x3c2 => g & 3 >= 2,
        _ => false,
    }
}
enum Exceptions {
    None,
    Ignored,
    Sae,
    Round,
}
fn exceptions(op: u16, g: u8) -> Exceptions {
    match (op, g) {
        (0x32a | 0x37b, 11) | (0x37a, 10) => Exceptions::Ignored,
        (0x32c | 0x378 | 0x3c2, _) | (0x37a, 9 | 13) => Exceptions::Sae,
        (0x32a | 0x32d | 0x379..=0x37b, _) => Exceptions::Round,
        _ => Exceptions::None,
    }
}
pub(super) fn length(op: u16, g: u8, p2: u8, register: bool, mods: &mut u64) -> Result<u8> {
    let ll = (p2 >> 5) & 3;
    if p2 & 16 != 0 {
        if register {
            let rc = match exceptions(op, g) {
                Exceptions::None => return Err(Error::Invalid),
                // All 32-bit integers convert to f64 exactly. Preserve the
                // original prefix for replay but expose no active RC.
                Exceptions::Ignored => 0,
                Exceptions::Sae => 5,
                Exceptions::Round => ll + 1,
            };
            *mods |= u64::from(rc) << 21;
            return Ok(if scalar(op, g) { 16 } else { 64 });
        }
        *mods |= BROADCAST;
    }
    let lig = matches!(op, 0x32a | 0x32c | 0x32d | 0x378 | 0x379 | 0x37b | 0x3c2) && scalar(op, g);
    if ll == 3 {
        return Err(Error::Invalid);
    }
    Ok(if lig { 16 } else { 16 << ll })
}
pub(super) fn form(op: u16, g: u8, size: u8, subop: u8) -> Result<Form> {
    use Slot::*;
    if !matches!(size, 16 | 32 | 64) || scalar(op, g) && size != 16 || !shift(op) && subop != 0 {
        return Err(Error::Operand);
    }
    let gpr = if g & 4 == 0 { 4 } else { 8 };
    let short = (size / 2).max(16);
    let load = [Reg(size), Rm(size), Empty];
    let store = [Rm(size), Reg(size), Empty];
    let full = [Reg(size), VSource, Rm(size)];
    let widen = [Reg(size), Rm(short), Empty];
    let narrow = [Reg(short), Rm(size), Empty];
    let from_gp = [Reg(16), VSource, Rm(gpr)];
    let to_gp = [Reg(gpr), Rm(16), Empty];
    let (name, slots) = match (op, g) {
        (0x312, 8) => ("vmovlps", full),
        (0x312, 12) => ("vmovhlps", full),
        (0x312, 13) => ("vmovlpd", full),
        (0x312, 10) => ("vmovsldup", load),
        (0x312, 15) => ("vmovddup", load),
        (0x313, 8) => ("vmovlps", store),
        (0x313, 13) => ("vmovlpd", store),
        (0x316, 8) => ("vmovhps", full),
        (0x316, 12) => ("vmovlhps", full),
        (0x316, 13) => ("vmovhpd", full),
        (0x316, 10) => ("vmovshdup", load),
        (0x317, 8) => ("vmovhps", store),
        (0x317, 13) => ("vmovhpd", store),
        (0x32a, 10 | 14) => ("vcvtsi2ss", from_gp),
        (0x32a, 11 | 15) => ("vcvtsi2sd", from_gp),
        (0x32b, 8) => ("vmovntps", store),
        (0x32b, 13) => ("vmovntpd", store),
        (0x32c, 10 | 14) => ("vcvttss2si", to_gp),
        (0x32c, 11 | 15) => ("vcvttsd2si", to_gp),
        (0x32d, 10 | 14) => ("vcvtss2si", to_gp),
        (0x32d, 11 | 15) => ("vcvtsd2si", to_gp),
        (0x36e, 9 | 13) => (
            if g == 9 { "vmovd" } else { "vmovq" },
            [Reg(16), Rm(gpr), Empty],
        ),
        (0x371..=0x373, 9 | 13) => {
            let name = match (op, g, subop) {
                (0x371, 9, 2) => "vpsrlw",
                (0x371, 9, 4) => "vpsraw",
                (0x371, 9, 6) => "vpsllw",
                (0x372, 9, 0) => "vprord",
                (0x372, 13, 0) => "vprorq",
                (0x372, 9, 1) => "vprold",
                (0x372, 13, 1) => "vprolq",
                (0x372, 9, 2) => "vpsrld",
                (0x372, 9, 4) => "vpsrad",
                (0x372, 13, 4) => "vpsraq",
                (0x372, 9, 6) => "vpslld",
                (0x373, 13, 2) => "vpsrlq",
                (0x373, 9, 3) => "vpsrldq",
                (0x373, 13, 6) => "vpsllq",
                (0x373, 9, 7) => "vpslldq",
                _ => return Err(Error::Unsupported),
            };
            (name, [VSource, Rm(size), Unsigned(1)])
        }
        (0x378, 8) => ("vcvttps2udq", load),
        (0x378, 12) => ("vcvttpd2udq", narrow),
        (0x378, 9) => ("vcvttps2uqq", widen),
        (0x378, 13) => ("vcvttpd2uqq", load),
        (0x378, 10 | 14) => ("vcvttss2usi", to_gp),
        (0x378, 11 | 15) => ("vcvttsd2usi", to_gp),
        (0x379, 8) => ("vcvtps2udq", load),
        (0x379, 12) => ("vcvtpd2udq", narrow),
        (0x379, 9) => ("vcvtps2uqq", widen),
        (0x379, 13) => ("vcvtpd2uqq", load),
        (0x379, 10 | 14) => ("vcvtss2usi", to_gp),
        (0x379, 11 | 15) => ("vcvtsd2usi", to_gp),
        (0x37a, 9) => ("vcvttps2qq", widen),
        (0x37a, 13) => ("vcvttpd2qq", load),
        (0x37a, 10) => ("vcvtudq2pd", widen),
        (0x37a, 14) => ("vcvtuqq2pd", load),
        (0x37a, 11) => ("vcvtudq2ps", load),
        (0x37a, 15) => ("vcvtuqq2ps", narrow),
        (0x37b, 9) => ("vcvtps2qq", widen),
        (0x37b, 13) => ("vcvtpd2qq", load),
        (0x37b, 10 | 14) => ("vcvtusi2ss", from_gp),
        (0x37b, 11 | 15) => ("vcvtusi2sd", from_gp),
        (0x37e, 9 | 13) => (
            if g == 9 { "vmovd" } else { "vmovq" },
            [Rm(gpr), Reg(16), Empty],
        ),
        (0x37e, 10) => ("vmovd", load),
        (0x37e, 14) => ("vmovq", load),
        (0x3c2, 8 | 13 | 10 | 15) => (
            ["vcmpps", "vcmppd", "vcmpss", "vcmpsd"][(g & 3) as usize],
            [Mask, VSource, Rm(size)],
        ),
        (0x3c4, 9 | 13) => ("vpinsrw", from_gp),
        (0x3c5, 9 | 13) => ("vpextrw", [Reg(gpr), Rm(16), Unsigned(1)]),
        (0x3c6, 8) => ("vshufps", full),
        (0x3c6, 13) => ("vshufpd", full),
        (0x3d6, 9) => ("vmovd", store),
        (0x3d6, 13) => ("vmovq", store),
        (0x3e7, 9) => ("vmovntdq", store),
        _ => return Err(Error::Unsupported),
    };
    Ok(Form {
        op,
        g,
        size,
        name,
        slots,
        subop,
    })
}
fn bw(f: Form) -> bool {
    matches!(f.op, 0x371 | 0x3c4 | 0x3c5) || f.op == 0x373 && f.g == 9
}
pub(super) fn requires(f: Form) -> u64 {
    let mut bits = AVX512F;
    if !scalar(f.op, f.g) && f.size < 64 {
        bits |= AVX512VL;
    }
    if bw(f) {
        bits |= AVX512BW;
    }
    if matches!((f.op, f.g), (0x378..=0x37b, 9 | 13) | (0x37a, 14 | 15)) {
        bits |= AVX512DQ;
    }
    bits
}
pub(super) fn widens(op: u16, g: u8) -> bool {
    matches!((op, g & 7), (0x378..=0x37b, 1) | (0x37a, 2))
}
pub(super) fn memory_size(f: Form, mods: u64) -> u8 {
    if mods & BROADCAST != 0 {
        return if f.g & 4 == 0 { 4 } else { 8 };
    }
    match (f.op, f.g) {
        (0x37e, 10) | (0x3d6, 9) => 4,
        (0x312 | 0x313 | 0x316 | 0x317, 8 | 13) | (0x37e, 14) | (0x3d6, 13) => 8,
        (0x312, 15) if f.size == 16 => 8,
        (0x3c4, _) => 2,
        (0x32a | 0x37b, 10 | 11 | 14 | 15) | (0x36e | 0x37e, 9 | 13) => {
            if f.g & 4 == 0 {
                4
            } else {
                8
            }
        }
        _ if scalar(f.op, f.g) => {
            if f.g & 1 == 0 {
                4
            } else {
                8
            }
        }
        _ if widens(f.op, f.g) => f.size / 2,
        _ => f.size,
    }
}
pub(super) fn validate(f: Form, p: Profile, mods: u64) -> Result<()> {
    let rc = evex::rc(mods);
    let scalar = scalar(f.op, f.g);
    let maskable =
        f.op == 0x3c2 || !scalar && !matches!(f.op, 0x32b | 0x3e7) && !(f.op == 0x373 && f.g == 9);
    let bcst = !scalar && matches!(f.op, 0x372 | 0x373 | 0x378..=0x37b | 0x3c2 | 0x3c6) && !bw(f);
    if mods & EVEX == 0
        || mods & (NDD | NF | REX2 | LOCK) != 0
        || has_gpr(f.op, f.g) && p.mode != 64 && f.g & 4 != 0
        || mods & ZEROING != 0 && (mods & MASK == 0 || f.op == 0x3c2)
        || mods & MASK != 0 && !maskable
        || mods & BROADCAST != 0 && (!bcst || rc != 0)
        || rc != 0
            && (!scalar && f.size != 64
                || !matches!(
                    (exceptions(f.op, f.g), rc),
                    (Exceptions::Sae, 5) | (Exceptions::Round, 1..=4)
                ))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
pub(super) fn check_memory(f: Form, ops: &[Operand<'_>], mods: u64) -> Result<()> {
    evex::check_memory(ops, mods)?;
    let memory = ops.iter().any(|a| matches!(a, Operand::Mem(_)));
    match (f.op, f.g) {
        (0x312 | 0x316, 8 | 13) | (0x313 | 0x317 | 0x32b | 0x3e7, _) if !memory => {
            return Err(Error::Invalid);
        }
        (0x312 | 0x316, 12) | (0x3c5, _) if memory => return Err(Error::Invalid),
        _ => {}
    }
    Ok(())
}
pub(super) fn effects(i: &Instruction<'_>) -> Effects {
    let merge =
        forms::key(i.code) != 0x3c2 && i.modifiers & MASK != 0 && i.modifiers & ZEROING == 0;
    Effects {
        reads: ((1u8 << i.operands().len()) - 1) & if merge { 255 } else { 254 },
        writes: 1,
        ..Effects::default()
    }
}

/// Exact-form builders for EVEX moves, conversions, immediate shifts,
/// comparisons and shuffles. Bits denotes the wider vector width.
#[cfg(feature = "encode")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Evex0f(u8, u8, u8);
#[cfg(feature = "encode")]
impl Evex0f {
    /// `vmovlps`, map 0F opcode 12h.
    pub const MOVLPS: Self = Self(0x12, 8, 0);
    /// `vmovhlps`, map 0F opcode 12h.
    pub const MOVHLPS: Self = Self(0x12, 12, 0);
    /// `vmovlpd`, map 0F opcode 12h.
    pub const MOVLPD: Self = Self(0x12, 13, 0);
    /// `vmovsldup`, map 0F opcode 12h.
    pub const MOVSLDUP: Self = Self(0x12, 10, 0);
    /// `vmovddup`, map 0F opcode 12h.
    pub const MOVDDUP: Self = Self(0x12, 15, 0);
    /// `vmovlps` storing to memory, map 0F opcode 13h.
    pub const MOVLPS_STORE: Self = Self(0x13, 8, 0);
    /// `vmovlpd` storing to memory, map 0F opcode 13h.
    pub const MOVLPD_STORE: Self = Self(0x13, 13, 0);
    /// `vmovhps`, map 0F opcode 16h.
    pub const MOVHPS: Self = Self(0x16, 8, 0);
    /// `vmovlhps`, map 0F opcode 16h.
    pub const MOVLHPS: Self = Self(0x16, 12, 0);
    /// `vmovhpd`, map 0F opcode 16h.
    pub const MOVHPD: Self = Self(0x16, 13, 0);
    /// `vmovshdup`, map 0F opcode 16h.
    pub const MOVSHDUP: Self = Self(0x16, 10, 0);
    /// `vmovhps` storing to memory, map 0F opcode 17h.
    pub const MOVHPS_STORE: Self = Self(0x17, 8, 0);
    /// `vmovhpd` storing to memory, map 0F opcode 17h.
    pub const MOVHPD_STORE: Self = Self(0x17, 13, 0);
    /// `vcvtsi2ss`, map 0F opcode 2Ah.
    pub const CVTSI2SS: Self = Self(0x2a, 10, 0);
    /// `vcvtsi2sd`, map 0F opcode 2Ah.
    pub const CVTSI2SD: Self = Self(0x2a, 11, 0);
    /// `vmovntps`, map 0F opcode 2Bh.
    pub const MOVNTPS: Self = Self(0x2b, 8, 0);
    /// `vmovntpd`, map 0F opcode 2Bh.
    pub const MOVNTPD: Self = Self(0x2b, 13, 0);
    /// `vcvttss2si`, map 0F opcode 2Ch.
    pub const CVTTSS2SI: Self = Self(0x2c, 10, 0);
    /// `vcvttsd2si`, map 0F opcode 2Ch.
    pub const CVTTSD2SI: Self = Self(0x2c, 11, 0);
    /// `vcvtss2si`, map 0F opcode 2Dh.
    pub const CVTSS2SI: Self = Self(0x2d, 10, 0);
    /// `vcvtsd2si`, map 0F opcode 2Dh.
    pub const CVTSD2SI: Self = Self(0x2d, 11, 0);
    /// `vmovd`, map 0F opcode 6Eh.
    pub const MOVD: Self = Self(0x6e, 9, 0);
    /// `vmovq` from a general register, map 0F opcode 6Eh.
    pub const MOVQ_FROM_GPR: Self = Self(0x6e, 13, 0);
    /// `vpsrlw`, map 0F opcode 71h.
    pub const PSRLW: Self = Self(0x71, 9, 2);
    /// `vpsraw`, map 0F opcode 71h.
    pub const PSRAW: Self = Self(0x71, 9, 4);
    /// `vpsllw`, map 0F opcode 71h.
    pub const PSLLW: Self = Self(0x71, 9, 6);
    /// `vprord`, map 0F opcode 72h.
    pub const PRORD: Self = Self(0x72, 9, 0);
    /// `vprorq`, map 0F opcode 72h.
    pub const PRORQ: Self = Self(0x72, 13, 0);
    /// `vprold`, map 0F opcode 72h.
    pub const PROLD: Self = Self(0x72, 9, 1);
    /// `vprolq`, map 0F opcode 72h.
    pub const PROLQ: Self = Self(0x72, 13, 1);
    /// `vpsrld`, map 0F opcode 72h.
    pub const PSRLD: Self = Self(0x72, 9, 2);
    /// `vpsrad`, map 0F opcode 72h.
    pub const PSRAD: Self = Self(0x72, 9, 4);
    /// `vpsraq`, map 0F opcode 72h.
    pub const PSRAQ: Self = Self(0x72, 13, 4);
    /// `vpslld`, map 0F opcode 72h.
    pub const PSLLD: Self = Self(0x72, 9, 6);
    /// `vpsrlq`, map 0F opcode 73h.
    pub const PSRLQ: Self = Self(0x73, 13, 2);
    /// `vpsrldq`, map 0F opcode 73h.
    pub const PSRLDQ: Self = Self(0x73, 9, 3);
    /// `vpsllq`, map 0F opcode 73h.
    pub const PSLLQ: Self = Self(0x73, 13, 6);
    /// `vpslldq`, map 0F opcode 73h.
    pub const PSLLDQ: Self = Self(0x73, 9, 7);
    /// `vcvttps2udq`, map 0F opcode 78h.
    pub const CVTTPS2UDQ: Self = Self(0x78, 8, 0);
    /// `vcvttpd2udq`, map 0F opcode 78h.
    pub const CVTTPD2UDQ: Self = Self(0x78, 12, 0);
    /// `vcvttps2uqq`, map 0F opcode 78h.
    pub const CVTTPS2UQQ: Self = Self(0x78, 9, 0);
    /// `vcvttpd2uqq`, map 0F opcode 78h.
    pub const CVTTPD2UQQ: Self = Self(0x78, 13, 0);
    /// `vcvttss2usi`, map 0F opcode 78h.
    pub const CVTTSS2USI: Self = Self(0x78, 10, 0);
    /// `vcvttsd2usi`, map 0F opcode 78h.
    pub const CVTTSD2USI: Self = Self(0x78, 11, 0);
    /// `vcvtps2udq`, map 0F opcode 79h.
    pub const CVTPS2UDQ: Self = Self(0x79, 8, 0);
    /// `vcvtpd2udq`, map 0F opcode 79h.
    pub const CVTPD2UDQ: Self = Self(0x79, 12, 0);
    /// `vcvtps2uqq`, map 0F opcode 79h.
    pub const CVTPS2UQQ: Self = Self(0x79, 9, 0);
    /// `vcvtpd2uqq`, map 0F opcode 79h.
    pub const CVTPD2UQQ: Self = Self(0x79, 13, 0);
    /// `vcvtss2usi`, map 0F opcode 79h.
    pub const CVTSS2USI: Self = Self(0x79, 10, 0);
    /// `vcvtsd2usi`, map 0F opcode 79h.
    pub const CVTSD2USI: Self = Self(0x79, 11, 0);
    /// `vcvttps2qq`, map 0F opcode 7Ah.
    pub const CVTTPS2QQ: Self = Self(0x7a, 9, 0);
    /// `vcvttpd2qq`, map 0F opcode 7Ah.
    pub const CVTTPD2QQ: Self = Self(0x7a, 13, 0);
    /// `vcvtudq2pd`, map 0F opcode 7Ah.
    pub const CVTUDQ2PD: Self = Self(0x7a, 10, 0);
    /// `vcvtuqq2pd`, map 0F opcode 7Ah.
    pub const CVTUQQ2PD: Self = Self(0x7a, 14, 0);
    /// `vcvtudq2ps`, map 0F opcode 7Ah.
    pub const CVTUDQ2PS: Self = Self(0x7a, 11, 0);
    /// `vcvtuqq2ps`, map 0F opcode 7Ah.
    pub const CVTUQQ2PS: Self = Self(0x7a, 15, 0);
    /// `vcvtps2qq`, map 0F opcode 7Bh.
    pub const CVTPS2QQ: Self = Self(0x7b, 9, 0);
    /// `vcvtpd2qq`, map 0F opcode 7Bh.
    pub const CVTPD2QQ: Self = Self(0x7b, 13, 0);
    /// `vcvtusi2ss`, map 0F opcode 7Bh.
    pub const CVTUSI2SS: Self = Self(0x7b, 10, 0);
    /// `vcvtusi2sd`, map 0F opcode 7Bh.
    pub const CVTUSI2SD: Self = Self(0x7b, 11, 0);
    /// `vmovd` to a general register or memory, map 0F opcode 7Eh.
    pub const MOVD_STORE: Self = Self(0x7e, 9, 0);
    /// `vmovq` to a general register, map 0F opcode 7Eh.
    pub const MOVQ_TO_GPR: Self = Self(0x7e, 13, 0);
    /// `vmovq` into a vector register, with F3, map 0F opcode 7Eh.
    pub const MOVQ: Self = Self(0x7e, 14, 0);
    /// `vcmpps`, map 0F opcode C2h.
    pub const CMPPS: Self = Self(0xc2, 8, 0);
    /// `vcmppd`, map 0F opcode C2h.
    pub const CMPPD: Self = Self(0xc2, 13, 0);
    /// `vcmpss`, map 0F opcode C2h.
    pub const CMPSS: Self = Self(0xc2, 10, 0);
    /// `vcmpsd`, map 0F opcode C2h.
    pub const CMPSD: Self = Self(0xc2, 15, 0);
    /// `vpinsrw`, map 0F opcode C4h.
    pub const PINSRW: Self = Self(0xc4, 9, 0);
    /// `vpextrw`, map 0F opcode C5h.
    pub const PEXTRW: Self = Self(0xc5, 9, 0);
    /// `vshufps`, map 0F opcode C6h.
    pub const SHUFPS: Self = Self(0xc6, 8, 0);
    /// `vshufpd`, map 0F opcode C6h.
    pub const SHUFPD: Self = Self(0xc6, 13, 0);
    /// `vmovq` from a vector register, map 0F opcode D6h.
    pub const MOVQ_STORE: Self = Self(0xd6, 13, 0);
    /// `vmovntdq`, map 0F opcode E7h.
    pub const MOVNTDQ: Self = Self(0xe7, 9, 0);

    /// Build the form with `bits` (128, 256 or 512), operands `ops` in
    /// Intel order and the decorators of `options`. Returns
    /// [`Error::Operand`] for another width, and an error for operands or
    /// decorators the form does not accept.
    pub fn build(
        self,
        p: Profile,
        bits: u16,
        ops: &[Operand<'_>],
        options: EvexOptions,
    ) -> Result<Instruction<'static>> {
        if !matches!(bits, 128 | 256 | 512) {
            return Err(Error::Operand);
        }
        let op = 0x300 | u16::from(self.0);
        let mut g = self.1;
        if has_gpr(op, g) && !matches!(op, 0x36e | 0x37e) {
            let index = if gpr_reg(op, g & 3) { 0 } else { 2 };
            let wide = match ops.get(index) {
                Some(Operand::Reg(id)) => Register::from_id(*id)?.bits() == 64,
                Some(Operand::Mem(m)) => m.width == 64,
                _ => return Err(Error::Operand),
            };
            g |= u8::from(wide) << 2;
        }
        construct::make_with_subop(
            p,
            op,
            g,
            (bits / 8) as u8,
            options.modifiers()?,
            ops,
            self.2,
        )
    }
}
