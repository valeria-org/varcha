//! POOL32F, POOL32Fxf, FP memory transfers and POOL32I branches.
//! Each selector maps the microMIPS wire fields to the corresponding
//! COP1 or COP1X semantic operation. The public form ID stays in microMIPS
//! bit order and can be used without the original bytes.
use super::*;

#[cfg(feature = "asm")]
const F: u32 = 0x5400_0000;
const COP: u32 = 0x4400_0000;
const X: u32 = 0x4c00_0000;
const fn fmt(k: u32) -> u32 {
    COP | k << 21
}
const S: u32 = fmt(16);
const D: u32 = fmt(17);
const PS: u32 = fmt(22);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Layout {
    Three,
    Unary,
    Reversed,
    Transfer,
    Compare,
    MoveCc,
    MoveGpr,
    Indexed,
    Fused,
    Align,
    MemOffset,
    LegacyBranch,
    CompactBranch,
}
use Layout::*;

impl Layout {
    fn fixed(self, w: u32) -> u32 {
        w & match self {
            Three | Indexed => 0xfc00_07ff,
            Unary | Reversed | Transfer => 0xfc00_ffff,
            MoveGpr | MoveCc | Compare => 0xfc00_1fff,
            Fused | Align => 0xfc00_003f,
            MemOffset => 0xfc00_0000,
            LegacyBranch => 0xffe3_0000,
            CompactBranch => 0xffe0_0000,
        }
    }

    fn operands(self, w: u32, op: u32) -> u32 {
        let t = w >> 21 & 31;
        let s = w >> 16 & 31;
        let d = w >> 11 & 31;
        let cc = d >> 2;
        match self {
            Three => t << 16 | s << 11 | d << 6,
            Unary => t << 6 | s << 11,
            Reversed => s << 6 | t << 11,
            Transfer => t << 16 | s << 11,
            Compare => t << 16 | s << 11 | cc << 8,
            MoveCc => t << 6 | s << 11 | cc << 18,
            MoveGpr => t << 11 | s << 21 | cc << 18,
            Indexed => t << 16 | s << 21 | d << if op & 8 == 0 { 6 } else { 11 },
            Fused | Align => t << 16 | s << 11 | d << 6 | (w >> 6 & 31) << 21,
            MemOffset => t << 16 | s << 21 | w & 65535,
            LegacyBranch | CompactBranch => s << 16 | w & 65535,
        }
    }
}

pub(crate) fn matches(p: Profile, w: u32) -> bool {
    match w >> 26 {
        21 | 38 | 39 | 46 | 47 => true,
        16 => {
            if p.options & R6 == 0 {
                matches!(w >> 21 & 31, 28 | 29)
            } else {
                matches!(w >> 21 & 31, 8 | 9)
            }
        }
        _ => false,
    }
}

fn selector(p: Profile, w: u32) -> Result<(Layout, u32)> {
    let r6 = p.options & R6 != 0;
    let major = w >> 26;
    match major {
        16 if !r6 && w & 0x30000 == 0 => return Ok((LegacyBranch, fmt(8) | (w >> 21 & 1) << 16)),
        16 if r6 => return Ok((CompactBranch, fmt(if w & 1 << 21 == 0 { 9 } else { 13 }))),
        38 | 39 | 46 | 47 => {
            let op = match major {
                38 => 57,
                39 => 49,
                46 => 61,
                _ => 53,
            };
            return Ok((MemOffset, op << 26));
        }
        21 => {}
        _ => return Err(Error::Unsupported),
    }
    let low = w & 0xffff;
    let k = low & 63;
    let precision = |shift: u32| if w & 1 << shift == 0 { S } else { D };
    let format = |shift: u32| -> Result<u32> {
        match low >> shift & 3 {
            0 => Ok(S),
            1 => Ok(D),
            2 if !r6 => Ok(PS),
            _ => Err(Error::Unsupported),
        }
    };
    if k == 59 {
        return extension(low);
    }
    if k == 48 && low & 0x400 == 0 {
        return Ok((Three, format(8)? | low >> 6 & 3));
    }
    if r6 {
        let fp = precision(9);
        if matches!(k, 5 | 21) {
            return Ok((Three, fmt(if k == 5 { 20 } else { 21 }) | low >> 6 & 31));
        }
        if matches!(low & !512, 0x20 | 0x60) {
            return Ok((Reversed, fp | if low & 64 == 0 { 26 } else { 27 }));
        }
        let op = match low & 0x5ff {
            0x038 => 20,
            0x078 => 23,
            0x0b8 => 16,
            0x1b8 => 24,
            0x1f8 => 25,
            0x003 => 28,
            0x023 => 29,
            0x00b => 30,
            0x02b => 31,
            _ => return Err(Error::Unsupported),
        };
        return Ok((Three, fp | op));
    }
    if k == 60 && low & 0x1000 == 0 {
        return Ok((Compare, format(10)? | 48 | low >> 6 & 15));
    }
    if matches!(k, 1 | 2 | 9 | 10 | 17 | 18 | 33 | 34 | 41 | 42 | 49 | 50) {
        let prec = match k >> 3 & 3 {
            0 => 0,
            1 => 1,
            _ => 6,
        };
        let negated = u32::from(k & 2 != 0) << 4;
        return Ok((Fused, X | 32 | negated | (k >> 2 & 8) | prec));
    }
    if k == 25 {
        return Ok((Align, X | 30));
    }
    if matches!(low & 0x19ff, 0x20 | 0x60) {
        return Ok((MoveCc, format(9)? | 17 | (low >> 6 & 1) << 16));
    }
    if matches!(low & 0x4ff, 0x38 | 0x78) {
        return Ok((Three, format(8)? | if low & 64 == 0 { 19 } else { 18 }));
    }
    Ok(match low & 0x7ff {
        0x048 => (Indexed, X),
        0x088 => (Indexed, X | 8),
        0x0c8 => (Indexed, X | 1),
        0x108 => (Indexed, X | 9),
        0x148 => (Indexed, X | 5),
        0x188 => (Indexed, X | 13),
        0x1a0 => (Indexed, X | 15),
        0x080 | 0x0c0 | 0x100 | 0x140 => (Three, PS | (44 + ((low & 0x7ff) >> 6) - 2)),
        0x180 => (Three, S | 38),
        _ => return Err(Error::Unsupported),
    })
}

const TRANSFERS: [u32; 8] = [
    0x203b, 0x243b, 0x103b, 0x303b, 0x283b, 0x2c3b, 0x183b, 0x383b,
];
#[cfg(feature = "asm")]
const TO_SINGLE: [u32; 3] = [0x1b7b, 0x3b7b, 0x5b7b];
#[cfg(feature = "asm")]
const TO_DOUBLE: [u32; 3] = [0x137b, 0x337b, 0x537b];

fn extension(low: u32) -> Result<(Layout, u32)> {
    if let Some(k) = TRANSFERS.iter().position(|&x| x == low) {
        return Ok((Transfer, fmt(k as u32)));
    }
    let pair = low & 0x1fff;
    if matches!(pair, 0x017b | 0x097b) {
        return Ok((MoveGpr, 1 | (low >> 11 & 1) << 16));
    }
    if low & 0x8000 != 0 {
        return Err(Error::Unsupported);
    }
    let sd = if low & 0x4000 == 0 { S } else { D };
    let spec = (low >> 13) as usize;
    let op = match low & 0x3fff {
        0x013b => sd | 37,
        0x093b => sd | 36,
        0x023b => sd | 22,
        0x0a3b => sd | 4,
        0x123b => sd | 21,
        0x033b | 0x0b3b | 0x133b | 0x1b3b | 0x233b | 0x2b3b | 0x333b | 0x3b3b => {
            sd | 8 | (low >> 9 & 4) | (3 - (low >> 12 & 3))
        }
        _ if spec < 3 => match pair {
            0x007b | 0x037b | 0x0b7b => {
                let ty = [S, D, PS][spec];
                ty | match pair {
                    0x007b => 6,
                    0x037b => 5,
                    _ => 7,
                }
            }
            0x137b => [S, fmt(20), fmt(21)][spec] | 33,
            0x1b7b => [D, fmt(20), fmt(21)][spec] | 32,
            _ if low == 0x213b => PS | 40,
            _ if low == 0x293b => PS | 32,
            _ => return Err(Error::Unsupported),
        },
        _ => return Err(Error::Unsupported),
    };
    Ok((Unary, op))
}

#[inline]
pub(crate) fn project_nonbranch(p: Profile, w: u32) -> Option<(u32, u32)> {
    let (layout, op) = selector(p, w).ok()?;
    if matches!(layout, LegacyBranch | CompactBranch) {
        return None;
    }
    Some((layout.fixed(w), op | layout.operands(w, op)))
}

// The semantic COP1/COP1X operation is shared with the standard
// decoder. This projection needs no source bytes or variable operands.
pub(crate) fn standard_key(p: Profile, code: u32) -> Option<u32> {
    let (layout, key) = selector(p, code).ok()?;
    (layout.fixed(code) == code).then_some(key)
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let (layout, op) = selector(i.profile, w)?;
    fp::decode(i, op | layout.operands(w, op))?;
    i.code = layout.fixed(w);
    if matches!(layout, LegacyBranch | CompactBranch) {
        i.operands[1] = relative(i, w, 16, 1);
        if layout == CompactBranch {
            i.mnemonic = if w & 1 << 21 == 0 {
                "bc1eqzc"
            } else {
                "bc1nezc"
            };
            i.modifiers = i.modifiers & !DELAYED | COMPACT;
        }
    }
    Ok(())
}

#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>, ip: u64) -> Result<u32> {
    use crate::encoder::{cc, f};
    let (layout, op) = selector(i.profile, i.code)?;
    let [a, b, c, d, ..] = i.operands;
    let regs = match layout {
        Three => {
            let t = if matches!(op & 63, 18 | 19) && matches!(op >> 21 & 31, 16 | 17 | 22) {
                r(c)?
            } else {
                f(c)?
            };
            t << 21 | f(b)? << 16 | f(a)? << 11
        }
        Unary => f(a)? << 21 | f(b)? << 16,
        Reversed => f(b)? << 21 | f(a)? << 16,
        Transfer => {
            let n = if matches!(op >> 21 & 31, 2 | 6) {
                let Reg(id @ 136..=167) = b else {
                    return Err(Error::Operand);
                };
                u32::from(id - 136)
            } else {
                f(b)?
            };
            r(a)? << 21 | n << 16
        }
        Compare => f(c)? << 21 | f(b)? << 16 | cc(a)? << 13,
        MoveCc => f(a)? << 21 | f(b)? << 16 | cc(c)? << 13,
        MoveGpr => r(a)? << 21 | r(b)? << 16 | cc(c)? << 13,
        Fused => f(d)? << 21 | f(c)? << 16 | f(a)? << 11 | f(b)? << 6,
        Align => f(c)? << 21 | f(b)? << 16 | f(a)? << 11 | r(d)? << 6,
        MemOffset | Indexed => {
            let Mem(m) = b else {
                return Err(Error::Operand);
            };
            let base = r(Reg(m.base))? << 16;
            if layout == MemOffset {
                base | f(a)? << 21 | signed(m.displacement, 16)?
            } else {
                let field = if op & 63 == 15 { u(a, 5)? } else { f(a)? };
                base | r(Reg(m.index))? << 21 | field << 11
            }
        }
        LegacyBranch | CompactBranch => {
            let s = if layout == LegacyBranch {
                cc(a)? << 2
            } else {
                f(a)?
            };
            s << 16 | displacement(i, b, ip.wrapping_add(4), 1, 16)?
        }
    };
    Ok(i.code | regs)
}

/// Translate only forms exposed by the common typed constructors. Other
/// exact forms can be rebuilt with fp_from_code or micro::from_code.
#[cfg(feature = "asm")]
pub(crate) fn typed(i: &Instruction<'_>) -> Result<Instruction<'static>> {
    let kind = i.code >> 21 & 31;
    let k = i.code & 63;
    let code = match kind {
        0..=7 => F | TRANSFERS[kind as usize],
        8 if i.modifiers & LIKELY == 0 => 0x4380_0000 | (i.code & 0x10000) << 5,
        9 => 0x4100_0000,
        13 => 0x4120_0000,
        16 | 17 | 20 | 21 | 22 => {
            let size = match kind {
                16 => 0,
                17 => 1,
                22 => 2,
                _ => kind - 19,
            };
            F | match k {
                0..=31 if matches!(kind, 20 | 21) => 5 | (kind & 1) << 4 | k << 6,
                0..=3 => 0x30 | size << 8 | k << 6,
                28..=31 => 3 | size << 9 | (k & 1) << 5 | (k & 2) << 2,
                32 => TO_SINGLE[if kind == 17 { 0 } else { size as usize }],
                33 => TO_DOUBLE[size as usize],
                36 | 37 => 0x13b | size << 14 | u32::from(k == 36) << 11,
                48..=63 => 0x3c | size << 10 | (k & 15) << 6,
                _ => return Err(Error::Unsupported),
            }
        }
        _ => return Err(Error::Unsupported),
    };
    from_code(i.profile, i.ip, code, i.operands())
}
