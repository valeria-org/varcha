//! Lane transfers, copies, and immediate broadcasts.
use super::*;
use float::FpView as View;

fn modified(w: u32) -> bool {
    w & 0x9ff8_0400 == 0x0f00_0400
}

fn high_move(w: u32) -> bool {
    w & 0xfffe_fc00 == 0x9eae_0000
}

pub(super) fn matches(w: u32) -> bool {
    w & 0x9fe0_8400 == 0x0e00_0400 || w & 0xffe0_fc00 == 0x5e00_0400 || modified(w) || high_move(w)
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    if i.profile.options & NO_FP != 0 {
        return Err(Error::Unsupported);
    }
    if high_move(w) {
        let to_v = w >> 16 & 1 != 0;
        let (a, b) = if to_v {
            (View::V2D.op(w), Reg(gp(w >> 5 & 31, true, false)))
        } else {
            (Reg(gp(w & 31, true, false)), View::V2D.op(w >> 5))
        };
        set(
            i,
            w & 0xffff_fc00,
            "fmov",
            &[a, b, Imm(1)],
            2 | u8::from(to_v),
            1,
        );
        return Ok(());
    }
    if i.profile.options & NO_ASIMD != 0 {
        return Err(Error::Unsupported);
    }
    if modified(w) {
        return immediate(i, w);
    }
    let q = w >> 30 & 1 != 0;
    let both = w >> 29 & 1 != 0;
    let field = w >> 16 & 31;
    let size = field.trailing_zeros();
    if size > 3 {
        return Err(Error::Invalid);
    }
    let imm4 = w >> 11 & 15;
    let idx = Imm((field >> (size + 1)) as u64);
    let view = View::vector(size, true);
    let src = view.op(w >> 5);
    let dst = view.op(w);
    let code = (w & 0xffe0_fc00) | (1 << (size + 16));
    if both {
        if !q {
            return Err(Error::Unsupported);
        }
        i.modifiers |= u64::from(imm4 & ((1 << size) - 1)) << 32;
        set(
            i,
            code & !0x7800,
            "ins",
            &[dst, src, idx, Imm((imm4 >> size) as u64)],
            3,
            1,
        );
    } else {
        match imm4 {
            0 if w >> 28 & 1 != 0 => {
                set(i, code, "dup", &[View::scalar(size).op(w), src, idx], 2, 1)
            }
            0 if q || size < 3 => set(
                i,
                code,
                "dup",
                &[View::vector(size, q).op(w), src, idx],
                2,
                1,
            ),
            1 if q || size < 3 => {
                i.modifiers |= u64::from(field & !(1 << size)) << 32;
                let from = Reg(gp(w >> 5 & 31, size == 3, false));
                set(i, code, "dup", &[View::vector(size, q).op(w), from], 2, 1);
            }
            3 if q => {
                let from = Reg(gp(w >> 5 & 31, size == 3, false));
                set(i, code, "ins", &[dst, from, idx], 3, 1);
            }
            5 if size < 2 + u32::from(q) => {
                set(
                    i,
                    code,
                    "smov",
                    &[Reg(gp(w & 31, q, false)), src, idx],
                    2,
                    1,
                );
            }
            7 if q == (size == 3) => {
                set(
                    i,
                    code,
                    "umov",
                    &[Reg(gp(w & 31, q, false)), src, idx],
                    2,
                    1,
                );
            }
            _ => return Err(Error::Invalid),
        }
    }
    Ok(())
}

fn immediate(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let q = w >> 30 & 1 != 0;
    let op = (w >> 29 & 1) as usize;
    let mode = w >> 12 & 15;
    let half = w >> 11 & 1 != 0;
    if half && (mode != 15 || op != 0 || i.profile.options & FP16 == 0) {
        return Err(Error::Unsupported);
    }
    let imm8 = w >> 11 & 0xe0 | w >> 5 & 31;
    let mut code = w & 0xfff8_fc00;
    let mut shift = Operand::None;
    let mut reads = 0;
    let (name, view, value) = match mode {
        0..=13 => {
            let (size, bits, amount) = match mode {
                0..=7 => (2, 6, (mode >> 1) * 8),
                8..=11 => (1, 2, (mode >> 1 & 1) * 8),
                _ => (2, 1, (mode - 11) * 8),
            };
            shift = Imm(amount as u64);
            code &= !(bits << 12);
            let name = if mode < 12 && mode & 1 == 1 {
                reads = 1;
                ["orr", "bic"][op]
            } else {
                ["movi", "mvni"][op]
            };
            (name, View::vector(size, q), imm8 as u64)
        }
        14 if op == 0 => ("movi", View::vector(0, q), imm8 as u64),
        14 => {
            let mut value = 0;
            for byte in 0..8 {
                if imm8 >> byte & 1 != 0 {
                    value |= 255u64 << (8 * byte);
                }
            }
            ("movi", if q { View::V2D } else { View::D }, value)
        }
        _ => {
            if op == 1 && !q {
                return Err(Error::Invalid);
            }
            let (size, ty) = if half {
                (1, 3)
            } else if op == 1 {
                (3, 1)
            } else {
                (2, 0)
            };
            ("fmov", View::vector(size, q), float::expand(imm8, ty))
        }
    };
    set(i, code, name, &[view.op(w), Imm(value), shift], reads, 1);
    Ok(())
}

#[cfg(feature = "encode")]
fn immediate_bits(i: &Instruction<'_>) -> Result<u32> {
    let [a, b, c, ..] = i.operands;
    let Imm(value) = b else {
        return Err(Error::Operand);
    };
    let op = i.code;
    let mode = op >> 12 & 15;
    let mut bits = op | r(a)?;
    let field = match mode {
        15 => {
            let ty = if op >> 11 & 1 != 0 { 3 } else { op >> 29 & 1 };
            float::compress(value, ty)?
        }
        14 if op >> 29 & 1 != 0 => {
            let mut field = 0;
            for (k, b) in value.to_le_bytes().into_iter().enumerate() {
                match b {
                    0 => (),
                    255 => field |= 1 << k,
                    _ => return Err(Error::Range),
                }
            }
            field
        }
        _ => {
            if mode != 14 {
                let amount = imm(c)?;
                let selector = match mode {
                    0 | 1 if matches!(amount, 0 | 8 | 16 | 24) => amount / 4,
                    8 | 9 if matches!(amount, 0 | 8) => amount / 4,
                    12 if matches!(amount, 8 | 16) => amount / 8 - 1,
                    _ => return Err(Error::Range),
                };
                bits |= selector << 12;
            }
            if value > 255 {
                return Err(Error::Range);
            }
            value as u32
        }
    };
    Ok(bits | (field & 0xe0) << 11 | (field & 31) << 5)
}

#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>) -> Result<u32> {
    let op = i.code;
    if modified(op) {
        return immediate_bits(i);
    }
    let [a, b, c, d, _] = i.operands;
    let mut word = op | r(a)? | r(b)? << 5;
    let ignored = ((i.modifiers & COPY_UNUSED) >> 32) as u32;
    if high_move(op) {
        return Ok(word);
    }
    if op >> 29 & 1 == 0 && op >> 11 & 15 == 1 {
        return Ok(word | ignored << 16);
    }
    let size = (op >> 16 & 31).trailing_zeros();
    if size > 3 {
        return Err(Error::Operand);
    }
    let lane = |operand| {
        let k = imm(operand)?;
        if k >= 16 >> size {
            return Err(Error::Range);
        }
        Ok(k << size)
    };
    word |= lane(c)? << 17;
    if op >> 29 & 1 != 0 {
        word |= (lane(d)? | ignored) << 11;
    }
    Ok(word)
}
