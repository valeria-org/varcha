use super::*;
use crate::encoder::{r, signed, u};

pub(crate) fn reg(o: Operand<'_>) -> Result<u32> {
    match o {
        Reg(n) if (FPR..FPR + 32).contains(&n) => Ok((n - FPR).into()),
        _ => Err(Error::Operand),
    }
}

pub(crate) fn word(i: &Instruction<'_>) -> Result<u32> {
    let code = i.code;
    let [t, a, b, c, ..] = i.operands;
    let fields = match code >> 26 {
        31 | 48..=55 | 57 | 61 => {
            let Mem(mem) = a else {
                return Err(Error::Operand);
            };
            let pair = matches!(code >> 26, 57 | 61);
            if pair && mem.displacement & 3 != 0 {
                return Err(Error::Alignment);
            }
            let low = if code >> 26 == 31 {
                r(Reg(mem.index))? << 11
            } else {
                signed(mem.displacement, 16)? as u32
            };
            reg(t)? << 21 | r(Reg(mem.base))? << 16 | low
        }
        59 | 63 => match describe(Op(code & !1), code & 1 != 0)?.0 {
            Unary => reg(t)? << 21 | reg(a)? << 11,
            Binary => reg(t)? << 21 | reg(a)? << 16 | reg(b)? << 11,
            Multiply => reg(t)? << 21 | reg(a)? << 16 | reg(b)? << 6,
            Ternary => reg(t)? << 21 | reg(a)? << 16 | reg(b)? << 6 | reg(c)? << 11,
            Compare => u(t, 3)? << 23 | reg(a)? << 16 | reg(b)? << 11,
            TestSqrt => u(t, 3)? << 23 | reg(a)? << 11,
            From => reg(t)? << 21,
            FromImmediate(bits) => reg(t)? << 21 | u(a, bits)? << 11,
            ToCr => u(t, 3)? << 23 | u(a, 3)? << 18,
            ToBit => u(t, 5)? << 21,
            ToField => u(t, 3)? << 23 | u(a, 4)? << 12 | u(b, 1)? << 16,
            ToFields => u(t, 8)? << 17 | reg(a)? << 11 | u(b, 1)? << 25 | u(c, 1)? << 16,
        },
        _ => return Err(Error::Unsupported),
    };
    Ok(code | fields)
}

/// Construct any scalar FP form using the same operands as decode.
/// For PC-relative prefixed storage, use `base: PC`, `target: Some(address)`
/// and zero displacement. The encoder computes the displacement at the new IP.
/// An omitted L,W on MTFSF or W on MTFSFI defaults to zero.
#[cfg(feature = "asm")]
pub fn assemble(
    p: Profile,
    ip: u64,
    op: Op,
    record: bool,
    operands: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    check(p, ip)?;
    if p.options & VLE != 0 {
        return Err(Error::Profile);
    }
    if record && !matches!(op.0 >> 26, 59 | 63) {
        return Err(Error::Invalid);
    }
    if operands.len() > 4 || operands.contains(&Operand::None) {
        return Err(Error::Operand);
    }
    let mut i = Instruction::new(p, ip, &[], op.0 | u32::from(record), "");
    i.operands[..operands.len()].copy_from_slice(operands);
    if operands.len() == 2 && matches!(op, MTFSF | MTFSFI) {
        i.operands[2] = Imm(0);
        if op == MTFSF {
            i.operands[3] = Imm(0);
        }
    }
    let mut out = Instruction::new(p, ip, &[], 0, "");
    if op.0 >> 26 == 1 {
        if p.options & POWER10 == 0 {
            return Err(Error::Unsupported);
        }
        if matches!(
            i.operands[1],
            Mem(Memory {
                target: Some(_),
                ..
            })
        ) {
            i.code |= 1;
        }
        let (prefix, suffix) = encoder::prefix(&i, ip)?;
        prefixed(&mut out, prefix, suffix)?;
        out.advance = 8;
    } else {
        classic(&mut out, word(&i)?)?;
        out.advance = 4;
    }
    if out.code != i.code || out.operands != i.operands {
        return Err(Error::Operand);
    }
    Ok(out)
}
