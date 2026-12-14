use super::*;

fn core(op: Operand<'_>) -> Result<u32> {
    match op {
        Reg(r @ 0..=14) => Ok(u32::from(r)),
        _ => Err(Error::Operand),
    }
}
fn reg(p: Precision, op: Operand<'_>, at: u32, top: u32) -> Result<u32> {
    let Reg(r) = op else {
        return Err(Error::Operand);
    };
    let (view, n) = fp_register(r).ok_or(Error::Operand)?;
    if view != p.view() {
        return Err(Error::Operand);
    }
    let n = u32::from(n);
    Ok(if p == F64 {
        (n & 15) << at | (n >> 4) << top
    } else {
        (n >> 1) << at | (n & 1) << top
    })
}
fn q(op: Operand<'_>) -> Result<u32> {
    let Reg(n @ 160..=175) = op else {
        return Err(Error::Operand);
    };
    Ok(u32::from(n - 160))
}

pub(super) fn word(i: &Instruction<'_>, ip: u64, f: Form) -> Result<u32> {
    if !f.bank_available(i) {
        return Err(Error::Profile);
    }
    if condition(i).is_some() && !f.predicable() {
        return Err(Error::Context);
    }
    let [a, b, c, d, ..] = i.operands;
    let p = f.precision;
    let load = f.op.0 & 0x100000 != 0;
    let dst = |r| reg(f.d, r, 12, 22);
    let src = |r| reg(f.m, r, 0, 5);
    let (gp, fp) = if load { (a, b) } else { (b, a) };
    // The shared M-profile lane transfers and VDUP cannot name SP or PC.
    if i.profile.options & MVE != 0
        && matches!(f.shape, Lane(_) | Duplicate(_))
        && matches!(gp, Reg(13 | 15))
    {
        return Err(Error::Operand);
    }
    let fields = match f.shape {
        Three => dst(a)? | reg(p, b, 16, 7)? | src(c)?,
        Unary | Compare => dst(a)? | src(b)?,
        Zero => dst(a)?,
        Fixed => {
            let width = if f.op.0 & 128 != 0 { 32 } else { 16 };
            let count = imm(c)?;
            if count > width || width - count > 31 {
                return Err(Error::Range);
            }
            let bits = width - count;
            dst(a)? | bits >> 1 | (bits & 1) << 5
        }
        Immediate => {
            let Imm(value) = b else {
                return Err(Error::Operand);
            };
            let n = a64::float::compress(value, p.ty())?;
            dst(a)? | (n & 240) << 12 | n & 15
        }
        Control => {
            if i.profile.options & M_PROFILE != 0 && gp == Reg(13) {
                return Err(Error::Operand);
            }
            let rt = if gp == Reg(APSR_NZCV) && load && f.op.0 >> 16 & 15 == 1 {
                15
            } else {
                core(gp)?
            };
            rt << 12
        }
        Core => core(gp)? << 12 | reg(p, fp, 16, 7)?,
        Pair => {
            let (g1, g2, v) = if load {
                (a, b, c)
            } else if p == F64 {
                (b, c, a)
            } else {
                (c, d, a)
            };
            core(g1)? << 12 | core(g2)? << 16 | src(v)?
        }
        Duplicate(_) => {
            let v = if f.op.0 & 0x200000 != 0 {
                FpView::D.op(q(a)? * 2)
            } else {
                a
            };
            core(b)? << 12 | reg(F64, v, 16, 7)?
        }
        Lane(bits) => {
            let mut k = imm(c)?;
            let lanes = 64 / u32::from(bits);
            let v = if i.profile.options & MVE != 0 {
                if k >= lanes * 2 {
                    return Err(Error::Range);
                }
                let n = q(fp)? * 2 + k / lanes;
                k %= lanes;
                FpView::D.op(n)
            } else {
                if k >= lanes {
                    return Err(Error::Range);
                }
                fp
            };
            let index = match bits {
                8 => (k & 4) << 19 | (k & 3) << 5,
                16 => (k & 2) << 20 | (k & 1) << 6,
                _ => k << 21,
            };
            core(gp)? << 12 | reg(F64, v, 16, 7)? | index
        }
        Single => {
            let Mem(mem) = b else {
                return Err(Error::Operand);
            };
            if mem.base > 15 {
                return Err(Error::Operand);
            }
            let offset = if mem.base == 15 {
                let target =
                    u32::try_from(mem.target.ok_or(Error::Operand)?).map_err(|_| Error::Range)?;
                i64::from(target.wrapping_sub(transfer::pc(i.profile, ip)) as i32)
            } else {
                mem.displacement
            };
            let scale = if p == F16 { 2 } else { 4 };
            if offset.unsigned_abs() % scale != 0 {
                return Err(Error::Alignment);
            }
            let encoded = offset.unsigned_abs() / scale;
            if encoded > 255 {
                return Err(Error::Range);
            }
            let up = offset > 0 || offset == 0 && !transfer::negative_zero(i);
            dst(a)? | u32::from(mem.base) << 16 | u32::from(up) << 23 | encoded as u32
        }
        List => {
            let Mem(mem) = a else {
                return Err(Error::Operand);
            };
            let n = imm(c)?;
            if mem.base > 15 || n == 0 || n > 32 {
                return Err(Error::Operand);
            }
            if mem.base == 15 && mem.target != Some(u64::from(transfer::pc(i.profile, ip))) {
                return Err(Error::Context);
            }
            dst(b)? | u32::from(mem.base) << 16 | n << u32::from(p == F64)
        }
    };
    let code = if i.profile.mode == 32 && f.op.0 >> 28 == 14 {
        f.op.0 & 0x0fff_ffff | u32::from(condition(i).unwrap_or(14)) << 28
    } else {
        f.op.0
    };
    Ok(code | fields)
}

/// Construct an A32 or unpredicated wide Thumb instruction. For Thumb IT
/// members supply the incoming state to [assemble_thumb]. Literal addresses
/// use a memory operand with base 15, zero displacement and absolute target.
#[cfg(feature = "asm")]
pub fn assemble(
    p: Profile,
    ip: u64,
    cc: Condition32,
    op: Op,
    ops: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    if p.mode == 16 && cc != Condition32::Al {
        return Err(Error::Context);
    }
    build(p, ip, cc, State::default(), op, ops)
}

/// Construct an instruction using the exact incoming IT state.
#[cfg(feature = "asm")]
pub fn assemble_thumb(
    p: Profile,
    ip: u64,
    state: State,
    op: Op,
    ops: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    if p.mode != 16 {
        return Err(Error::Profile);
    }
    build(p, ip, Condition32::Al, state, op, ops)
}

#[cfg(feature = "asm")]
fn build(
    p: Profile,
    ip: u64,
    cc: Condition32,
    state: State,
    op: Op,
    ops: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    validate(p, ip)?;
    if !matches!(p.mode, 16 | 32) {
        return Err(Error::Profile);
    }
    if ops.len() > 5 || ops.contains(&Operand::None) {
        return Err(Error::Operand);
    }
    let f = describe(op.0).ok_or(Error::Operand)?;
    let mut request = Instruction::new(p, ip, &[], op.code(p), f.name);
    request.operands[..ops.len()].copy_from_slice(ops);
    if cc != Condition32::Al {
        pred(&mut request, cc as u32);
    }
    let w = word(&request, ip, f)?;
    let mut i = Instruction::new(p, ip, &[], 0, "");
    if p.mode == 16 {
        arm32::thumb(&mut i, w, state)?;
    } else {
        arm32::arm(&mut i, w)?;
    }
    if i.code != request.code || i.operands != request.operands {
        return Err(Error::Operand);
    }
    i.advance = 4;
    Ok(i)
}
