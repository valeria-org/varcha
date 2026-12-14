//! Checked inverse field mapping. All edits, including synthesized forms,
//! pass through the same restrictions before a byte can be emitted.
use super::*;

fn field(view: View, arg: Operand<'_>) -> Result<u32> {
    Ok(match (view, arg) {
        (D, Reg(r @ 288..=319)) => u32::from(r - 288),
        (Q, Reg(r @ 160..=175)) => u32::from(r - 160) * 2,
        (S, Reg(r @ 256..=287)) => u32::from(((r - 256) >> 1) | (r & 1) << 4),
        _ => return Err(Error::Operand),
    })
}
fn rotation(arg: Operand<'_>) -> Result<u32> {
    match imm(arg)? {
        n @ (0 | 90 | 180 | 270) => Ok(n / 90),
        _ => Err(Error::Range),
    }
}
fn hi(n: u32) -> u32 {
    (n & 15) << 16 | (n & 16) << 3
}
fn lo(m: u32) -> u32 {
    m & 15 | (m & 16) << 1
}
pub(super) fn word(i: &Instruction<'_>, f: Form) -> Result<u32> {
    if !f.enabled(i.profile) {
        return Err(Error::Profile);
    }
    if i.modifiers & IN_VPT != 0
        || condition(i).is_some() && (i.profile.mode != 16 || !f.allows_it())
    {
        return Err(Error::Context);
    }
    let [a, b, c, d, e] = i.operands;
    let dst = field(f.views[0], a)?;
    let mut w = f.op.0 | (dst & 15) << 12 | (dst & 16) << 18;
    let n = |arg| field(f.views[1], arg).map(hi);
    let m = |arg| field(f.views[2], arg).map(lo);
    match f.shape {
        Three => w |= n(b)? | m(c)?,
        Reverse => w |= n(c)? | m(b)?,
        Two | Zero | Maximum(_) => w |= m(b)?,
        Extract => {
            let off = imm(d)?;
            if off >= if f.views[0] == D { 8 } else { 16 } {
                return Err(Error::Range);
            }
            w |= n(b)? | m(c)? | off << 8;
        }
        Table => {
            let first = field(D, b)?;
            let count = imm(c)?;
            if !(1..=4).contains(&count) || first + count > 32 {
                return Err(Error::Range);
            }
            w |= hi(first) | m(d)? | (count - 1) << 8;
        }
        Modified => {
            let Imm(value) = b else {
                return Err(Error::Operand);
            };
            w |= shift::compressed(w, value)?;
        }
        Shift { size, right } => {
            let amount = imm(c)?;
            let delta = if right {
                if !(1..=size).contains(&amount) {
                    return Err(Error::Range);
                }
                size - amount
            } else {
                if amount >= size || (f.views == [Q, D, D] && amount == 0) {
                    return Err(Error::Range);
                }
                amount
            };
            w = (w & !((size - 1) << 16)) | delta << 16 | m(b)?;
        }
        Duplicate(size) => {
            let idx = imm(c)?;
            if idx >= 8 >> size {
                return Err(Error::Range);
            }
            w |= m(b)? | idx << (17 + size);
        }
        By(lane) | Complex(lane) => {
            let src = field(f.views[2], c)?;
            let index = imm(d)?;
            let packed = match lane {
                Lane::Half if src < 8 && index < 4 => src | index << 3,
                Lane::Word if src < 16 && index < 2 => src | index << 4,
                Lane::Full if index == 0 => src,
                Lane::Single if src & 8 == 0 && index < 2 => src | index << 3,
                _ => return Err(Error::Range),
            };
            w |= n(b)? | lo(packed);
            if matches!(f.shape, Complex(_)) {
                w |= rotation(e)? << 20
            }
        }
        Rotate(kind) => {
            let angle = rotation(d)?;
            w |= n(b)?
                | m(c)?
                | match kind {
                    Rotation::Add if angle & 1 != 0 => (angle >> 1) << 24,
                    Rotation::Add => return Err(Error::Range),
                    Rotation::Mla => angle << 23,
                }
        }
    }
    Ok(Op(w).code(i.profile))
}

/// Construct an A32 or unpredicated T32 instruction. Vector registers
/// use [View::reg]. Scalar lanes follow the register as a separate unsigned
/// immediate. VEXT uses bytes. Table operands are first D register and count.
#[cfg(feature = "asm")]
pub fn assemble(p: Profile, ip: u64, op: Op, ops: &[Operand<'_>]) -> Result<Instruction<'static>> {
    build(p, ip, State::default(), op, ops)
}
/// Construct a T32 instruction with an incoming IT state.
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
    build(p, ip, state, op, ops)
}
#[cfg(feature = "asm")]
fn build(
    p: Profile,
    ip: u64,
    state: State,
    op: Op,
    ops: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    validate(p, ip)?;
    if !matches!(p.mode, 16 | 32) || p.options & M_PROFILE != 0 {
        return Err(Error::Profile);
    }
    if ops.len() > 5 || ops.contains(&Operand::None) {
        return Err(Error::Operand);
    }
    let f = describe(op.0).ok_or(Error::Operand)?;
    let mut req = Instruction::new(p, ip, &[], op.code(p), f.name);
    req.operands[..ops.len()].copy_from_slice(ops);
    let w = word(&req, f)?;
    let mut i = Instruction::new(p, ip, &[], 0, "");
    if p.mode == 16 {
        arm32::thumb(&mut i, w, state)?;
    } else {
        arm32::arm(&mut i, w)?;
    }
    if i.code != req.code || i.operands != req.operands {
        return Err(Error::Operand);
    }
    i.advance = 4;
    Ok(i)
}
