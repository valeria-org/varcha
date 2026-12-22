use super::*;
use crate::encoder::{r, s, signed, target, u};

pub(super) fn compact(o: Operand<'_>) -> Result<u32> {
    match o {
        Reg(16) => Ok(0),
        Reg(17) => Ok(1),
        Reg(n @ 2..=7) => Ok(n.into()),
        _ => Err(Error::Operand),
    }
}
pub(super) fn extend(n: u32) -> u32 {
    ((n & 0x7e0) | (n >> 11)) << 16 | n & 31
}
fn scaled(n: i64, scale: i64, bits: u32, signed_field: bool) -> Result<u32> {
    if n % scale != 0 {
        return Err(Error::Alignment);
    }
    let n = n / scale;
    if signed_field {
        return signed(n, bits);
    }
    if !(0..1i64 << bits).contains(&n) {
        return Err(Error::Range);
    }
    Ok(n as u32)
}
fn offset(n: i64, ext: bool, scale: i64, bits: u32) -> Result<u32> {
    if ext {
        Ok(extend(signed(n, 16)?))
    } else {
        scaled(n, scale, bits, false)
    }
}
fn displacement(p: Profile, o: Operand<'_>, base: u64) -> Result<i64> {
    Ok(target(p, o)?.wrapping_sub(base) as i32 as i64)
}

pub(crate) fn pack(i: &Instruction<'_>, ip: u64) -> Result<(u32, usize)> {
    if let Some(form) = e2::Form::from_code(i.code) {
        return e2::pack(i, form).map(|w| (w, 4));
    }
    let (form, ext) = Form::from_code(i.code)?;
    let len = if ext || matches!(form, Jal | Jalx) {
        4
    } else {
        2
    };
    let [a, b, c, ..] = i.operands;
    let branch = |o, bits| -> Result<u32> {
        let delta = displacement(i.profile, o, ip.wrapping_add(len as u64))?;
        let n = scaled(delta, 2, if ext { 16 } else { bits }, true)?;
        Ok(if ext { extend(n) } else { n })
    };
    let part = match form {
        Addiu | AdjustSp => {
            let Signed(v) = b else {
                return Err(Error::Operand);
            };
            let x = if form == AdjustSp {
                0
            } else {
                compact(a)? << 8
            };
            let n = if ext {
                extend(signed(v, 16)?)
            } else {
                scaled(v, if form == AdjustSp { 8 } else { 1 }, 8, true)?
            };
            x | n
        }
        AddiuSp => {
            let Signed(v) = c else {
                return Err(Error::Operand);
            };
            compact(a)? << 8 | offset(v, ext, 4, 8)?
        }
        AddiuPc => compact(a)? << 8 | offset(displacement(i.profile, b, pc(i, ip))?, ext, 4, 8)?,
        Addiu3 => {
            let v = s(c, if ext { 15 } else { 4 })?;
            let imm = if ext {
                ((v & 0x7f0) | (v >> 11)) << 16 | v & 15
            } else {
                v
            };
            compact(b)? << 8 | compact(a)? << 5 | imm
        }
        Li | Cmpi => compact(a)? << 8 | if ext { extend(u(b, 16)?) } else { u(b, 8)? },
        Slti | Sltiu => {
            let Signed(v) = b else {
                return Err(Error::Operand);
            };
            compact(a)? << 8 | offset(v, ext, 1, 8)?
        }
        B => branch(a, 11)?,
        Bteqz | Btnez => branch(a, 8)?,
        Beqz | Bnez => compact(a)? << 8 | branch(b, 8)?,
        Jal | Jalx => {
            let t = target(i.profile, a)? as u32;
            if t & 3 != 0 {
                return Err(Error::Alignment);
            }
            if t >> 28 != (ip as u32).wrapping_add(4) >> 28 {
                return Err(Error::Range);
            }
            let index = t >> 2;
            (index & 0xffff) | ((index >> 16 & 31) << 21) | ((index >> 21 & 31) << 16)
        }
        Jr | Jalr | Jrc | Jalrc | Zeb | Zeh | Seb | Seh | Mfhi | Mflo => compact(a)? << 8,
        JrRa | JrcRa => 0,
        Break | Sdbbp => u(a, 6)? << 5,
        Addu | Subu => compact(a)? << 2 | compact(b)? << 8 | compact(c)? << 5,
        And | Or | Xor | Slt | Sltu | Cmp | Neg | Not | Div | Divu | Mult | Multu => {
            compact(a)? << 8 | compact(b)? << 5
        }
        Sll | Srl | Sra => {
            let n = u(c, 5)?;
            let sh = if ext {
                n << 22
            } else if (1..=8).contains(&n) {
                (n & 7) << 2
            } else {
                return Err(Error::Range);
            };
            compact(a)? << 8 | compact(b)? << 5 | sh
        }
        Sllv | Srav | Srlv => compact(a)? << 5 | compact(b)? << 8,
        MoveTo => (r(a)? & 7) << 5 | r(a)? & 0x18 | compact(b)?,
        MoveFrom => compact(a)? << 5 | r(b)?,
        Save | Restore => Frame::from_instruction(i)?.bits(ext)?,
        Lb | Lh | Lw | Lbu | Lhu | Sb | Sh | Sw | LwSp | SwSp | SwRa | LwPc => {
            let Mem(m) = b else {
                return Err(Error::Operand);
            };
            match form {
                LwSp | SwSp => compact(a)? << 8 | offset(m.displacement, ext, 4, 8)?,
                SwRa => offset(m.displacement, ext, 4, 8)?,
                LwPc => {
                    let t = To(m.target.ok_or(Error::Operand)?);
                    compact(a)? << 8 | offset(displacement(i.profile, t, pc(i, ip))?, ext, 4, 8)?
                }
                _ => {
                    compact(a)? << 5
                        | compact(Reg(m.base))? << 8
                        | offset(m.displacement, ext, i64::from(form.width() / 8), 5)?
                }
            }
        }
    };
    Ok((i.code | part, len))
}

/// Construct an exact MIPS16e template. The selected width is retained even
/// when a shorter encoding exists. No input operand is silently dropped.
#[cfg(feature = "asm")]
pub fn from_code(
    p: Profile,
    ip: u64,
    code: u32,
    args: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    check(p, ip)?;
    if p.options & MIPS16 == 0 {
        return Err(Error::Profile);
    }
    if args.len() > 5 || args.contains(&Operand::None) {
        return Err(Error::Operand);
    }
    let mut request = Instruction::new(p, ip, &[], code, "");
    request.operands[..args.len()].copy_from_slice(args);
    let (word, len) = pack(&request, ip)?;
    let mut i = Instruction::new(p, ip, &[], 0, "");
    i.advance = len as u64;
    unpack(&mut i, word)?;
    if i.code != code || i.operands != request.operands {
        return Err(Error::Operand);
    }
    Ok(i)
}

/// Construct a MIPS16e instruction from a [`Form`], extension flag, and operands.
#[cfg(feature = "asm")]
pub fn assemble(
    p: Profile,
    ip: u64,
    form: Form,
    extended: bool,
    args: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    from_code(p, ip, form.code(extended)?, args)
}

/// Condition class for a MIPS16e PC-relative branch.
#[cfg(feature = "asm")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Branch {
    /// Branch condition `Always`.
    Always,
    /// Branch when the register equals zero.
    Zero(u8),
    /// Branch when the register is nonzero.
    Nonzero(u8),
    /// Branch condition `TZero`.
    TZero,
    /// Branch condition `TNonzero`.
    TNonzero,
}

/// A branch has no delay slot, including its extended encoding.
/// Construct a MIPS16e PC-relative branch instruction.
#[cfg(feature = "asm")]
pub fn branch(
    p: Profile,
    ip: u64,
    op: Branch,
    target: u64,
    extended: bool,
) -> Result<Instruction<'static>> {
    use Branch::*;
    let (form, reg) = match op {
        Always => (B, None),
        Zero(x) => (Beqz, Some(x)),
        Nonzero(x) => (Bnez, Some(x)),
        TZero => (Bteqz, None),
        TNonzero => (Btnez, None),
    };
    if let Some(r) = reg {
        assemble(p, ip, form, extended, &[Reg(r.into()), To(target)])
    } else {
        assemble(p, ip, form, extended, &[To(target)])
    }
}

/// Construct a MIPS16e `jal` or `jalx` jump-and-link instruction.
#[cfg(feature = "asm")]
pub fn jump(p: Profile, ip: u64, target: u64, exchange: bool) -> Result<Instruction<'static>> {
    assemble(
        p,
        ip,
        if exchange { Jalx } else { Jal },
        false,
        &[To(target)],
    )
}

/// Construct a MIPS16e register jump (`jr`, `jrc`, `jalr`, or `jalrc`).
#[cfg(feature = "asm")]
pub fn register_jump(
    p: Profile,
    ip: u64,
    source: u8,
    link: bool,
    no_delay: bool,
) -> Result<Instruction<'static>> {
    let form = match (link, no_delay, source) {
        (true, true, _) => Jalrc,
        (true, false, _) => Jalr,
        (_, true, 31) => JrcRa,
        (_, false, 31) => JrRa,
        (_, true, _) => Jrc,
        _ => Jr,
    };
    assemble(p, ip, form, false, &[Reg(source.into())])
}

/// Construct a MIPS16e `save` or `restore` stack frame instruction.
#[cfg(feature = "asm")]
pub fn stack(
    p: Profile,
    ip: u64,
    frame: Frame,
    restore: bool,
    extended: bool,
) -> Result<Instruction<'static>> {
    assemble(
        p,
        ip,
        if restore { Restore } else { Save },
        extended,
        &frame.operands(),
    )
}

/// Construct a fresh pair. PC-relative follower operands are absolute
/// addresses, and use the jump's PC as their base when packed for its slot.
#[cfg(feature = "asm")]
pub fn with_slot(
    branch: &Instruction<'_>,
    form: Form,
    args: &[Operand<'_>],
) -> Result<[Instruction<'static>; 2]> {
    let p = branch.profile;
    let ip = branch.ip;
    let jump = from_code(p, ip, branch.code, branch.operands())?;
    if jump.modifiers & DELAYED == 0
        || jump.modifiers != branch.modifiers
        || jump.operands != branch.operands
    {
        return Err(Error::Context);
    }
    let mut follower = assemble(p, ip, form, false, args)?;
    if follower.advance != 2 || !matches!(follower.flow, Flow::Next | Flow::Trap) {
        return Err(Error::Context);
    }
    follower.ip = address(p, ip.wrapping_add(jump.advance));
    follower.modifiers |= SLOT | SLOT16 | if jump.advance == 2 { SLOT_FROM_16 } else { 0 };
    super::super::encode_pair(&jump, &follower, ip, &mut [0; 8])?;
    Ok([jump, follower])
}
