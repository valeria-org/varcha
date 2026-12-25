use super::*;
pub(super) fn r(o: Operand<'_>) -> Result<u32> {
    match o {
        Reg(n) if n < 32 => Ok(n as u32),
        _ => Err(Error::Operand),
    }
}
pub(super) fn f(o: Operand<'_>) -> Result<u32> {
    match o {
        Reg(id) => fp_register(id)
            .map(|(_, n)| u32::from(n))
            .ok_or(Error::Operand),
        _ => Err(Error::Operand),
    }
}
pub(super) fn cc(o: Operand<'_>) -> Result<u32> {
    match o {
        Reg(id @ 128..=135) => Ok(u32::from(id - 128)),
        _ => Err(Error::Operand),
    }
}

fn cop1(i: &Instruction<'_>, ip: u64) -> Result<u32> {
    let [a, b, c, ..] = i.operands;
    let kind = i.code >> 21 & 31;
    let function = i.code & 63;
    let branch = |o| rel(i.profile, o, ip, 4, 16);
    Ok(match kind {
        2 | 6 => {
            let Reg(id @ 136..=167) = b else {
                return Err(Error::Operand);
            };
            r(a)? << 16 | u32::from(id - 136) << 11
        }
        0..=7 => r(a)? << 16 | f(b)? << 11,
        8 => cc(a)? << 18 | branch(b)?,
        9 | 13 => f(a)? << 16 | branch(b)?,
        16 | 17 | 22 if function >= 48 => cc(a)? << 8 | f(b)? << 11 | f(c)? << 16,
        16 | 17 | 22 if function == 17 => f(a)? << 6 | f(b)? << 11 | cc(c)? << 18,
        16 | 17 | 22 if matches!(function, 18 | 19) => f(a)? << 6 | f(b)? << 11 | r(c)? << 16,
        16 | 17 | 20 | 21 | 22 => {
            f(a)? << 6 | f(b)? << 11 | if c == Operand::None { 0 } else { f(c)? << 16 }
        }
        _ => return Err(Error::Unsupported),
    })
}
pub(super) fn u(o: Operand<'_>, bits: u32) -> Result<u32> {
    match o {
        Imm(n) if n < 1 << bits => Ok(n as u32),
        Imm(_) => Err(Error::Range),
        _ => Err(Error::Operand),
    }
}
pub(super) fn signed(n: i64, bits: u32) -> Result<u32> {
    if sign(n as u32, bits) != n {
        return Err(Error::Range);
    }
    Ok(n as u32 & ((1 << bits) - 1))
}
pub(super) fn s(o: Operand<'_>, bits: u32) -> Result<u32> {
    if let Signed(n) = o {
        signed(n, bits)
    } else {
        Err(Error::Operand)
    }
}
pub(super) fn target(p: Profile, o: Operand<'_>) -> Result<u64> {
    match o {
        To(n) if n == address(p, n) => Ok(n),
        To(_) => Err(Error::Range),
        _ => Err(Error::Operand),
    }
}
pub(super) fn rel(p: Profile, o: Operand<'_>, ip: u64, stride: u64, bits: u32) -> Result<u32> {
    let d = target(p, o)?.wrapping_sub(ip.wrapping_add(stride));
    let delta = if p.mode == 32 {
        d as i32 as i64
    } else {
        d as i64
    };
    if delta & (stride as i64 - 1) != 0 {
        return Err(Error::Alignment);
    }
    signed(delta / stride as i64, bits)
}
pub(super) fn standard(i: &Instruction<'_>, ip: u64) -> Result<u32> {
    let [a, b, c, ..] = i.operands;
    let op = i.code >> 26;
    let branch = |o| rel(i.profile, o, ip, 4, 16);
    let rrr = || -> Result<u32> { Ok(r(a)? << 11 | r(b)? << 21 | r(c)? << 16) };
    let bits = match op {
        0 if matches!(i.code, 0x50..=0x53) => return standard::encode(i, ip),
        0 => match i.code & 63 {
            1 => r(a)? << 11 | r(b)? << 21 | cc(c)? << 18,
            0 | 2 | 3 | 56 | 58 | 59 | 60 | 62 | 63 => r(a)? << 11 | r(b)? << 16 | u(c, 5)? << 6,
            4 | 6 | 7 | 20 | 22 | 23 => r(a)? << 11 | r(b)? << 16 | r(c)? << 21,
            8 | 17 | 19 => r(a)? << 21,
            9 => r(a)? << 11 | r(b)? << 21,
            10 | 11 | 32..=39 | 42..=47 => rrr()?,
            12 | 13 => u(a, 20)? << 6,
            15 => u(a, 5)? << 6,
            16 | 18 => r(a)? << 11,
            24..=31 if i.profile.options & R6 != 0 => rrr()?,
            24..=31 => r(a)? << 21 | r(b)? << 16,
            48..=52 | 54 => r(a)? << 21 | r(b)? << 16 | u(c, 10)? << 6,
            _ => return standard::encode(i, ip),
        },
        6 | 7 | 8 | 22 | 23 | 24 | 50 | 54 | 58 | 62
            if i.profile.options & R6 != 0 && (!matches!(op, 6 | 7) || i.code & 7 != 0) =>
        {
            return integer::encode_compact(i, ip);
        }
        1 if !matches!(i.code >> 16 & 31,0..=3|16..=19)
            || (i.profile.options & R6 != 0 && i.code >> 16 & 31 >= 16) =>
        {
            return standard::encode(i, ip);
        }
        1 | 6 | 7 | 22 | 23 => r(a)? << 21 | branch(b)?,
        2 | 3 | 29 if op != 29 || i.profile.options & R6 == 0 => {
            let t = target(i.profile, a)?;
            if t & 3 != 0 {
                return Err(Error::Alignment);
            }
            if (t ^ address(i.profile, ip.wrapping_add(4))) & !0xfffffff != 0 {
                return Err(Error::Range);
            }
            (t >> 2) as u32 & 0x3ffffff
        }
        4 | 5 | 20 | 21 => r(a)? << 21 | r(b)? << 16 | branch(c)?,
        8..=11 | 24 | 25 => r(a)? << 16 | r(b)? << 21 | s(c, 16)?,
        12..=14 => r(a)? << 16 | r(b)? << 21 | u(c, 16)?,
        15 if i.code == 0x3c000000 => r(a)? << 16 | u(b, 16)?,
        17 => cop1(i, ip)?,
        19 if i.code & 63 == 30 => f(a)? << 6 | f(b)? << 11 | f(c)? << 16 | r(i.operands[3])? << 21,
        19 if i.code & 32 != 0 => f(a)? << 6 | f(b)? << 21 | f(c)? << 11 | f(i.operands[3])? << 16,
        19 => {
            let Mem(m) = b else {
                return Err(Error::Operand);
            };
            let shift = if i.code & 8 == 0 { 6 } else { 11 };
            let field = if i.code & 63 == 15 { u(a, 5)? } else { f(a)? };
            field << shift | r(Reg(m.base))? << 21 | r(Reg(m.index))? << 16
        }
        28 if i.code == 0x70000002 => rrr()?,
        31 if !standard::reservation(i.code) && i.code & 63 >= 8 => return standard::encode(i, ip),
        31 if i.code & 127 < 8 => integer::encode_field(i)?,
        31 | 48 | 52 | 56 | 60 => return atomic::encode(i),
        49 | 53 | 57 | 61 => {
            let Mem(m) = b else {
                return Err(Error::Operand);
            };
            f(a)? << 16 | r(Reg(m.base))? << 21 | signed(m.displacement, 16)?
        }
        32 | 33 | 35 | 36 | 37 | 39 | 40 | 41 | 43 | 55 | 63 => {
            let Mem(m) = b else {
                return Err(Error::Operand);
            };
            r(a)? << 16 | r(Reg(m.base))? << 21 | signed(m.displacement, 16)?
        }
        _ => return standard::encode(i, ip),
    };
    Ok(i.code | bits)
}
/// Encode `i` at address `ip` into `out`, returning the byte count written.
pub fn encode(i: &Instruction<'_>, ip: u64, out: &mut [u8]) -> Result<usize> {
    let p = i.profile;
    check(p, ip)?;
    let st = if let Some(s) = delay_slot(i) {
        if ip != i.ip {
            return Err(Error::Context);
        }
        if p.options & (MICROMIPS | MIPS16) != 0 {
            micro::slot_state(p, s.origin, i.modifiers)
        } else {
            slot(p, s.origin, s.annul_on_false)
        }
    } else {
        State::default()
    };
    let compact = p.options & MIPS16 != 0;
    let (w, len) = if p.options & MICROMIPS != 0 {
        micro::encode(i, ip)?
    } else if compact {
        mips16::pack(i, ip)?
    } else {
        (standard(i, ip)?, 4)
    };
    let big = p.options & BIG_ENDIAN != 0;
    let word = if len == 2 && big {
        w << 16
    } else if len == 4 && (compact || p.options & MICROMIPS != 0) && !big {
        w.rotate_left(16)
    } else {
        w
    };
    let bytes = if big {
        word.to_be_bytes()
    } else {
        word.to_le_bytes()
    };
    let check = decode(p, &bytes[..len], ip, st, true)?.0;
    atomic::check_encoding(&check)?;
    if check.code != i.code || check.operands != i.operands || check.modifiers != i.modifiers {
        return Err(Error::Operand);
    }
    if !check.available || !i.available {
        return Err(Error::Profile);
    }
    varcha_core::emit(out, &bytes[..len])
}
/// Retarget a branch while keeping its original slot and annulment policy.
#[cfg(feature = "encode")]
pub fn encode_pair(
    branch: &Instruction<'_>,
    follower: &Instruction<'_>,
    ip: u64,
    out: &mut [u8],
) -> Result<usize> {
    let p = branch.profile;
    let delay = delay_slot(follower).ok_or(Error::Context)?;
    if branch.modifiers & (DELAYED | SLOT) != DELAYED
        || delay.origin != branch.ip
        || p != follower.profile
        || delay.annul_on_false != (branch.modifiers & LIKELY != 0)
    {
        return Err(Error::Context);
    }
    let mut bytes = [0; 8];
    let mut moved = *follower;
    let n = encode(branch, ip, &mut bytes[..4])?;
    if follower.ip != address(p, branch.ip.wrapping_add(n as u64)) {
        return Err(Error::Context);
    }
    moved.ip = address(p, ip.wrapping_add(n as u64));
    let m = encode(&moved, moved.ip, &mut bytes[n..])?;
    let state = decode(p, &bytes[..n], ip, State::default(), true)?.1;
    let (checked, next) = decode(p, &bytes[n..n + m], moved.ip, state, true)?;
    if next != State::default() || checked.modifiers != moved.modifiers {
        return Err(Error::Context);
    }
    varcha_core::emit(out, &bytes[..n + m])
}
/// Construct a `BEQ` or `BEQL` (or MIPS16e `B`/`BEQZ`) instruction.
#[cfg(feature = "asm")]
pub fn beq(
    p: Profile,
    ip: u64,
    rs: u8,
    rt: u8,
    target: u64,
    likely: bool,
) -> Result<Instruction<'static>> {
    if p.options & MICROMIPS != 0 {
        if likely || p.options & R6 != 0 {
            return Err(Error::Unsupported);
        }
        return micro::from_code(
            p,
            ip,
            0x9400_0000,
            &[Reg(rs.into()), Reg(rt.into()), To(target)],
        );
    }
    if p.options & MIPS16 != 0 {
        if likely {
            return Err(Error::Unsupported);
        }
        let op = match (rs, rt) {
            (0, 0) => mips16::Branch::Always,
            (r, 0) | (0, r) => mips16::Branch::Zero(r),
            _ => return Err(Error::Operand),
        };
        return match mips16::branch(p, ip, op, target, false) {
            Err(Error::Range) => mips16::branch(p, ip, op, target, true),
            result => result,
        };
    }
    let mut i = Instruction::new(p, ip, &[], 0, "");
    set(
        &mut i,
        if likely { 20 } else { 4 } << 26,
        if likely { "beql" } else { "beq" },
        &[Reg(rs.into()), Reg(rt.into()), To(target)],
        3,
        0,
    );
    i.advance = 4;
    i.flow = Flow::Conditional;
    i.modifiers = DELAYED | if likely { LIKELY } else { 0 };
    encode(&i, ip, &mut [0; 4])?;
    Ok(i)
}
/// Construct an `ADDIU` (or MIPS16e/MIPS16e2 `ADDIU`) instruction.
#[cfg(feature = "asm")]
pub fn addiu(p: Profile, ip: u64, rt: u8, rs: u8, value: i16) -> Result<Instruction<'static>> {
    if p.options & MICROMIPS != 0 {
        return micro::from_code(
            p,
            ip,
            0x3000_0000,
            &[Reg(rt.into()), Reg(rs.into()), Signed(value.into())],
        );
    }
    if p.options & MIPS16 != 0 {
        use mips16::Form::*;
        let dest = Reg(rt.into());
        let src = Reg(rs.into());
        let imm = Signed(value.into());
        if rs == 28 && p.options & MIPS16E2 != 0 {
            return mips16::e2::assemble(p, ip, mips16::e2::Form::AddiuGp, &[dest, src, imm]);
        }
        let (form, args) = match (rt, rs) {
            (29, 29) => (AdjustSp, [dest, imm, Operand::None]),
            (_, 29) => (AddiuSp, [dest, src, imm]),
            _ if rt == rs => (Addiu, [dest, imm, Operand::None]),
            _ => (Addiu3, [dest, src, imm]),
        };
        let n = if args[2] == Operand::None { 2 } else { 3 };
        return match mips16::assemble(p, ip, form, false, &args[..n]) {
            Err(Error::Range | Error::Alignment) => mips16::assemble(p, ip, form, true, &args[..n]),
            result => result,
        };
    }
    let mut i = Instruction::new(p, ip, &[], 0, "");
    set(
        &mut i,
        9 << 26,
        "addiu",
        &[Reg(rt.into()), Reg(rs.into()), Signed(value.into())],
        2,
        1,
    );
    i.advance = 4;
    encode(&i, ip, &mut [0; 4])?;
    Ok(i)
}
