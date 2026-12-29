use super::*;
pub(super) fn r(o: Operand<'_>) -> Result<u32> {
    match o {
        Reg(n) if n < 32 => Ok(n as u32),
        _ => Err(Error::Operand),
    }
}
pub(super) fn vr(o: Operand<'_>) -> Result<u32> {
    match r(o)? {
        n @ 0..=7 => Ok(n),
        n @ 24..=31 => Ok(n - 16),
        _ => Err(Error::Operand),
    }
}
pub(super) fn u(o: Operand<'_>, bits: u32) -> Result<u32> {
    match o {
        Imm(n) if n < 1 << bits => Ok(n as u32),
        Imm(_) => Err(Error::Range),
        _ => Err(Error::Operand),
    }
}
pub(super) fn signed(n: i64, bits: u32) -> Result<u64> {
    if sign(n as u64, bits) != n {
        return Err(Error::Range);
    }
    Ok(n as u64 & ((1 << bits) - 1))
}
pub(super) fn si(o: Operand<'_>) -> Result<i64> {
    if let Signed(n) = o {
        Ok(n)
    } else {
        Err(Error::Operand)
    }
}
pub(super) fn rel(p: Profile, o: Operand<'_>, base: u64, align: u64, bits: u32) -> Result<u64> {
    let To(t) = o else { return Err(Error::Operand) };
    if t != address(p, t) {
        return Err(Error::Range);
    }
    if t & (align - 1) != 0 {
        return Err(Error::Alignment);
    }
    let d = t.wrapping_sub(base);
    signed(
        if p.mode == 32 {
            d as i32 as i64
        } else {
            d as i64
        },
        bits,
    )
}
pub(super) fn prefix(i: &Instruction<'_>, ip: u64) -> Result<(u32, u32)> {
    if let Some(f) = extended::lookup(i.code) {
        if ip & 63 == 60 {
            return Err(Error::Alignment);
        }
        return Ok((i.code, extended::word(i, f)?));
    }
    if let Some(d) = vector::recipe(i.code) {
        return vector::encode_prefix(i, ip, d);
    }
    if ip & 63 == 60 {
        return Err(Error::Alignment);
    }
    let [a, b, c, ..] = i.operands;
    let op = i.code >> 1 & 63;
    let pc = i.code & 1 != 0;
    let (ra, d) = if op == 14 {
        (
            r(b)?,
            if pc {
                rel(i.profile, c, ip, 1, 34)?
            } else {
                signed(si(c)?, 34)?
            },
        )
    } else {
        let Mem(mem) = b else {
            return Err(Error::Operand);
        };
        if pc {
            (
                0,
                rel(i.profile, To(mem.target.ok_or(Error::Operand)?), ip, 1, 34)?,
            )
        } else {
            (r(Reg(mem.base))?, signed(mem.displacement, 34)?)
        }
    };
    let ty = classic::scalar_prefix(op).ok_or(Error::Unsupported)?.0;
    let rt = if matches!(op, 48 | 50 | 52 | 54) {
        fp::reg(a)?
    } else {
        r(a)?
    };
    Ok((
        ty | (pc as u32) << 20 | (d >> 16) as u32,
        op << 26 | rt << 21 | ra << 16 | d as u32 & 65535,
    ))
}
pub(super) fn classic(i: &Instruction<'_>, ip: u64) -> Result<u32> {
    if let Some(f) = extended::lookup(i.code) {
        return extended::word(i, f);
    }
    if let Some(op) = vmx128::Op::of(i) {
        return vmx128::encode(i, op);
    }
    if let Some(op) = system::Op::of(i) {
        return system::word(i, op);
    }
    if let Some(recipe) = vector::recipe(i.code) {
        return vector::encode(i, recipe);
    }
    if let Some(form) = integer::form(i.code) {
        return integer::encode(i, ip, form);
    }
    let [a, b, c, d, e] = i.operands;
    let code = i.code;
    let op = code >> 26;
    let base = if code & 2 == 0 { ip } else { 0 };
    let bits = match op {
        10 | 11 => {
            u(a, 3)? << 23
                | r(b)? << 16
                | if op == 11 {
                    signed(si(c)?, 16)? as u32
                } else {
                    u(c, 16)?
                }
        }
        18 => rel(i.profile, a, base, 4, 26)? as u32,
        16 => u(a, 5)? << 21 | u(b, 5)? << 16 | rel(i.profile, c, base, 4, 16)? as u32,
        19 if code == 0x4c00012c => 0,
        19 => u(a, 5)? << 21 | u(b, 5)? << 16 | u(c, 2)? << 11,
        20 | 21 | 23 => {
            r(a)? << 16
                | r(b)? << 21
                | (if op == 23 { r(c)? } else { u(c, 5)? }) << 11
                | u(d, 5)? << 6
                | u(e, 5)? << 1
        }
        31 if fp::indexed(code) => return fp::word(i),
        48..=55 | 57 | 59 | 61 | 63 => return fp::word(i),
        32..=45 | 58 | 62 => {
            let Mem(mem) = b else {
                return Err(Error::Operand);
            };
            if op >= 58 && mem.displacement & 3 != 0 {
                return Err(Error::Alignment);
            }
            r(a)? << 21 | r(Reg(mem.base))? << 16 | signed(mem.displacement, 16)? as u32
        }
        _ => return Err(Error::Unsupported),
    };
    Ok(code | bits)
}
/// Encode `i` at instruction address `ip` into `out`, returning the byte count written (`2`, `4`, or `8`).
pub fn encode(i: &Instruction<'_>, ip: u64, out: &mut [u8]) -> Result<usize> {
    let p = i.profile;
    check(p, ip)?;
    if !i.available {
        return Err(Error::Profile);
    }
    let pack = |v: u32| {
        if p.options & LITTLE_ENDIAN == 0 {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let mut raw = [0; 8];
    let len = if p.options & VLE != 0 {
        let (w, n) = vle::encode(i, ip)?;
        raw[..n].copy_from_slice(&w.to_be_bytes()[4 - n..]);
        n
    } else if i.code >> 26 == 1 {
        if p.options & POWER10 == 0 {
            return Err(Error::Unsupported);
        }
        let (pfx, sfx) = prefix(i, ip)?;
        raw[..4].copy_from_slice(&pack(pfx));
        raw[4..].copy_from_slice(&pack(sfx));
        8
    } else {
        raw[..4].copy_from_slice(&pack(classic(i, ip)?));
        4
    };
    let check = decode(p, &raw[..len], ip, State::default(), true)?.0;
    if check.code != i.code || check.operands != i.operands || check.modifiers != i.modifiers {
        return Err(Error::Operand);
    }
    if !check.available {
        return Err(Error::Profile);
    }
    varcha_core::emit(out, &raw[..len])
}
/// Construct a checked classic I-form branch (`b`, `bl`, `ba`, or `bla`).
#[cfg(feature = "asm")]
pub fn branch(
    p: Profile,
    ip: u64,
    target: u64,
    absolute: bool,
    lk: bool,
) -> Result<Instruction<'static>> {
    if p.options & VLE != 0 {
        return Err(Error::Profile);
    }
    let mut i = Instruction::new(p, ip, &[], 0, "");
    let low = (absolute as u32) * 2 + lk as u32;
    set(
        &mut i,
        0x48000000 | low,
        ["b", "bl", "ba", "bla"][low as usize],
        &[To(target)],
        0,
        0,
    );
    i.advance = 4;
    if absolute {
        i.modifiers |= ABSOLUTE
    }
    link(&mut i, lk, Flow::Branch);
    encode(&i, ip, &mut [0; 4])?;
    Ok(i)
}
/// Construct a checked classic `addi rt, ra, value` instruction.
#[cfg(feature = "asm")]
pub fn addi(p: Profile, ip: u64, rt: u8, ra: u8, value: i16) -> Result<Instruction<'static>> {
    if p.options & VLE != 0 {
        return Err(Error::Profile);
    }
    let mut i = Instruction::new(p, ip, &[], 0, "");
    set(
        &mut i,
        14 << 26,
        "addi",
        &[Reg(rt.into()), Reg(ra.into()), Signed(value.into())],
        if ra == 0 { 0 } else { 2 },
        1,
    );
    i.advance = 4;
    if ra == 0 {
        i.modifiers |= ZERO_BASE
    }
    encode(&i, ip, &mut [0; 4])?;
    Ok(i)
}

#[cfg(feature = "asm")]
pub(super) fn assemble_fields(
    p: Profile,
    ip: u64,
    code: u32,
    args: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    check(p, ip)?;
    if p.options & VLE != 0 {
        return Err(Error::Profile);
    }
    if args.len() > 5 || args.contains(&Operand::None) {
        return Err(Error::Operand);
    }
    let mut req = Instruction::new(p, ip, &[], code, "");
    req.operands[..args.len()].copy_from_slice(args);
    let mut i = Instruction::new(p, ip, &[], 0, "");
    if code >> 26 == 1 {
        if p.options & POWER10 == 0 {
            return Err(Error::Unsupported);
        }
        let (prefix, suffix) = prefix(&req, ip)?;
        prefixed(&mut i, prefix, suffix)?;
        i.advance = 8;
    } else {
        let w = classic(&req, ip)?;
        super::classic(&mut i, w)?;
        i.advance = 4;
    }
    if i.code != code || i.operands() != args {
        return Err(Error::Operand);
    }
    Ok(i)
}
