use super::*;
use crate::encoder::{r, rel, si, signed, u, vr};

fn alternate(arg: Operand<'_>) -> Result<u32> {
    match arg {
        Reg(r @ 8..=23) => Ok(u32::from(r - 8)),
        _ => Err(Error::Operand),
    }
}

fn memory(arg: Operand<'_>) -> Result<Memory> {
    if let Mem(m) = arg {
        Ok(m)
    } else {
        Err(Error::Operand)
    }
}

fn scaled(i: &Instruction<'_>, value: u32) -> Result<u32> {
    // All-zero and all-one values have four equivalent placements.
    // Preserve placement on an unchanged encoding. Fresh assembly uses
    // the lowest possible scale, matching the GNU assembler.
    if matches!(value, 0 | u32::MAX)
        && let Ok(raw) = <[u8; 4]>::try_from(i.bytes)
    {
        let w = u32::from_be_bytes(raw);
        if w & 0xfc00_f800 == i.code & 0xfc00_f800 && wide::expand(w) == value {
            return Ok(w & 0x7ff);
        }
    }
    for scale in 0..4 {
        let shift = scale * 8;
        let outside = !(0xff << shift);
        let fill = value & outside;
        if fill == 0 || fill == outside {
            return Ok(u32::from(fill != 0) << 10 | scale << 8 | (value >> shift & 255));
        }
    }
    Err(Error::Range)
}

pub(crate) fn encode(i: &Instruction<'_>, ip: u64) -> Result<(u32, usize)> {
    let [a, b, c, d, e] = i.operands;
    let code = i.code;
    let bits = match code {
        0..=2 | 4..=12 => 0,
        0x20 | 0x30 | 0x80..=0xf0 => vr(a)?,
        0x200 => alternate(a)? | vr(b)? << 4,
        0x300 => vr(a)? | alternate(b)? << 4,
        0x100 | 0x400..=0x700 | 0xc00..=0xf00 | 0x4000..=0x4200 | 0x4400..=0x4700 => {
            vr(a)? | vr(b)? << 4
        }
        0x2000 | 0x2200 | 0x2400 | 0x2600 => {
            let count = u(b, 6)?;
            if !(1..=32).contains(&count) {
                return Err(Error::Range);
            }
            vr(a)? | (count - 1) << 4
        }
        0x2a00 | 0x2c00 | 0x2e00 | 0x6000..=0x6c00 => vr(a)? | u(b, 5)? << 4,
        0x4800 => vr(a)? | u(b, 7)? << 4,
        0x8000..=0xd000 => {
            let m = memory(b)?;
            let shift = (code >> 13) - 4;
            if m.displacement < 0 || m.displacement > 15 << shift {
                return Err(Error::Range);
            }
            if m.displacement & ((1 << shift) - 1) != 0 {
                return Err(Error::Alignment);
            }
            vr(Reg(m.base))? | vr(a)? << 4 | ((m.displacement as u32) >> shift) << 8
        }
        SE_BC => u(a, 1)? << 10 | u(b, 2)? << 8 | (rel(i.profile, c, ip, 2, 9)? >> 1) as u32,
        SE_B | SE_BL => (rel(i.profile, a, ip, 2, 9)? >> 1) as u32,
        E_BC | E_BCL => u(a, 2)? << 20 | u(b, 4)? << 16 | rel(i.profile, c, ip, 2, 16)? as u32,
        E_B | E_BL => rel(i.profile, a, ip, 2, 25)? as u32,
        _ if ContextTransfer::select(code).is_some() => {
            let m = memory(a)?;
            r(Reg(m.base))? << 16 | signed(m.displacement, 8)? as u32
        }
        0x1800_0000..=0x1800_0900 => {
            let m = memory(b)?;
            r(a)? << 21 | r(Reg(m.base))? << 16 | signed(m.displacement, 8)? as u32
        }
        0x1800_a800 | 0x1880_a800 => {
            let value = if code == 0x1880_a800 {
                u(c, 32)?
            } else {
                signed(si(c)?, 32)? as u32
            };
            u(a, 2)? << 21 | r(b)? << 16 | scaled(i, value)?
        }
        0x1800_8000..=0x1800_b800 => {
            r(a)? << 21 | r(b)? << 16 | scaled(i, signed(si(c)?, 32)? as u32)?
        }
        0x1800_c000..=0x1800_e800 => r(b)? << 21 | r(a)? << 16 | scaled(i, u(c, 32)?)?,
        0x1c00_0000 => r(a)? << 21 | r(b)? << 16 | signed(si(c)?, 16)? as u32,
        _ if matches!(code >> 26,12..=14 | 20..=23) => {
            let m = memory(b)?;
            r(a)? << 21 | r(Reg(m.base))? << 16 | signed(m.displacement, 16)? as u32
        }
        0x7000_0000 => {
            let n = signed(si(b)?, 20)? as u32;
            r(a)? << 21 | (n & 0xf0000) >> 5 | (n & 0xf800) << 5 | n & 0x7ff
        }
        0x7000_8800..=0x7000_b800 => {
            let n = if matches!(code, 0x7000_a800 | 0x7000_b800) {
                u(b, 16)?
            } else {
                signed(si(b)?, 16)? as u32
            };
            (n & 0xf800) << 10 | r(a)? << 16 | n & 0x7ff
        }
        0x7000_c000..=0x7000_e800 => {
            let n = u(b, 16)?;
            r(a)? << 21 | (n & 0xf800) << 5 | n & 0x7ff
        }
        0x7400_0000 | 0x7400_0001 => {
            r(b)? << 21 | r(a)? << 16 | u(c, 5)? << 11 | u(d, 5)? << 6 | u(e, 5)? << 1
        }
        0x7c00_001c | 0x7c00_005c => u(a, 3)? << 23 | r(b)? << 16 | r(c)? << 11,
        0x7c00_0020 => u(a, 3)? << 23 | u(b, 3)? << 18,
        0x7c00_0048 => u(a, 5)? << 11,
        0x7c00_0230 | 0x7c00_0231 => r(b)? << 21 | r(a)? << 16 | r(c)? << 11,
        0x7c00_0070 | 0x7c00_0071 | 0x7c00_0270 | 0x7c00_0271 | 0x7c00_0470 | 0x7c00_0471 => {
            r(b)? << 21 | r(a)? << 16 | u(c, 5)? << 11
        }
        0x7c00_0042 | 0x7c00_0102 | 0x7c00_0182 | 0x7c00_01c2 | 0x7c00_0202 | 0x7c00_0242
        | 0x7c00_0342 | 0x7c00_0382 => u(a, 5)? << 21 | u(b, 5)? << 16 | u(c, 5)? << 11,
        _ => return Err(Error::Unsupported),
    };
    Ok((code | bits, if code > 65535 { 4 } else { 2 }))
}

/// Reconstruct any supported VLE form and derive its modifiers and effects.
/// Pass the public ID and exact operand list, including raw BO and BI fields
/// when rebuilding conditional branches with ignored nonzero BI.
#[cfg(feature = "asm")]
pub fn from_code(
    p: Profile,
    ip: u64,
    code: u32,
    args: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    check(p, ip)?;
    if p.options != VLE {
        return Err(Error::Profile);
    }
    let mut request = Instruction::new(p, ip, &[], code, "");
    if args.len() > request.operands.len() || args.contains(&Operand::None) {
        return Err(Error::Operand);
    }
    request.operands[..args.len()].copy_from_slice(args);
    let (w, n) = encode(&request, ip)?;
    let mut i = Instruction::new(p, ip, &[], 0, "");
    super::decode(&mut i, w)?;
    if i.code != code || i.operands != request.operands {
        return Err(Error::Operand);
    }
    i.advance = n as u64;
    Ok(i)
}

/// Construct a direct VLE branch. The absolute target must be an aligned
/// 32-bit address in reach of the selected form at ip. Counter conditions
/// use the canonical ignored BI=0. No automatic widening is performed here.
#[cfg(feature = "asm")]
pub fn branch(
    p: Profile,
    ip: u64,
    target: u64,
    width: Width,
    condition: Condition,
    link: bool,
) -> Result<Instruction<'static>> {
    let short = width == Width::Short;
    let (bo, bi) = match condition {
        Condition::Always => {
            let code = match (short, link) {
                (true, false) => SE_B,
                (true, true) => SE_BL,
                (false, false) => E_B,
                (false, true) => E_BL,
            };
            return from_code(p, ip, code, &[To(target)]);
        }
        Condition::Clear(bit) => (0, bit),
        Condition::Set(bit) => (1, bit),
        Condition::CounterNonzero => (2, 0),
        Condition::CounterZero => (3, 0),
    };
    if (short && (link || bo >= 2 || bi >= 4)) || bi >= 16 {
        return Err(Error::Operand);
    }
    let code = if short {
        SE_BC
    } else if link {
        E_BCL
    } else {
        E_BC
    };
    from_code(p, ip, code, &[Imm(bo), Imm(bi.into()), To(target)])
}
