//! POWER10 8LS and 8RR pairs. The compact instruction ID carries the
//! suffix primary, plus the 8LS R bit or an 8RR selector.
use super::*;

// Bit 7 distinguishes 8LS vector storage from the MLS scalar forms that
// share the same primary suffix (e.g. plxv and plfd).
pub(super) const fn storage(op: u32) -> u32 {
    0x0400_0080 | op << 1
}
pub(super) const fn rr(op: u32, selector: u32) -> u32 {
    0x0500_0000 | op << 1 | selector << 8
}

pub(super) fn fixed(code: u32) -> (u32, u32) {
    let op = code >> 1 & 63;
    let selector = code >> 8 & 3;
    match code >> 24 {
        4 => (0x0400_0000 | (code & 1) << 20, op << 26),
        5 => (
            0x0500_0000,
            op << 26 | selector << if op == 32 { 17 } else { 4 },
        ),
        7 => (mma::PREFIX, mma::SUFFIX | (code & 0x7f8)),
        _ => (0, code),
    }
}
pub(super) fn lookup(code: u32) -> Option<Recipe> {
    let op = code >> 1 & 63;
    let selector = code >> 8 & 3;
    let (name, fields, flags): (_, &'static [Field], _) = match code >> 24 {
        4 if code & !1 == storage(op) => match op {
            42 => ("plxsd", &[T, Long(64)], 0),
            43 => ("plxssp", &[T, Long(32)], 0),
            46 => ("pstxsd", &[T, Long(64)], STORE),
            47 => ("pstxssp", &[T, Long(32)], STORE),
            50 => ("plxv", &[PxT(26), Long(128)], 0),
            54 => ("pstxv", &[PxT(26), Long(128)], STORE),
            58 => ("plxvp", &[Pair, Long(256)], 0),
            62 => ("pstxvp", &[Pair, Long(256)], STORE),
            _ => return None,
        },
        5 if code == rr(op, selector) => match (op, selector) {
            (32, 0) => ("xxsplti32dx", &[PxT(16), U(17, 1), PxImm(32)], ACC),
            (32, 2) => ("xxspltidp", &[PxT(16), PxImm(32)], 0),
            (32, 3) => ("xxspltiw", &[PxT(16), PxImm(32)], 0),
            (33, _) => (
                ["xxblendvb", "xxblendvh", "xxblendvw", "xxblendvd"][selector as usize],
                &[Xt, Xa, Xb, Xc],
                0,
            ),
            (34, 0) => ("xxpermx", &[Xt, Xa, Xb, Xc, PxImm(3)], 0),
            (34, 1) => ("xxeval", &[Xt, Xa, Xb, Xc, PxImm(8)], 0),
            _ => return None,
        },
        _ => return None,
    };
    Some(form(code, P10, name, fields, flags))
}

pub(in crate::vector) fn classify(prefix: u32, w: u32) -> Option<Recipe> {
    let op = w >> 26;
    let code = match prefix >> 24 {
        4 => {
            storage(match op {
                51 | 55 => op - 1,
                _ => op,
            }) | (prefix >> 20 & 1)
        }
        5 => {
            let selector = if op == 32 {
                if w & 1 << 18 == 0 { 0 } else { w >> 17 & 3 }
            } else {
                w >> 4 & 3
            };
            rr(op, selector)
        }
        7 if op == 59 => return mma::outer(w, true),
        _ => return None,
    };
    lookup(code)
}

pub(crate) fn decode(i: &mut Instruction<'_>, prefix: u32, w: u32) -> Option<Result<()>> {
    let d = classify(prefix, w)?;
    i.modifiers |= PREFIXED;
    if prefix >> 24 == 4 && prefix & 1 << 20 != 0 {
        if w & 0x1f0000 != 0 {
            return Some(Err(Error::Invalid));
        }
        i.modifiers |= PC_RELATIVE;
    }
    Some(decode_parts(i, prefix, w, d))
}

#[cfg(feature = "encode")]
pub(crate) fn encode(i: &Instruction<'_>, ip: u64, d: Recipe) -> Result<(u32, u32)> {
    use crate::encoder::{r, signed, u};
    if ip & 63 == 60 {
        return Err(Error::Alignment);
    }
    if level(i.profile) < Some(d.level) {
        return Err(Error::Unsupported);
    }
    if i.code != d.code || i.operands().len() != d.fields.len() {
        return Err(Error::Operand);
    }
    let (mut prefix, mut suffix) = fixed(d.code);
    for (&field, &value) in d.fields.iter().zip(&i.operands) {
        match field {
            Long(_) => {
                let Mem(m) = value else {
                    return Err(Error::Operand);
                };
                let displacement = if d.code & 1 != 0 {
                    m.target.ok_or(Error::Operand)?.wrapping_sub(ip) as i64
                } else {
                    suffix |= r(Reg(m.base))? << 16;
                    m.displacement
                };
                let n = signed(displacement, 34)?;
                prefix |= (n >> 16) as u32;
                suffix |= n as u32 & 65535;
            }
            PxImm(32) => {
                let n = u(value, 32)?;
                prefix |= n >> 16;
                suffix |= n & 65535;
            }
            PxImm(n) => prefix |= u(value, n.into())?,
            PxU(s, n) => prefix |= u(value, n.into())? << s,
            _ => suffix |= field.encode(value)?,
        }
    }
    Ok((prefix, suffix))
}
