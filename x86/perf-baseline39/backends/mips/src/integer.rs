//! Standard instruction encodings. The compact branch opcode map follows
//! MD00087 revision 6.06, Table A.29 and the individual instruction diagrams.
use super::*;

// Register constraints select different operations within a primary opcode.
// Keep their form IDs independent of the actual registers and displacement.
const ZERO: u32 = 1;
const EQUAL: u32 = 2;
const OVERFLOW: u32 = 3;
const DISTINCT: u32 = 4;
const INDEXED: u32 = 1;
const SPECIAL3: u32 = 31 << 26;

#[cfg(feature = "asm")]
mod assemble;
#[cfg(feature = "asm")]
pub use assemble::*;

pub(super) fn compact(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let op = w >> 26;
    let code = op << 26;
    let rs = w >> 21 & 31;
    let rt = w >> 16 & 31;
    let rel = |bits| {
        let next = i.ip.wrapping_add(4);
        To(address(
            i.profile,
            next.wrapping_add_signed(sign(w, bits) * 4),
        ))
    };
    i.modifiers |= COMPACT;
    match op {
        50 | 58 => {
            set(
                i,
                code,
                if op == 50 { "bc" } else { "balc" },
                &[rel(26)],
                0,
                0,
            );
            i.flow = if op == 50 {
                Flow::Branch
            } else {
                i.modifiers |= LINK;
                Flow::Call
            };
            return Ok(());
        }
        54 | 62 if rs == 0 => {
            // JIC and JIALC use a signed, unscaled byte offset from rt.
            set(
                i,
                code | INDEXED,
                if op == 54 { "jic" } else { "jialc" },
                &[g(rt), Signed(sign(w, 16))],
                1,
                0,
            );
            i.flow = if op == 62 {
                i.modifiers |= LINK;
                Flow::Call
            } else if rt == 31 && w & 0xffff == 0 {
                Flow::Return
            } else {
                Flow::Indirect
            };
            return Ok(());
        }
        _ => {}
    }
    i.modifiers |= FORBIDDEN_NEXT;
    i.flow = Flow::Conditional;
    match op {
        54 | 62 => set(
            i,
            code,
            if op == 54 { "beqzc" } else { "bnezc" },
            &[g(rs), rel(21)],
            1,
            0,
        ),
        8 | 24 if rs >= rt => set(
            i,
            code | OVERFLOW,
            if op == 8 { "bovc" } else { "bnvc" },
            &[g(rs), g(rt), rel(16)],
            3,
            0,
        ),
        _ if rs == 0 || rs == rt => {
            let name = match (op, rs == 0) {
                (6, true) => "blezalc",
                (6, false) => "bgezalc",
                (7, true) => "bgtzalc",
                (7, false) => "bltzalc",
                (8, true) => "beqzalc",
                (24, true) => "bnezalc",
                (22, true) => "blezc",
                (22, false) => "bgezc",
                (23, true) => "bgtzc",
                (23, false) => "bltzc",
                _ => return Err(Error::Unsupported),
            };
            if !matches!(op, 22 | 23) {
                // Restart after a fallthrough exception must see the original
                // source. This restriction does not apply to JIALC.
                if rt == 31 {
                    return Err(Error::Invalid);
                }
                i.modifiers |= LINK;
                i.flow = Flow::Call;
            }
            set(
                i,
                code | if rs == 0 { ZERO } else { EQUAL },
                name,
                &[g(rt), rel(16)],
                1,
                0,
            );
        }
        _ => {
            let name = match op {
                6 => "bgeuc",
                7 => "bltuc",
                8 => "beqc",
                22 => "bgec",
                23 => "bltc",
                24 => "bnec",
                _ => return Err(Error::Unsupported),
            };
            set(i, code | DISTINCT, name, &[g(rs), g(rt), rel(16)], 3, 0);
        }
    }
    Ok(())
}

pub(super) fn field(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let function = w & 63;
    let double = !matches!(function, 0 | 4);
    if double && i.profile.mode != 64 {
        return Err(Error::Unsupported);
    }
    let position = (w >> 6 & 31) + if matches!(function, 2 | 6) { 32 } else { 0 };
    let high = (w >> 11 & 31) + if matches!(function, 1 | 5 | 6) { 32 } else { 0 };
    let insert = function >= 4;
    let size = if insert {
        high.checked_sub(position).ok_or(Error::Invalid)? + 1
    } else {
        high + 1
    };
    if position + size > if double { 64 } else { 32 } {
        return Err(Error::Invalid);
    }
    let name = [
        "ext", "dextm", "dextu", "dext", "ins", "dinsm", "dinsu", "dins",
    ][function as usize];
    set(
        i,
        SPECIAL3 | function,
        name,
        &[
            g(w >> 16),
            g(w >> 21),
            Imm(position.into()),
            Imm(size.into()),
        ],
        if insert { 3 } else { 2 },
        1,
    );
    Ok(())
}

#[cfg(feature = "encode")]
pub(super) fn encode_compact(i: &Instruction<'_>, ip: u64) -> Result<u32> {
    use encoder::{r, rel, s};
    let [a, b, c, ..] = i.operands;
    let op = i.code >> 26;
    let tag = i.code & 7;
    let relative = |o, bits| rel(i.profile, o, ip, 4, bits);
    let fields = match (op, tag) {
        (50 | 58, 0) => relative(a, 26)?,
        (54 | 62, 0) => r(a)? << 21 | relative(b, 21)?,
        (54 | 62, INDEXED) => r(a)? << 16 | s(b, 16)?,
        (_, ZERO) => r(a)? << 16 | relative(b, 16)?,
        (_, EQUAL) => r(a)? << 21 | r(a)? << 16 | relative(b, 16)?,
        (_, DISTINCT | OVERFLOW) => r(a)? << 21 | r(b)? << 16 | relative(c, 16)?,
        _ => return Err(Error::Operand),
    };
    // A changed register relation must not silently change the operation.
    // The common encoder checks the resulting form ID against the request.
    Ok((op << 26) | fields)
}

#[cfg(feature = "encode")]
pub(super) fn encode_field(i: &Instruction<'_>) -> Result<u32> {
    use encoder::{r, u};
    let [a, b, c, d, ..] = i.operands;
    let rt = r(a)? << 16;
    let pos = u(c, 6)?;
    let size = u(d, 7)?;
    if size == 0 || pos + size > if i.code & 3 == 0 { 32 } else { 64 } {
        return Err(Error::Range);
    }
    let high = if i.code & 4 == 0 {
        size - 1
    } else {
        pos + size - 1
    };
    Ok(rt | r(b)? << 21 | (pos & 31) << 6 | (high & 31) << 11)
}
