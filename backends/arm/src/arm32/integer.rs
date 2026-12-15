//! Classic A32 multiply including flag-setting forms.
use super::*;

pub(super) fn multiply(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let n = w >> 16 & 15;
    let d = w >> 12 & 15;
    let s = w >> 8 & 15;
    let m = w & 15;
    let op = (w >> 20 & 15) as usize;
    if matches!(op, 5 | 7) {
        return Err(Error::Unsupported);
    }
    if [n, d, s, m].contains(&15) {
        return Err(Error::Invalid);
    }
    let code = w & 0x0ff0_00f0;
    let name = [
        "mul", "muls", "mla", "mlas", "umaal", "", "mls", "", "umull", "umulls", "umlal", "umlals",
        "smull", "smulls", "smlal", "smlals",
    ][op];
    match op {
        0 | 1 => {
            if d != 0 {
                return Err(Error::Invalid);
            }
            set(i, code, name, &[g(n), g(m), g(s)], 6, 1)
        }
        2 | 3 | 6 => set(i, code, name, &[g(n), g(m), g(s), g(d)], 14, 1),
        _ => {
            if n == d {
                return Err(Error::Invalid);
            }
            let acc = op == 4 || op & 2 != 0;
            set(
                i,
                code,
                name,
                &[g(d), g(n), g(m), g(s)],
                if acc { 15 } else { 12 },
                3,
            )
        }
    }
    if op & 1 != 0 {
        i.effects.written = NF | ZF
    }
    Ok(())
}

#[cfg(feature = "encode")]
pub(super) fn encode_mul(i: &Instruction<'_>) -> Result<u32> {
    let [a, b, c, d, ..] = i.operands;
    Ok(match i.code >> 20 & 15 {
        0 | 1 => r(a)? << 16 | r(b)? | r(c)? << 8,
        2 | 3 | 6 => r(a)? << 16 | r(b)? | r(c)? << 8 | r(d)? << 12,
        _ => r(a)? << 12 | r(b)? << 16 | r(c)? | r(d)? << 8,
    })
}
