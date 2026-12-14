use super::super::encode::{compact, extend};
use super::*;
use crate::encoder::{signed, u};

fn index(o: varcha_core::Operand<'_>) -> Result<u32> {
    match o {
        Index(v) if v < 32 => Ok(v),
        Index(_) => Err(Error::Range),
        _ => Err(Error::Operand),
    }
}
fn offset9(v: i64) -> Result<u32> {
    let n = signed(v, 9)?;
    Ok((n & 0x1e0) << 16 | n & 31)
}

// Callers compare all operand fields against the reconstructed instruction,
// including implicit choices of $gp, $0 and the memory access width.
pub(in crate::mips16) fn pack(i: &Instruction<'_>, f: Form) -> Result<u32> {
    f.require(i.profile)?;
    let [a, b, c, d, ..] = i.operands;
    let variable = match f {
        AddiuGp => {
            let Signed(n) = c else {
                return Err(Error::Operand);
            };
            compact(a)? << 8 | extend(signed(n, 16)?)
        }
        Lui | Andi | Ori | Xori => compact(a)? << 8 | extend(u(b, 16)?),
        LbGp | LbuGp | LhGp | LhuGp | LwGp | SbGp | ShGp | SwGp | Ll | Sc | Lwl | Lwr | Swl
        | Swr | Pref | Cache => {
            let Mem(m) = b else {
                return Err(Error::Operand);
            };
            match f {
                Pref | Cache => {
                    u(a, 5)? << 16 | compact(Reg(m.base))? << 8 | offset9(m.displacement)?
                }
                Ll | Sc | Lwl | Lwr | Swl | Swr => {
                    compact(Reg(m.base))? << 16 | compact(a)? << 8 | offset9(m.displacement)?
                }
                _ => compact(a)? << 8 | extend(signed(m.displacement, 16)?),
            }
        }
        Ext | Ins | InsZero => {
            let pos = u(c, 5)?;
            let size = u(d, 6)?;
            if size == 0 || size + pos > 32 {
                return Err(Error::Range);
            }
            let end = if f == Ext { size - 1 } else { size + pos - 1 };
            let src = if f == InsZero { 0 } else { compact(b)? << 8 };
            pos << 22 | end << 16 | src | compact(a)? << 5
        }
        Movn | MovnZero | Movz | MovzZero | Movtn | MovtnZero | Movtz | MovtzZero => {
            let src = if matches!(f, MovnZero | MovzZero | MovtnZero | MovtzZero) {
                0
            } else {
                compact(b)? << 16
            };
            let test = if matches!(f, Movn | MovnZero | Movz | MovzZero) {
                compact(c)? << 5
            } else {
                0
            };
            compact(a)? << 8 | src | test
        }
        Ehb | Pause | Di | Ei | Dmt | Emt | Dvpe | Evpe => 0,
        Sync => u(a, 5)? << 22,
        Rdhwr => compact(a)? << 5 | index(b)? << 16,
        Mfc0 | Mtc0 => compact(a)? << 5 | index(b)? | u(c, 3)? << 21,
        DiReg | EiReg | DmtReg | EmtReg | DvpeReg | EvpeReg => compact(a)? << 5,
    };
    Ok(f.code() | variable)
}
