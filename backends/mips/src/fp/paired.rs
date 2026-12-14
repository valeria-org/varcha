//! Paired-single operations use a single 64-bit FPR for two 32-bit lanes.
use super::*;

const CONDITIONS: [&str; 16] = [
    "c.f.ps",
    "c.un.ps",
    "c.eq.ps",
    "c.ueq.ps",
    "c.olt.ps",
    "c.ult.ps",
    "c.ole.ps",
    "c.ule.ps",
    "c.sf.ps",
    "c.ngle.ps",
    "c.seq.ps",
    "c.ngl.ps",
    "c.lt.ps",
    "c.nge.ps",
    "c.le.ps",
    "c.ngt.ps",
];

fn condition_pair(i: &mut Instruction<'_>, k: u32, write: bool) -> Result<Operand<'static>> {
    if k & 1 != 0 {
        return Err(Error::Invalid);
    }
    let cc = condition(i, k, write);
    i.effects.read *= 3;
    i.effects.written *= 3;
    Ok(cc)
}

fn paired_bank(i: &mut Instruction<'_>) -> Result<Profile> {
    if i.profile.options & R6 != 0 {
        return Err(Error::Unsupported);
    }
    i.available &= i.profile.options & PAIRED_SINGLE != 0;
    Ok(bank(i, true))
}

pub(super) fn operation(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let p = paired_bank(i)?;
    let code = w & 0xffe0_003f;
    let double = |n| fp_id(p, n, true).map(Reg);
    let single = |n| fp_id(p, n, false).map(Reg);
    let ft = w >> 16 & 31;
    if code == 0x4600_0026 {
        set(
            i,
            code,
            "cvt.ps.s",
            &[double(w >> 6)?, single(w >> 11)?, single(ft)?],
            6,
            1,
        );
        return Ok(());
    }
    let fd = double(w >> 6)?;
    let fs = double(w >> 11)?;
    let k = w & 63;
    match k {
        0..=2 | 44..=47 => {
            let name = match k {
                0 => "add.ps",
                1 => "sub.ps",
                2 => "mul.ps",
                _ => ["pll.ps", "plu.ps", "pul.ps", "puu.ps"][(k - 44) as usize],
            };
            set(i, code, name, &[fd, fs, double(ft)?], 6, 1);
        }
        5..=7 | 32 | 40 => {
            if ft != 0 {
                return Err(Error::Invalid);
            }
            let name = match k {
                5 => "abs.ps",
                6 => "mov.ps",
                7 => "neg.ps",
                32 => "cvt.s.pu",
                _ => "cvt.s.pl",
            };
            let dest = if k >= 32 { single(w >> 6)? } else { fd };
            set(i, code, name, &[dest, fs], 2, 1)
        }
        17 if ft & 2 == 0 => {
            let cc = condition_pair(i, ft >> 2, false)?;
            let name = if ft & 1 == 0 { "movf.ps" } else { "movt.ps" };
            // Each lane can independently retain its old value.
            set(i, code | w & 0x10000, name, &[fd, fs, cc], 7, 1);
            i.modifiers |= CONDITIONAL_WRITE;
        }
        18 | 19 => {
            set(
                i,
                code,
                if k == 18 { "movz.ps" } else { "movn.ps" },
                &[fd, fs, g(ft)],
                6,
                1,
            );
            i.modifiers |= CONDITIONAL_WRITE;
        }
        48..=63 if w & 0xc0 == 0 => {
            let cc = condition_pair(i, w >> 8, true)?;
            set(
                i,
                code,
                CONDITIONS[(k - 48) as usize],
                &[cc, fs, double(ft)?],
                6,
                1,
            )
        }
        _ => return Err(Error::Unsupported),
    }
    Ok(())
}

pub(super) fn extended(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let p = paired_bank(i)?;
    let code = w & 0xfc00_003f;
    let f = |shift| fp_id(p, w >> shift, true).map(Reg);
    if w & 63 == 30 {
        set(
            i,
            code,
            "alnv.ps",
            &[f(6)?, f(11)?, f(16)?, g(w >> 21)],
            14,
            1,
        );
    } else {
        let name = ["madd.ps", "msub.ps", "nmadd.ps", "nmsub.ps"][(w >> 3 & 3) as usize];
        set(i, code, name, &[f(6)?, f(21)?, f(11)?, f(16)?], 14, 1);
    }
    Ok(())
}
