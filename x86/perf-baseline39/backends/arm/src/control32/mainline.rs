//! Mainline control transfers, target tests, clear-multiple and PACBTI.
//! DDI0553B.v C2.4.17-18, 27-30, 36, 135-137, 180 and 254.
use super::*;

const ESB: u32 = 0xf3af_8010;
const SG: u32 = 0xe97f_e97f;
const BXNS: u32 = 0x4704;
const BLXNS: u32 = 0x4784;
const TT: u32 = 0xe840_f000;
const TTT: u32 = 0xe840_f040;
const TTA: u32 = 0xe840_f080;
const TTAT: u32 = 0xe840_f0c0;
const CLRM: u32 = 0xe89f_0000;
const BTI: u32 = 0xf3af_800f;
const PAC: u32 = 0xf3af_801d;
const AUT: u32 = 0xf3af_802d;
const PACBTI: u32 = 0xf3af_800d;
const AUTG: u32 = 0xfb50_0f00;
const BXAUT: u32 = 0xfb50_0f10;
const PACG: u32 = 0xfb60_f000;
const TRIPLE: [Operand<'static>; 3] = [Reg(12), Reg(14), Reg(13)];
pub(super) const FORMS: &[Op] = &[
    op("esb", 0, ESB, Mainline),
    op("sg", 0, SG, Mainline),
    op("bxns", 0, BXNS, Mainline),
    op("blxns", 0, BLXNS, Mainline),
    op("tt", 0, TT, Mainline),
    op("ttt", 0, TTT, Mainline),
    op("tta", 0, TTA, Mainline),
    op("ttat", 0, TTAT, Mainline),
    op("clrm", 0, CLRM, Mainline),
    op("bti", 0, BTI, Mainline),
    op("pac", 0, PAC, Mainline),
    op("aut", 0, AUT, Mainline),
    op("pacbti", 0, PACBTI, Mainline),
    op("autg", 0, AUTG, Mainline),
    op("bxaut", 0, BXAUT, Mainline),
    op("pacg", 0, PACG, Mainline),
];

pub(super) fn key(w: u32) -> Option<u32> {
    Some(match w {
        SG | ESB | BTI | PAC | AUT | PACBTI => w,
        _ if matches!(w & !0x78, BXNS | BLXNS) => w & !0x78,
        _ if w & 0xfff0_f03f == TT => w & 0xfff0_f0ff,
        _ if w & 0xffff_2000 == CLRM => CLRM,
        // Ra = 1111 in the two FB5x instructions selects SMMUL(R).
        _ if w & 0xfff0_0fe0 == AUTG && w & 0xf000 != 0xf000 => w & 0xfff0_0ff0,
        _ if w & 0xfff0_f0f0 == PACG => PACG,
        _ => return None,
    })
}

pub(super) fn arity(k: u32) -> usize {
    match k {
        SG | ESB | BTI => 0,
        BXNS | BLXNS | CLRM => 1,
        TT | TTT | TTA | TTAT => 2,
        _ => 3,
    }
}
pub(super) fn conditional(k: u32) -> bool {
    !matches!(k, SG | BTI | PAC | PACBTI | AUT)
}
pub(super) fn enabled(p: Profile, k: u32) -> bool {
    match k {
        BXNS | BLXNS | TTA | TTAT => p.extensions_hi & status::SECURITY != 0,
        CLRM => p.extensions_hi & mve::MAIN != 0 || p.options & MVE != 0,
        AUTG | PACG | BXAUT => p.extensions_hi & status::PACBTI != 0,
        _ => true,
    }
}
pub(super) fn no_effect(p: Profile, k: u32) -> bool {
    match k {
        ESB => p.extensions_hi & mve::MAIN == 0 && p.options & MVE == 0,
        SG => p.extensions_hi & status::SECURITY == 0,
        AUT | PAC | PACBTI | BTI => p.extensions_hi & status::PACBTI == 0,
        _ => false,
    }
}

pub(super) fn unpack(i: &mut Instruction<'_>, w: u32, f: Op) -> Result<()> {
    let k = f.thumb;
    let r = |bits: u32| Reg((bits & 15) as u16);
    let n = r(w >> 16);
    let m = r(w);
    let d = r(w >> 8);
    let a = r(w >> 12);
    let dest = |x| !matches!(x, Reg(13 | 15));
    let idle = no_effect(i.profile, k);
    let valid = match k {
        ESB => {
            // DDI0553B.v C2.4.62 permits a condition in Thumb IT state.
            set(i, k, f.name, &[], 0, 0);
            true
        }
        SG | BTI => {
            if k == SG {
                // SG is unconditional even inside IT. Keep the saved IT
                // mask so its containing block still moves as one unit.
                i.modifiers &= !(PRED | 15);
                i.effects.read &= !NZCV;
            } else if condition(i).is_some() {
                return Err(Error::Context);
            }
            set(i, k, f.name, &[], 0, 0);
            true
        }
        PAC | PACBTI | AUT => {
            if condition(i).is_some() {
                return Err(Error::Context);
            }
            let (reads, writes) = if idle {
                (0, 0)
            } else if k == AUT {
                (7, 0)
            } else {
                (6, 1)
            };
            set(i, k, f.name, &TRIPLE, reads, writes);
            true
        }
        BXNS | BLXNS => {
            let target = r(w >> 3);
            i.flow = if k == BLXNS {
                i.modifiers |= LINK;
                Flow::Call
            } else if target == Reg(14) {
                Flow::Return
            } else {
                Flow::Indirect
            };
            set(i, k, f.name, &[target], 1, 0);
            dest(target)
        }
        TT | TTT | TTA | TTAT => {
            set(i, k, f.name, &[d, n], 2, 1);
            dest(d) && n != Reg(15)
        }
        CLRM => {
            let mask = w & 0xdfff;
            if mask & 0x8000 != 0 {
                i.effects.cleared |= NZCV | media::Q;
                if i.profile.options & (MVE | DSP) != 0 {
                    i.effects.cleared |= media::GE
                }
            }
            set(i, k, f.name, &[Imm(mask.into())], 0, 0);
            mask != 0
        }
        PACG => {
            set(i, k, f.name, &[d, n, m], 6, 1);
            dest(d) && n != Reg(15) && m != Reg(15)
        }
        AUTG | BXAUT => {
            if k == BXAUT {
                i.flow = if n == Reg(14) {
                    Flow::Return
                } else {
                    Flow::Indirect
                }
            }
            set(i, k, f.name, &[a, n, m], 7, 0);
            dest(a) && n != Reg(15) && m != Reg(15) && (k != BXAUT || n != Reg(13))
        }
        _ => return Err(Error::Invalid),
    };
    i.available = valid && enabled(i.profile, k);
    Ok(())
}

#[cfg(feature = "encode")]
pub(super) fn word(i: &Instruction<'_>, op: Op) -> Result<u32> {
    let k = op.thumb;
    if !enabled(i.profile, k) {
        return Err(Error::Profile);
    }
    let [a, b, c, ..] = i.operands;
    let r = |o, sp| match o {
        Reg(n @ (0..=12 | 14)) => Ok(u32::from(n)),
        Reg(13) if sp => Ok(13),
        _ => Err(Error::Operand),
    };
    let bits = match k {
        SG | ESB | BTI => 0,
        PAC | PACBTI | AUT if i.operands[..3] == TRIPLE => 0,
        BXNS | BLXNS => r(a, false)? << 3,
        TT | TTT | TTA | TTAT => r(a, false)? << 8 | r(b, true)? << 16,
        CLRM => {
            let field = imm(a)?;
            if field == 0 || field & !0xdfff != 0 {
                return Err(Error::Operand);
            }
            field
        }
        PACG => r(a, false)? << 8 | r(b, true)? << 16 | r(c, true)?,
        AUTG | BXAUT => r(a, false)? << 12 | r(b, k == AUTG)? << 16 | r(c, true)?,
        _ => return Err(Error::Operand),
    };
    Ok(k | bits)
}

#[cfg(feature = "format")]
pub(crate) fn list(
    i: &Instruction<'_>,
    o: &mut varcha_core::printing::Printer<'_, '_>,
) -> core::fmt::Result {
    use core::fmt::{Error as E, Write};
    use varcha_core::printing::Role;
    let Imm(value) = i.operands[0] else {
        return Err(E);
    };
    o.separator(true)?;
    o.operand(0);
    o.write_char('{')?;
    let mut first = true;
    for n in 0..16 {
        if value & (1 << n) == 0 {
            continue;
        }
        if !first {
            o.separator(false)?
        }
        first = false;
        if n == 15 {
            o.tag(Role::Register, "apsr")?
        } else {
            print::reg(o, n, false)?
        }
    }
    o.write_char('}')
}
