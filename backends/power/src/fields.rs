//! Operand field codecs shared by the extended and system catalogs.
use super::*;

pub(super) fn supports(p: Profile, base: Profile) -> bool {
    p.mode >= base.mode
        && match base.options {
            POWER8 => p.options & (POWER8 | POWER9 | POWER10) != 0,
            POWER9 => p.options & (POWER9 | POWER10) != 0,
            POWER10 => p.options & POWER10 != 0,
            _ => true,
        }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Field {
    Fpr(u8),
    Pair(u8),
    Vr(u8),
    Gpr(u8),
    Uns(u8, u8),
    Exp,
    Si,
    HashMem,
    Suffix,
    Indexed(u16),
    Spr,
}
use Field::*;
impl Field {
    pub(super) fn mask(self) -> u32 {
        match self {
            Fpr(s) | Pair(s) | Vr(s) | Gpr(s) => 31 << s,
            Uns(s, b) => ((1 << b) - 1) << s,
            Exp => 31 << 16,
            Si => 0xffff,
            HashMem => 0x03ff_0001,
            Suffix => u32::MAX,
            Indexed(_) | Spr => 0x001f_f800,
        }
    }
    pub(super) fn unpack(self, w: u32) -> Result<Operand<'static>> {
        Ok(match self {
            Fpr(s) => fp::f(w >> s),
            Pair(s) if (w >> s) & 1 == 0 => fp::f(w >> s),
            Pair(_) => return Err(Error::Invalid),
            Vr(s) => Reg(VR + ((w >> s) & 31) as u16),
            Gpr(s) => g(w >> s),
            Uns(s, _) => Imm(((w & self.mask()) >> s).into()),
            Exp => Signed(sign((w >> 16).into(), 5)),
            Si => Signed(sign(w.into(), 16)),
            HashMem => {
                let base = ((w >> 16) & 31) as u16;
                if base == 0 {
                    return Err(Error::Invalid);
                }
                let d = ((w >> 21) & 31) | ((w & 1) << 5);
                Mem(Memory {
                    base,
                    displacement: i64::from(d) * 8 - 512,
                    width: 64,
                    ..Memory::default()
                })
            }
            Suffix => Imm(w.into()),
            Indexed(width) => Mem(Memory {
                base: (w >> 16 & 31) as u16,
                index: (w >> 11 & 31) as u16,
                scale: 1,
                width,
                ..Memory::default()
            }),
            Spr => Imm(((w >> 16 & 31) | (w >> 6 & 992)).into()),
        })
    }

    #[cfg(feature = "encode")]
    pub(super) fn pack(self, o: Operand<'_>) -> Result<u32> {
        use encoder::{r, si, signed, u};
        let reg = |base: u16| match o {
            Reg(k) if (base..base + 32).contains(&k) => Ok(u32::from(k - base)),
            _ => Err(Error::Operand),
        };
        Ok(match self {
            Fpr(s) => reg(FPR)? << s,
            Pair(s) => {
                let k = reg(FPR)?;
                if k & 1 != 0 {
                    return Err(Error::Invalid);
                }
                k << s
            }
            Vr(s) => reg(VR)? << s,
            Gpr(s) => r(o)? << s,
            Uns(s, b) => u(o, b.into())? << s,
            Exp => (signed(si(o)?, 5)? as u32) << 16,
            Si => signed(si(o)?, 16)? as u32,
            HashMem => {
                let Mem(m) = o else {
                    return Err(Error::Operand);
                };
                if !(1..=31).contains(&m.base)
                    || m.index != 0
                    || m.scale != 0
                    || m.width != 64
                    || m.target.is_some()
                {
                    return Err(Error::Operand);
                }
                if m.displacement & 7 != 0 {
                    return Err(Error::Alignment);
                }
                if !(-512..=-8).contains(&m.displacement) {
                    return Err(Error::Range);
                }
                let d = ((m.displacement + 512) >> 3) as u32;
                (d & 31) << 21 | u32::from(m.base) << 16 | d >> 5
            }
            Suffix => u(o, 32)?,
            Indexed(width) => {
                let Mem(m) = o else {
                    return Err(Error::Operand);
                };
                if m.scale != 1 || m.width != width || m.target.is_some() || m.displacement != 0 {
                    return Err(Error::Operand);
                }
                r(Reg(m.base))? << 16 | r(Reg(m.index))? << 11
            }
            Spr => {
                let n = u(o, 10)?;
                (n & 31) << 16 | (n >> 5) << 11
            }
        })
    }
}
