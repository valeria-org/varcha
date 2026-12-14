//! FEAT_LS64 64-byte transfers and FEAT_GCS stores.
use super::*;

impl Op {
    /// LD64B: single-copy atomic 64-byte load into eight consecutive X registers
    /// (FEAT_LS64).
    pub const LD64B: Self = Self(0xf83f_d000);
    /// ST64B: single-copy atomic 64-byte store from eight consecutive X registers
    /// (FEAT_LS64).
    pub const ST64B: Self = Self(0xf83f_9000);
    /// ST64BV: 64-byte store with a status result (FEAT_LS64_V).
    pub const ST64BV: Self = Self(0xf820_b000);
    /// ST64BV0: 64-byte store with a status result, inserting ACCDATA_EL1 into the first
    /// doubleword (FEAT_LS64_ACCDATA).
    pub const ST64BV0: Self = Self(0xf820_a000);
    /// GCSSTR: store to the Guarded Control Stack (FEAT_GCS).
    pub const GCSSTR: Self = Self(0xd91f_0c00);
    /// GCSSTTR: unprivileged store to the Guarded Control Stack (FEAT_GCS).
    pub const GCSSTTR: Self = Self(0xd91f_1c00);

    /// Minimum extension required to encode this operation. RPRFM is legal
    /// on the base profile, with no register or memory effects there.
    pub const fn extensions(self) -> u64 {
        match self {
            Self::LD64B | Self::ST64B => ext::LS64,
            Self::ST64BV => ext::LS64_V,
            Self::ST64BV0 => ext::LS64_ACCDATA,
            Self::GCSSTR | Self::GCSSTTR => ext::GCS,
            _ => 0,
        }
    }

    /// The data register selects a consecutive group of eight X registers.
    pub const fn ls64(self) -> bool {
        matches!(
            self,
            Self::LD64B | Self::ST64B | Self::ST64BV | Self::ST64BV0
        )
    }
    /// Whether the form has a status register (Xs) as its first operand: ST64BV and ST64BV0.
    pub const fn status(self) -> bool {
        matches!(self, Self::ST64BV | Self::ST64BV0)
    }
    pub(super) fn enabled(self, p: Profile) -> bool {
        let any = match self.extensions() {
            ext::LS64 => ext::LS64 | ext::LS64_V | ext::LS64_ACCDATA,
            ext::LS64_V => ext::LS64_V | ext::LS64_ACCDATA,
            ext::LS64_ACCDATA => ext::LS64_ACCDATA,
            ext::GCS => ext::GCS,
            _ => return true,
        };
        p.extensions & any != 0
    }

    /// The form ID, modifiers and availability of [Op::special_decode].
    pub(in crate::load) fn special_head(self, p: &Profile, w: u32) -> Result<a64::base::Head> {
        let t = w & 31;
        if self.ls64() && (t > 22 || t & 1 != 0) {
            return Err(Error::Invalid);
        }
        let modifiers = if self == Self::GCSSTTR {
            UNPRIVILEGED
        } else {
            0
        };
        Ok(a64::base::Head::extended(
            self.code(),
            modifiers,
            self.enabled(*p),
        ))
    }

    pub(in crate::load) fn special_decode(self, i: &mut Instruction<'_>, w: u32) -> Result<()> {
        let name = match self {
            Self::LD64B => "ld64b",
            Self::ST64B => "st64b",
            Self::ST64BV => "st64bv",
            Self::ST64BV0 => "st64bv0",
            Self::GCSSTR => "gcsstr",
            Self::GCSSTTR => "gcssttr",
            _ => return Err(Error::Unsupported),
        };
        let t = w & 31;
        if self.ls64() && (t > 22 || t & 1 != 0) {
            return Err(Error::Invalid);
        }
        let data = Reg(gp(t, true, false));
        let base = gp(w >> 5 & 31, true, true);
        let mem = Mem(memory(base, 0, if self.ls64() { 512 } else { 64 }));
        i.available = self.enabled(i.profile);
        if self == Self::GCSSTTR {
            i.modifiers |= UNPRIVILEGED;
        }
        if self.status() {
            let status = Reg(gp(w >> 16 & 31, true, false));
            set(i, self.code(), name, &[status, data, mem], 2, 5);
        } else {
            let (read, write) = if self == Self::LD64B { (2, 1) } else { (1, 2) };
            set(i, self.code(), name, &[data, mem], read, write);
        }
        Ok(())
    }

    #[cfg(feature = "encode")]
    pub(in crate::load) fn special_encode(self, i: &Instruction<'_>) -> Result<u32> {
        if !self.enabled(i.profile) || !i.available {
            return Err(Error::Profile);
        }
        let [a, b, c, ..] = i.operands;
        let (s, t, m) = if self.status() {
            (r(a)? << 16, b, c)
        } else {
            (0, a, b)
        };
        let Mem(mem) = m else {
            return Err(Error::Operand);
        };
        let t = r(t)?;
        if self.ls64() && (t > 22 || t & 1 != 0) {
            return Err(Error::Operand);
        }
        Ok(self.code() | s | r(Reg(mem.base))? << 5 | t)
    }
}

/// A necessary condition for [parse]: GCSSTR and GCSSTTR, LD64B and ST64B,
/// and ST64BV and ST64BV0. The tests combine without branches.
#[inline(always)]
fn candidate(w: u32) -> bool {
    (w & 0xffff_ec00 == 0xd91f_0c00)
        | (w & 0xffff_bc00 == 0xf83f_9000)
        | (w & 0xffe0_ec00 == 0xf820_a000)
}

#[inline(always)]
pub(in crate::load) fn parse(w: u32) -> Option<Op> {
    if !candidate(w) {
        return None;
    }
    let fixed = Op(w & 0xffff_fc00);
    if matches!(fixed, Op::LD64B | Op::ST64B | Op::GCSSTR | Op::GCSSTTR) {
        return Some(fixed);
    }
    let status = Op(w & 0xffe0_fc00);
    status.status().then_some(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The selection never reads bits 9:0.
    #[test]
    fn candidate_is_necessary() {
        for high in 0..1u32 << 22 {
            let w = high << 10;
            let fixed = Op(w & 0xffff_fc00);
            let full = matches!(fixed, Op::LD64B | Op::ST64B | Op::GCSSTR | Op::GCSSTTR)
                || Op(w & 0xffe0_fc00).status();
            assert_eq!(parse(w).is_some(), full, "{w:08x}");
            if full {
                assert!(candidate(w), "{w:08x}");
            }
        }
    }
}
