//! Arm extension bits in [`varcha_core::Profile::extensions_1`].
//!
//! Together with [`crate::opt`] and [`crate::ext`], this keeps each
//! `Profile` word's constants in its own module so callers cannot mix bits
//! across words.

pub use crate::cde::MASK as CDE_MASK;
pub use crate::mve::{FLOAT as MVE_FLOAT, MAIN};
pub use crate::status::{PACBTI, SECURITY};
pub use crate::thumb16::BASELINE;
pub use crate::{R_PROFILE, R_SP_ONLY};

/// Armv8-M Custom Datapath Extension coprocessor 0.
pub const CDE0: u64 = crate::cde::extension(0);
/// Armv8-M Custom Datapath Extension coprocessor 1.
pub const CDE1: u64 = crate::cde::extension(1);
/// Armv8-M Custom Datapath Extension coprocessor 2.
pub const CDE2: u64 = crate::cde::extension(2);
/// Armv8-M Custom Datapath Extension coprocessor 3.
pub const CDE3: u64 = crate::cde::extension(3);
/// Armv8-M Custom Datapath Extension coprocessor 4.
pub const CDE4: u64 = crate::cde::extension(4);
/// Armv8-M Custom Datapath Extension coprocessor 5.
pub const CDE5: u64 = crate::cde::extension(5);
/// Armv8-M Custom Datapath Extension coprocessor 6.
pub const CDE6: u64 = crate::cde::extension(6);
/// Armv8-M Custom Datapath Extension coprocessor 7.
pub const CDE7: u64 = crate::cde::extension(7);

/// The `Profile::extensions_1` bits of [`crate::DEFAULT`]: none.
pub const DEFAULT: u64 = 0;

/// Every accepted bit of `Profile::extensions_1`.
pub const MASK: u64 = crate::EXTENSIONS_1;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{A32_R, A64, M_PROFILE, THUMB, check_profile};

    #[test]
    fn ext_1_module_matches_extensions_1_mask() {
        let bits = [
            MVE_FLOAT, MAIN, SECURITY, PACBTI, BASELINE, R_PROFILE, R_SP_ONLY, CDE0, CDE1, CDE2,
            CDE3, CDE4, CDE5, CDE6, CDE7,
        ];
        let mut mask = 0u64;
        for bit in bits {
            assert_eq!(bit.count_ones(), 1, "expected single bit, got {bit:#x}");
            assert_eq!(mask & bit, 0, "duplicate bit {bit:#x}");
            mask |= bit;
        }
        assert_eq!(
            CDE0 | CDE1 | CDE2 | CDE3 | CDE4 | CDE5 | CDE6 | CDE7,
            CDE_MASK
        );
        assert_eq!(MASK, mask);
        assert_eq!(MASK, crate::EXTENSIONS_1);
        assert_eq!(DEFAULT, crate::DEFAULT.extensions_1);
        assert!(check_profile(A64).is_ok());
        assert!(check_profile(A64.with_extensions_1(1)).is_err());
        assert!(check_profile(A32_R).is_ok());
        assert!(check_profile(THUMB.with_options(M_PROFILE).with_extensions_1(CDE0)).is_ok());
    }
}
