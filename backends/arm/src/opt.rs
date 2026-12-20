//! Arm option bits in [`varcha_core::Profile::options`].
//!
//! Together with [`crate::ext`] and [`crate::ext_1`], this mirrors
//! `varcha_x86::{opt, ext, ext_1, ext_2}` so callers cannot mix option bits
//! and extension bits between `Profile` words.

pub use crate::{
    AES, APPLE_AMX, APPLE_M1_SYS, BF16, BIG_ENDIAN, CMPBR, CPA, CRC32, CRYPTO, CRYPTO_EXT, CSSC,
    DOTPROD, DSP, F8F16MM, F8F32MM, F32MM, F64MM, FAMINMAX, FCMA, FHM, FLAGM, FLAGM2, FP8, FP8DOT2,
    FP8DOT4, FP8FMA, FP16, FPRCVT, FRINTTS, HBC, I8MM, JSCVT, LOR, LRCPC, LRCPC2, LSE, LSE128, LUT,
    M_FP, M_FP64, M_PROFILE, MTE, MTE2, MVE, NO_ASIMD, NO_FP, PAUTH, PAUTH_LR, PMULL, RDM, SHA1,
    SHA3, SHA256, SHA512, SM3, SM4, SME, SME_B16B16, SME_F16F16, SME_F64F64, SME_I16I64, SME2, SVE,
    SVE_B16B16, SVE_BFSCALE, SVE2,
};

/// The `Profile::options` bits of [`crate::DEFAULT`]: none.
pub const DEFAULT: u64 = 0;

/// Every accepted A64 bit of `Profile::options`.
pub const A64_MASK: u64 = SVE
    | NO_FP
    | NO_ASIMD
    | FP16
    | AES
    | PMULL
    | SHA1
    | SHA256
    | SHA512
    | SHA3
    | SM3
    | SM4
    | RDM
    | DOTPROD
    | BF16
    | I8MM
    | FCMA
    | FHM
    | JSCVT
    | FRINTTS
    | CRC32
    | APPLE_M1_SYS
    | APPLE_AMX
    | LSE
    | LOR
    | LRCPC
    | LRCPC2
    | LSE128
    | SVE2
    | F32MM
    | F64MM
    | SME
    | SME2
    | SME_I16I64
    | SME_F64F64
    | SME_B16B16
    | SVE_B16B16
    | SVE_BFSCALE
    | SME_F16F16
    | CSSC
    | FLAGM
    | FLAGM2
    | FPRCVT
    | LUT
    | FAMINMAX
    | FP8
    | FP8DOT2
    | FP8DOT4
    | FP8FMA
    | F8F16MM
    | F8F32MM
    | HBC
    | CMPBR
    | MTE
    | MTE2
    | CPA
    | PAUTH
    | PAUTH_LR;

/// Every accepted Arm bit of `Profile::options`, including A32, T32 and
/// M-profile bits.
pub const MASK: u64 = A64_MASK | BIG_ENDIAN | M_PROFILE | MVE | DSP | M_FP | M_FP64;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{A64, check_profile, ext};

    #[test]
    fn opt_module_matches_profile_mask_and_default() {
        let bits = [
            SVE,
            NO_FP,
            NO_ASIMD,
            FP16,
            AES,
            PMULL,
            SHA1,
            SHA256,
            SHA512,
            SHA3,
            SM3,
            SM4,
            RDM,
            DOTPROD,
            BF16,
            I8MM,
            FCMA,
            FHM,
            JSCVT,
            FRINTTS,
            CRC32,
            APPLE_M1_SYS,
            APPLE_AMX,
            LSE,
            LOR,
            LRCPC,
            LRCPC2,
            LSE128,
            SVE2,
            F32MM,
            F64MM,
            SME,
            SME2,
            SME_I16I64,
            SME_F64F64,
            SME_B16B16,
            SVE_B16B16,
            SVE_BFSCALE,
            SME_F16F16,
            CSSC,
            FLAGM,
            FLAGM2,
            FPRCVT,
            LUT,
            FAMINMAX,
            FP8,
            FP8DOT2,
            FP8DOT4,
            FP8FMA,
            F8F16MM,
            F8F32MM,
            HBC,
            CMPBR,
            MTE,
            MTE2,
            CPA,
            PAUTH,
            PAUTH_LR,
        ];
        assert_eq!(bits.len(), 58);
        let mut mask = 0u64;
        for bit in bits {
            assert_eq!(bit.count_ones(), 1, "expected single bit, got {bit:#x}");
            assert_eq!(mask & bit, 0, "duplicate bit {bit:#x}");
            mask |= bit;
        }
        assert_eq!(A64_MASK, mask);
        assert_eq!(
            MASK,
            mask | BIG_ENDIAN | M_PROFILE | MVE | DSP | M_FP | M_FP64
        );
        assert_eq!(MASK, u64::MAX);
        assert_eq!(
            (DEFAULT, ext::DEFAULT),
            (crate::DEFAULT.options, crate::DEFAULT.extensions)
        );
        assert!(check_profile(A64).is_ok());
        for legacy in [0, 1, 2, 45, 46, 47] {
            let bit = 1u64 << legacy;
            assert_eq!(A64_MASK & bit, 0);
            assert_ne!(MASK & bit, 0);
            assert!(check_profile(A64.with_options(bit)).is_err());
        }
    }
}
