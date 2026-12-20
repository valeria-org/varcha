//! Per-word feature and option constants for [`varcha_core::Profile`].
//!
//! The root of `varcha_x86` re-exports every constant in one flat namespace.
//! These four modules group the same constants by the `Profile` word they
//! belong to (`options`, `extensions`, `extensions_1`, `extensions_2`), so
//! callers cannot accidentally OR a bit into the wrong word.

/// Constants for `Profile::options`.
pub mod opt {
    pub use crate::{
        ADX, AES, AMD_BRANCHES, AMD_PREFETCH, APX, AVX, AVX2, AVX512BF16, AVX512BITALG, AVX512BW,
        AVX512CD, AVX512DQ, AVX512ER, AVX512F, AVX512FP16, AVX512IFMA, AVX512PF, AVX512VBMI,
        AVX512VBMI2, AVX512VL, AVX512VNNI, AVX512VP2INTERSECT, AVX512VPOPCNTDQ, AVX5124FMAPS,
        AVX5124VNNIW, BMI1, BMI2, CET_SS, CLDEMOTE, CMPCCXADD, CX8, CX16, ENQCMD, F16C, FMA, FMA4,
        GFNI, HRESET, INVPCID, LZCNT, MMX, MOVBE, MOVDIR64B, MOVDIRI, MOVRS, NO_CMOV,
        NO_NCI_NDD_NF, NO_SSE3, NO_X87, PCLMULQDQ, POPCNT, PREFETCHI, PREFETCHW, PREFETCHWT1, SHA,
        SM3, SSE41, SSE42, SSSE3, STRICT_ENCODING, VAES, VMX, VPCLMULQDQ, XOP,
    };

    /// The `Profile::options` bits of [`crate::DEFAULT`]: [`crate::ALL_FEATURES`].
    pub const DEFAULT: u64 = crate::ALL_FEATURES;
    /// Every accepted bit of `Profile::options`: [`crate::ALL_OPTIONS`].
    pub const MASK: u64 = crate::ALL_OPTIONS;
}

/// Constants for `Profile::extensions`.
pub mod ext {
    pub use crate::{
        AESKLE, ALT_MOV_CR8, AMX_BF16, AMX_COMPLEX, AMX_FP8, AMX_FP16, AMX_INT8, AMX_MOVRS,
        AMX_TF32, AMX_TILE, AMX_TRANSPOSE, AVX_IFMA, AVX_NE_CONVERT, AVX_VNNI, AVX_VNNI_INT8,
        AVX_VNNI_INT16, CLFLUSHOPT, CLFSH, CLWB, CYRIX_D3NOW, D3NOW, D3NOWEXT, FSGSBASE, FXSR,
        GMI_SM2, HLE, KL, LWP, MSR, PADLOCK_ACE, PADLOCK_ACE2, PADLOCK_GMI, PADLOCK_PHE,
        PADLOCK_PHE2, PADLOCK_PMM, PADLOCK_PMM2, PADLOCK_RNG, PADLOCK_RNG2, PTWRITE, RAO_INT,
        RDPID, RDPMC, RDRAND, RDSEED, RTM, SEP, SHA512, SHORT_UD0, SM4, SMM, SMX, SSE4A, SYSCALL,
        TBM, UINTR, WAITPKG, WBNOINVD, WIDE_KL, XSAVE, XSAVEC, XSAVEOPT, XSAVES,
    };

    /// The `Profile::extensions` bits of [`crate::DEFAULT`]: [`crate::ALL_EXTENSIONS`].
    pub const DEFAULT: u64 = crate::ALL_EXTENSIONS;
    /// Every accepted bit of `Profile::extensions`: [`crate::EXTENSION_MASK`].
    pub const MASK: u64 = crate::EXTENSION_MASK;
}

/// Constants for `Profile::extensions_1`.
pub mod ext_1 {
    pub use crate::{
        ACE1, ALTINST, AMD_SEGMENT_LOAD, AMX_AVX512, AVX10, AVX10_1_AUX, AVX10_2, AVX10_2_AUX,
        AVX10_3, AVX10_BFLY, AVX10_BMM, CL1INVMB, CLZERO, CMPXCHG486A, CYRIX, CYRIX_DDI, CYRIX_DMI,
        CYRIX_EMMI, CYRIX_FPU, CYRIX_SHR, CYRIX_SMINT_0F7E, CYRIX_SMM, FORCE_RESERVED_NOP, FRED,
        HISTORICAL, IBHF, INVLPGB, JMPE, KNC, LKGS, LOADALL286, LOADALL386, MCOMMIT, MONITOR,
        MONITORX, MOV_TR, MPX, MSR_IMM, MSRLIST, NO_LAHF_SAHF64, NO_PAUSE, NO_WBNOINVD, OLD_FPU,
        OSS, P5_REP, PCOMMIT, PCONFIG, PKU, RDPRU, RDTSCP, RMPQUERY, SERIALIZE, SEV_ES, SEV_SNP,
        SGX1, SKINIT, SMAP, SVM, TDX, TSE, TSXLDTRK, UDBG, UMOV, USER_MSR, WRMSRNS, XBTS,
    };

    /// The `Profile::extensions_1` bits of [`crate::DEFAULT`]: [`crate::DEFAULT_EXTENSIONS_1`].
    pub const DEFAULT: u64 = crate::DEFAULT_EXTENSIONS_1;
    /// Every accepted bit of `Profile::extensions_1`: [`crate::EXTENSION_1_MASK`].
    pub const MASK: u64 = crate::EXTENSION_1_MASK;
}

/// Constants for `Profile::extensions_2`.
pub mod ext_2 {
    pub use crate::{
        ACE_2, ACE_OP_FP16, ACE_OP_FP32, ACE_OP_FP64, EARLY_16, EARLY_JCC, EARLY_LOCK,
        EARLY_MOV_IMM, EARLY_PUSH, EARLY_RET, EARLY_SEGMENT, GENERATIONS, NO_80186, NO_80286,
        NO_80386, NO_80486, NO_CPUID, NO_CPUID_FEATURES, POP_CS,
    };

    /// The `Profile::extensions_2` bits of [`crate::DEFAULT`]: [`crate::DEFAULT_EXTENSIONS_2`].
    pub const DEFAULT: u64 = crate::DEFAULT_EXTENSIONS_2;
    /// Every accepted bit of `Profile::extensions_2`: [`crate::EXTENSION_2_MASK`].
    pub const MASK: u64 = crate::EXTENSION_2_MASK;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn distinct_or(bits: &[u64]) -> u64 {
        let mut mask = 0u64;
        for &bit in bits {
            assert_eq!(bit.count_ones(), 1, "expected single bit, got {bit:#x}");
            assert_eq!(mask & bit, 0, "duplicate bit {bit:#x}");
            mask |= bit;
        }
        mask
    }

    #[test]
    fn feature_modules_match_profile_masks_and_default() {
        assert_eq!(
            opt::MASK,
            distinct_or(&[
                opt::APX,
                opt::BMI1,
                opt::LZCNT,
                opt::POPCNT,
                opt::AVX,
                opt::AVX2,
                opt::AVX512F,
                opt::AVX512VL,
                opt::AVX512BW,
                opt::AVX512DQ,
                opt::NO_X87,
                opt::NO_SSE3,
                opt::NO_CMOV,
                opt::SSSE3,
                opt::SSE41,
                opt::SSE42,
                opt::FMA,
                opt::F16C,
                opt::AVX512CD,
                opt::AVX512VNNI,
                opt::AVX512BITALG,
                opt::AVX512VPOPCNTDQ,
                opt::AVX512VBMI,
                opt::AVX512VBMI2,
                opt::AVX512IFMA,
                opt::AVX512BF16,
                opt::PCLMULQDQ,
                opt::VPCLMULQDQ,
                opt::AES,
                opt::SHA,
                opt::GFNI,
                opt::AVX512FP16,
                opt::BMI2,
                opt::FMA4,
                opt::XOP,
                opt::HRESET,
                opt::SM3,
                opt::MMX,
                opt::VAES,
                opt::AVX512ER,
                opt::AVX512VP2INTERSECT,
                opt::AVX5124VNNIW,
                opt::AVX5124FMAPS,
                opt::AVX512PF,
                opt::NO_NCI_NDD_NF,
                opt::ADX,
                opt::MOVBE,
                opt::MOVRS,
                opt::MOVDIRI,
                opt::MOVDIR64B,
                opt::ENQCMD,
                opt::INVPCID,
                opt::VMX,
                opt::CET_SS,
                opt::CMPCCXADD,
                opt::STRICT_ENCODING,
                opt::AMD_PREFETCH,
                opt::CX8,
                opt::PREFETCHW,
                opt::PREFETCHWT1,
                opt::PREFETCHI,
                opt::CLDEMOTE,
                opt::CX16,
                opt::AMD_BRANCHES,
            ])
        );
        assert_eq!(
            ext::MASK,
            distinct_or(&[
                ext::RTM,
                ext::HLE,
                ext::TBM,
                ext::LWP,
                ext::D3NOW,
                ext::D3NOWEXT,
                ext::CYRIX_D3NOW,
                ext::PADLOCK_RNG,
                ext::PADLOCK_ACE,
                ext::PADLOCK_PHE,
                ext::PADLOCK_PMM,
                ext::PADLOCK_GMI,
                ext::PADLOCK_PMM2,
                ext::PADLOCK_PHE2,
                ext::PADLOCK_RNG2,
                ext::GMI_SM2,
                ext::PADLOCK_ACE2,
                ext::SSE4A,
                ext::RAO_INT,
                ext::KL,
                ext::AESKLE,
                ext::WIDE_KL,
                ext::ALT_MOV_CR8,
                ext::SHORT_UD0,
                ext::AVX_VNNI,
                ext::AVX_VNNI_INT8,
                ext::AVX_VNNI_INT16,
                ext::AVX_NE_CONVERT,
                ext::AVX_IFMA,
                ext::SHA512,
                ext::SM4,
                ext::AMX_TILE,
                ext::AMX_INT8,
                ext::AMX_BF16,
                ext::AMX_FP16,
                ext::AMX_COMPLEX,
                ext::AMX_TF32,
                ext::AMX_TRANSPOSE,
                ext::AMX_MOVRS,
                ext::AMX_FP8,
                ext::FXSR,
                ext::XSAVE,
                ext::XSAVEOPT,
                ext::XSAVEC,
                ext::XSAVES,
                ext::CLFSH,
                ext::CLFLUSHOPT,
                ext::CLWB,
                ext::FSGSBASE,
                ext::RDRAND,
                ext::RDSEED,
                ext::RDPID,
                ext::WAITPKG,
                ext::PTWRITE,
                ext::UINTR,
                ext::MSR,
                ext::RDPMC,
                ext::SEP,
                ext::SYSCALL,
                ext::SMX,
                ext::WBNOINVD,
                ext::SMM,
            ])
        );
        assert_eq!(
            ext_1::MASK,
            distinct_or(&[
                ext_1::LKGS,
                ext_1::OSS,
                ext_1::PCONFIG,
                ext_1::MONITOR,
                ext_1::SMAP,
                ext_1::SGX1,
                ext_1::SVM,
                ext_1::SKINIT,
                ext_1::PKU,
                ext_1::RDTSCP,
                ext_1::MONITORX,
                ext_1::CLZERO,
                ext_1::RDPRU,
                ext_1::INVLPGB,
                ext_1::SEV_ES,
                ext_1::SEV_SNP,
                ext_1::RMPQUERY,
                ext_1::MCOMMIT,
                ext_1::FRED,
                ext_1::MSRLIST,
                ext_1::WRMSRNS,
                ext_1::TSE,
                ext_1::TDX,
                ext_1::SERIALIZE,
                ext_1::TSXLDTRK,
                ext_1::OLD_FPU,
                ext_1::MOV_TR,
                ext_1::MPX,
                ext_1::KNC,
                ext_1::XBTS,
                ext_1::UMOV,
                ext_1::JMPE,
                ext_1::CMPXCHG486A,
                ext_1::UDBG,
                ext_1::LOADALL286,
                ext_1::LOADALL386,
                ext_1::PCOMMIT,
                ext_1::ALTINST,
                ext_1::CL1INVMB,
                ext_1::AVX10_3,
                ext_1::CYRIX_SHR,
                ext_1::CYRIX_SMM,
                ext_1::CYRIX_DDI,
                ext_1::CYRIX_EMMI,
                ext_1::CYRIX_FPU,
                ext_1::CYRIX_DMI,
                ext_1::CYRIX_SMINT_0F7E,
                ext_1::FORCE_RESERVED_NOP,
                ext_1::NO_PAUSE,
                ext_1::NO_WBNOINVD,
                ext_1::NO_LAHF_SAHF64,
                ext_1::AMD_SEGMENT_LOAD,
                ext_1::USER_MSR,
                ext_1::MSR_IMM,
                ext_1::AVX10,
                ext_1::IBHF,
                ext_1::P5_REP,
                ext_1::AVX10_2,
                ext_1::AVX10_2_AUX,
                ext_1::AVX10_1_AUX,
                ext_1::AVX10_BMM,
                ext_1::AVX10_BFLY,
                ext_1::ACE1,
                ext_1::AMX_AVX512,
            ])
        );
        assert_eq!(
            ext_2::MASK,
            distinct_or(&[
                ext_2::ACE_2,
                ext_2::ACE_OP_FP16,
                ext_2::ACE_OP_FP32,
                ext_2::ACE_OP_FP64,
                ext_2::POP_CS,
                ext_2::EARLY_SEGMENT,
                ext_2::EARLY_JCC,
                ext_2::EARLY_RET,
                ext_2::EARLY_MOV_IMM,
                ext_2::EARLY_LOCK,
                ext_2::EARLY_PUSH,
                ext_2::NO_80186,
                ext_2::NO_80286,
                ext_2::NO_80386,
                ext_2::NO_80486,
                ext_2::NO_CPUID,
                ext_2::NO_CPUID_FEATURES,
            ])
        );
        assert_eq!(
            (opt::DEFAULT, ext::DEFAULT, ext_1::DEFAULT, ext_2::DEFAULT),
            (
                crate::DEFAULT.options,
                crate::DEFAULT.extensions,
                crate::DEFAULT.extensions_1,
                crate::DEFAULT.extensions_2,
            )
        );
    }
}
