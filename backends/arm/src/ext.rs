//! A64 extension bits in `Profile::extensions`. Keep these separate from
//! the feature flags in `Profile::options`.
/// The `Profile::extensions` bits of [`crate::DEFAULT`]: none.
pub const DEFAULT: u64 = 0;
/// FEAT_WFxT: WFET and WFIT, wait with timeout.
pub const WFXT: u64 = 1;
/// FEAT_SB: the SB speculation barrier.
pub const SB: u64 = 1 << 1;
/// FEAT_XS: DSB with the nXS qualifier.
pub const XS: u64 = 1 << 2;
/// FEAT_SYSREG128: MRRS and MSRR 128-bit system register transfers.
pub const SYSREG128: u64 = 1 << 3;
/// FEAT_SYSINSTR128: SYSP 128-bit system instructions.
pub const SYSINSTR128: u64 = 1 << 4;
/// FEAT_UAO: MSR (immediate) to PSTATE.UAO.
pub const UAO: u64 = 1 << 5;
/// FEAT_PAN: MSR (immediate) to PSTATE.PAN.
pub const PAN: u64 = 1 << 6;
/// FEAT_SSBS: MSR (immediate) to PSTATE.SSBS.
pub const SSBS: u64 = 1 << 7;
/// FEAT_DIT: MSR (immediate) to PSTATE.DIT.
pub const DIT: u64 = 1 << 8;
/// FEAT_NMI: MSR (immediate) to PSTATE.ALLINT.
pub const NMI: u64 = 1 << 9;
/// FEAT_EBEP: MSR (immediate) to PSTATE.PM.
pub const EBEP: u64 = 1 << 10;
/// Enables range prefetch effects. Without FEAT_RPRFM the encoding is a no-op.
pub const RPRFM: u64 = 1 << 11;
/// FEAT_THE: Read-Check-Write transfers.
pub const THE: u64 = 1 << 12;
/// FEAT_D128: the paired Read-Check-Write transfers, together with [`THE`].
pub const D128: u64 = 1 << 13;
/// Bulk memory copy and set.
pub const MOPS: u64 = 1 << 14;
/// Tag-only SETGO. Enables MOPS as well. Choose MTE or MTE2 for tag operations.
pub const MOPS_GO: u64 = 1 << 15;
/// Quarter-tile outer products, including the SME2.1 prerequisite for these forms.
pub const SME_MOP4: u64 = 1 << 16;
/// FP8 inputs with FP32 accumulation.
pub const SME_F8F32: u64 = 1 << 17;
/// FP8 inputs with FP16 accumulation. Also satisfies SME_F8F32.
pub const SME_F8F16: u64 = 1 << 18;
/// Structured sparsity outer products.
pub const SME_TMOP: u64 = 1 << 19;
/// TIndex changes using a register or immediate.
pub const S1POE2: u64 = 1 << 20;
/// TIndex exception entry and return.
pub const TEV: u64 = 1 << 21;
/// Scalable vector AES, also satisfied by SVE_PMULL128.
pub const SVE_AES: u64 = 1 << 22;
/// Streaming SVE AES. Includes SME2.1 when SME2 is selected.
pub const SSVE_AES: u64 = 1 << 23;
/// FEAT_LSFE, the A64 Large System Float Extension. Requires FP.
pub const LSFE: u64 = 1 << 24;
/// Scalable vector SHA3 transforms.
pub const SVE_SHA3: u64 = 1 << 25;
/// Scalable vector SM4 transforms.
pub const SVE_SM4: u64 = 1 << 26;
/// Multi-vector AES and polynomial products. Also satisfies SVE_PMULL128.
pub const SVE_AES2: u64 = 1 << 27;
/// Ordered pairs, writeback and floating-point transfers. Includes LRCPC and LRCPC2.
pub const LRCPC3: u64 = 1 << 28;
/// Atomic 64-byte load and store.
pub const LS64: u64 = 1 << 29;
/// Store with status. Includes LS64.
pub const LS64_V: u64 = 1 << 30;
/// Store with status and ACCDATA_EL1. Includes LS64_V.
pub const LS64_ACCDATA: u64 = 1 << 31;
/// Guarded control stack stores.
pub const GCS: u64 = 1 << 32;
/// Unprivileged atomic, exclusive and pair transfers. Q pairs also need FP.
pub const LSUI: u64 = 1 << 33;
/// SME2.1 slice extraction, slice zeroing and strided table lookup.
pub const SME2P1: u64 = 1 << 34;
/// SME2.2 grouped multiplication. Includes SME2.1.
pub const SME2P2: u64 = 1 << 35;
/// SME2.3 six-bit lookup. Includes SME2.2 and SME2.1.
pub const SME2P3: u64 = 1 << 36;
/// FEAT_SME_LUTv2, vector table updates and paired-index LUTI4.
pub const SME_LUTV2: u64 = 1 << 37;
/// Load-acquire and store-release register pairs.
pub const LSCP: u64 = 1 << 46;
/// Advanced SIMD half-precision inputs with single-precision dot products.
pub const F16F32DOT: u64 = 1 << 47;
/// Advanced SIMD and SVE2.2 matrix multiplication with half-precision accumulation.
pub const F16MM: u64 = 1 << 48;
/// Advanced SIMD half-precision matrix inputs with single-precision accumulation.
pub const F16F32MM: u64 = 1 << 49;
pub(crate) const HALF_SIMD: u64 = F16F32DOT | F16MM | F16F32MM;
/// FEAT_SVE2p1. Select the SVE2 option as well.
pub const SVE2P1: u64 = 1 << 50;
/// FEAT_SVE2p2 includes SVE2.1.
pub const SVE2P2: u64 = 1 << 51;
/// FEAT_SVE2p3 includes SVE2.1 and SVE2.2.
pub const SVE2P3: u64 = 1 << 52;
/// Scalable polynomial multiplication producing 128-bit lanes.
pub const SVE_PMULL128: u64 = 1 << 53;
/// Scalable bit permutation for SVE2.
pub const SVE_BITPERM: u64 = 1 << 54;
/// Streaming bit permutation. Includes SME2.1 and also enables
/// SVE_BITPERM when SVE2 is selected.
pub const SSVE_BITPERM: u64 = 1 << 55;
/// Streaming SVE2 FP8 two-way dot products. Implies SSVE_FP8DOT4.
pub const SSVE_FP8DOT2: u64 = 1 << 56;
/// Streaming SVE2 FP8 four-way dot products. Implies SSVE_FP8FMA.
pub const SSVE_FP8DOT4: u64 = 1 << 57;
/// Streaming SVE2 FP8 widening multiply-accumulate.
pub const SSVE_FP8FMA: u64 = 1 << 58;
/// SVE BFloat16 matrix multiply with BFloat16 accumulation.
pub const SVE_B16MM: u64 = 1 << 59;
/// SVE half-precision matrix multiply with single-precision accumulation.
pub const SVE_F16F32MM: u64 = 1 << 60;
/// FEAT_SVE_PERM256. Select SVE or SVE2 too. This advertises an
/// implementation with maximum VL >= 256. Effective VL is runtime state.
pub const SVE_PERM256: u64 = 1 << 61;
/// FEAT_SSVE_FEXPA. Select SME2 as well for streaming FEXPA.
pub const SSVE_FEXPA: u64 = 1 << 62;
/// Every bit defined in this module. `check_profile` rejects other bits of
/// `Profile::extensions` with `Error::Profile`.
pub const MASK: u64 = WFXT
    | SB
    | XS
    | SYSREG128
    | SYSINSTR128
    | UAO
    | PAN
    | SSBS
    | DIT
    | NMI
    | EBEP
    | RPRFM
    | THE
    | D128
    | MOPS
    | MOPS_GO
    | SME_MOP4
    | SME_F8F32
    | SME_F8F16
    | SME_TMOP
    | S1POE2
    | TEV
    | SVE_AES
    | SSVE_AES
    | LSFE
    | SVE_SHA3
    | SVE_SM4
    | SVE_AES2
    | LRCPC3
    | LS64
    | LS64_V
    | LS64_ACCDATA
    | GCS
    | LSUI
    | SME2P1
    | SME2P2
    | SME2P3
    | SME_LUTV2
    | LSCP
    | HALF_SIMD
    | SVE2P1
    | SVE2P2
    | SVE2P3
    | SVE_PMULL128
    | SVE_BITPERM
    | SSVE_BITPERM
    | SSVE_FP8DOT2
    | SSVE_FP8DOT4
    | SSVE_FP8FMA
    | SVE_B16MM
    | SVE_F16F32MM
    | SVE_PERM256
    | SSVE_FEXPA;
