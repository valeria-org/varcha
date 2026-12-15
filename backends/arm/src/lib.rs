#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![doc=include_str!("../README.md")]
use Operand::{Imm, Mem, Reg, Target as To};
use varcha_core::{
    Error, Flow, Instruction, Memory, Operand, Profile, Result, State, Target, require,
};
mod a64;
#[cfg(feature = "asm")]
mod select;
pub use a64::float::{FpView, fp_immediate, fp_register};
#[cfg(feature = "asm")]
pub use select::{
    Addressing, Arrangement, ScalableIndex, ScalableIndexStorage, select, select_arranged,
    select_with,
};
pub mod apple;
pub mod audit;
#[cfg(feature = "wip-arm32")]
#[rustfmt::skip]
mod arm32;
mod compact;
pub use compact::{CompactDecoder, CompactInstruction};
mod inst;
pub use inst::Inst;
pub mod atomic;
#[cfg(feature = "wip-arm32")]
#[rustfmt::skip]
pub mod branch32;
pub mod branch64;
#[cfg(feature = "wip-arm32")]
#[rustfmt::skip]
pub mod cde;
#[cfg(feature = "wip-arm32")]
#[rustfmt::skip]
pub mod control32;
#[cfg(feature = "wip-arm32")]
#[rustfmt::skip]
pub mod coprocessor;
pub mod crypto;
pub mod ext;
pub mod fpatomic;
pub mod integer;
pub mod load;
#[cfg(feature = "wip-arm32")]
#[rustfmt::skip]
pub mod loops;
pub mod lsui;
#[cfg(feature = "wip-arm32")]
#[rustfmt::skip]
pub mod mcp;
#[cfg(feature = "wip-arm32")]
#[rustfmt::skip]
pub mod media;
pub mod mops;
#[cfg(feature = "wip-arm32")]
#[rustfmt::skip]
pub mod mstate;
pub mod mte;
#[cfg(feature = "wip-arm32")]
#[rustfmt::skip]
pub mod mve;
#[cfg(feature = "wip-arm32")]
#[rustfmt::skip]
pub mod neon;
pub mod ordered;
#[cfg(feature = "encode")]
pub mod page;
pub mod pauth;
#[cfg(feature = "wip-arm32")]
#[rustfmt::skip]
pub mod predication;
#[cfg(feature = "wip-arm32")]
#[rustfmt::skip]
pub mod r_profile;
pub mod rcw;
pub mod scalar64;
pub mod simd;
pub mod sme;
#[cfg(feature = "wip-arm32")]
#[rustfmt::skip]
pub mod status;
#[cfg(feature = "wip-arm32")]
#[rustfmt::skip]
pub mod structure;
pub mod sve;
pub mod system;
#[cfg(feature = "wip-arm32")]
#[rustfmt::skip]
pub mod thumb16;
#[cfg(feature = "wip-arm32")]
#[rustfmt::skip]
pub mod transfer;
#[cfg(feature = "wip-arm32")]
#[rustfmt::skip]
pub mod vfp;
#[cfg(feature = "wip-arm32")]
pub use arm32::{A32Data, A32Op, A32Rhs, Condition32, Shift32};
#[cfg(all(feature = "asm", feature = "wip-arm32"))]
pub use arm32::{adr32, recondition};
#[cfg(feature = "wip-arm32")]
pub use arm32::{prefetch, thumb_imm, thumb_mem, thumb_shift};
#[cfg(feature = "format")]
mod print;
#[cfg(feature = "format")]
pub use print::{format, format_inst, render};

// Shared renderers still recognize the reserved modifier and profile bits.
#[cfg(feature = "wip-arm32")]
pub use legacy_bits::*;
#[cfg(not(feature = "wip-arm32"))]
use legacy_bits::*;
mod legacy_bits {
    /// Select Armv8-R AArch32 DDI0568A.b in Profile::extensions_1.
    pub const R_PROFILE: u64 = 1 << 5;
    #[cfg(any(feature = "format", feature = "wip-arm32"))]
    pub const M_PROFILE: u64 = 2;
    pub const IN_IT: u64 = 1 << 12;
    pub const IN_VPT: u64 = 1 << 13;
    /// Subtract the A32 index after shifting it.
    #[cfg(any(feature = "format", feature = "wip-arm32"))]
    pub const SUBTRACT_INDEX: u64 = 1 << 29;
    /// A32 LDM/STM targeting the User register bank.
    #[cfg(any(feature = "format", feature = "wip-arm32"))]
    pub const USER_BANK: u64 = 1 << 38;
    /// LDM with SPSR restore, or RFE with CPSR restored from memory.
    #[cfg(any(feature = "format", feature = "wip-arm32"))]
    pub const EXCEPTION_RETURN: u64 = 1 << 39;
    /// SRS uses the SP of an explicitly encoded mode.
    #[cfg(any(feature = "format", feature = "wip-arm32"))]
    pub const BANKED_SP: u64 = 1 << 41;
}

/// AArch64 (A64) with every feature word clear: the base architecture,
/// including floating point and Advanced SIMD, without optional extensions.
pub const A64: Profile = Profile::new(Target::Arm, 64);
#[cfg(feature = "wip-arm32")]
pub const A32: Profile = Profile::new(Target::Arm, 32);
#[cfg(feature = "wip-arm32")]
pub const THUMB: Profile = Profile::new(Target::Arm, 16);
/// Armv8-R AArch32, Arm instruction set. Requires `wip-arm32`.
#[cfg(feature = "wip-arm32")]
pub const A32_R: Profile = A32.with_extensions_1(R_PROFILE);
/// Armv8-R AArch32, Thumb instruction set. Requires `wip-arm32`.
#[cfg(feature = "wip-arm32")]
pub const THUMB_R: Profile = THUMB.with_extensions_1(R_PROFILE);
/// Armv8-R single-precision-only FP with D0-D15 and no Advanced SIMD.
#[cfg(feature = "wip-arm32")]
pub const R_SP_ONLY: u64 = 1 << 6;
/// The default profile, [`A64`].
pub const DEFAULT: Profile = A64;
#[cfg(feature = "wip-arm32")]
pub const BIG_ENDIAN: u64 = 1;
#[cfg(feature = "wip-arm32")]
pub const MVE: u64 = 4;
/// Profile option bit for FEAT_SVE, the base Scalable Vector Extension forms.
pub const SVE: u64 = 8;
/// Disable the floating-point and vector register bank.
pub const NO_FP: u64 = 16;
/// Disable Advanced SIMD arithmetic, permutations and reductions.
pub const NO_ASIMD: u64 = 32;
/// Enable FEAT_FP16 half-precision arithmetic.
pub const FP16: u64 = 64;
/// FEAT_AES round and MixColumns instructions.
pub const AES: u64 = 128;
/// FEAT_PMULL polynomial multiply with 64-bit inputs.
pub const PMULL: u64 = 256;
/// Profile option bit for FEAT_SHA1: SHA1C, SHA1H, SHA1M, SHA1P, SHA1SU0 and SHA1SU1.
pub const SHA1: u64 = 512;
/// Profile option bit for FEAT_SHA256: SHA256H, SHA256H2, SHA256SU0 and SHA256SU1.
pub const SHA256: u64 = 1024;
/// Profile option bit for FEAT_SHA512: SHA512H, SHA512H2, SHA512SU0 and SHA512SU1.
pub const SHA512: u64 = 2048;
/// Profile option bit for FEAT_SHA3: EOR3, BCAX, RAX1 and XAR.
pub const SHA3: u64 = 4096;
/// Profile option bit for FEAT_SM3: the SM3 hash instructions.
pub const SM3: u64 = 8192;
/// Profile option bit for FEAT_SM4: SM4E and SM4EKEY.
pub const SM4: u64 = 16384;
/// Profile option bit for FEAT_RDM: SQRDMLAH and SQRDMLSH.
pub const RDM: u64 = 32768;
/// Profile option bit for FEAT_DotProd: SDOT and UDOT.
pub const DOTPROD: u64 = 65536;
/// Profile option bit for FEAT_BF16: BFloat16 conversions, dot products and matrix multiply.
pub const BF16: u64 = 131072;
/// Profile option bit for FEAT_I8MM: 8-bit integer matrix multiply and mixed-sign dot products.
pub const I8MM: u64 = 262144;
/// Profile option bit for FEAT_FCMA: FCADD and FCMLA complex arithmetic.
pub const FCMA: u64 = 524288;
/// Profile option bit for FEAT_FHM: FMLAL and FMLSL half-precision widening multiply-add.
pub const FHM: u64 = 1048576;
/// Profile option bit for FEAT_JSCVT: FJCVTZS.
pub const JSCVT: u64 = 2097152;
/// Profile option bit for FEAT_FRINTTS: FRINT32X, FRINT32Z, FRINT64X and FRINT64Z.
pub const FRINTTS: u64 = 4194304;
/// Profile option bit for FEAT_CRC32: the CRC32 and CRC32C instructions.
pub const CRC32: u64 = 8388608;
/// Name selected Apple M1 implementation-defined A64 system registers.
pub const APPLE_M1_SYS: u64 = 1 << 24;
/// Enable Apple AMX forms observed on M1 Max for checked encoding.
pub const APPLE_AMX: u64 = 1 << 25;
/// FEAT_LSE compare and swap, swap and atomic arithmetic/logic.
pub const LSE: u64 = 1 << 26;
/// FEAT_LOR limited ordering region loads and stores.
pub const LOR: u64 = 1 << 27;
/// FEAT_LRCPC LDAPR transfers.
pub const LRCPC: u64 = 1 << 28;
/// FEAT_LRCPC2 unscaled transfers. Also enables LRCPC.
pub const LRCPC2: u64 = 1 << 29;
/// FEAT_LSE128 128-bit atomic operations. Also enables LSE.
pub const LSE128: u64 = 1 << 30;
/// FEAT_SVE2. Enables the supported base SVE forms as well.
pub const SVE2: u64 = 1 << 31;
/// FEAT_F32MM single-precision matrix multiply. Requires SVE or SVE2.
pub const F32MM: u64 = 1 << 32;
/// FEAT_F64MM double-precision matrix multiply. Requires SVE or SVE2.
pub const F64MM: u64 = 1 << 33;
/// Streaming SVE controls and Scalable Matrix Extension.
pub const SME: u64 = 1 << 34;
/// Second-generation SME. Also enables SME.
pub const SME2: u64 = 1 << 35;
/// Optional SME 16-bit integer products accumulating into 64-bit elements.
pub const SME_I16I64: u64 = 1 << 36;
/// Optional SME double-precision products and accumulation.
pub const SME_F64F64: u64 = 1 << 37;
/// Non-widening BF16 operations targeting ZA.
pub const SME_B16B16: u64 = 1 << 38;
/// Non-widening BF16 clamp, maximum and minimum targeting Z groups.
pub const SVE_B16B16: u64 = 1 << 39;
/// Non-widening BF16 multiply and scale targeting Z groups.
pub const SVE_BFSCALE: u64 = 1 << 40;
/// Non-widening FP16 operations targeting ZA.
pub const SME_F16F16: u64 = 1 << 41;
/// Common short sequence compression instructions for scalar integers.
pub const CSSC: u64 = 1 << 42;
/// Rotate into flags, evaluate into flags, and invert carry.
pub const FLAGM: u64 = 1 << 43;
/// Alternate floating-point flag conversions. Also enables FLAGM.
pub const FLAGM2: u64 = 1 << 44;
/// Optional Mainline DSP extension for M-profile Thumb. MVE implies DSP.
#[cfg(feature = "wip-arm32")]
pub const DSP: u64 = 1 << 45;
/// M-profile scalar single-precision FP with a D16 register bank.
#[cfg(feature = "wip-arm32")]
pub const M_FP: u64 = 1 << 46;
/// M-profile scalar double-precision FP. Includes M_FP.
#[cfg(feature = "wip-arm32")]
pub const M_FP64: u64 = 1 << 47;
/// A64 FEAT_PAuth, including pointer-authenticated loads and branches.
pub const PAUTH: u64 = 1 << 62;
/// A64 FEAT_PAuth_LR. Also enables the FEAT_PAuth instructions.
pub const PAUTH_LR: u64 = 1 << 63;
/// FEAT_HBC consistent conditional branches.
pub const HBC: u64 = 1 << 57;
/// FEAT_CMPBR register and immediate compare branches.
pub const CMPBR: u64 = 1 << 58;
/// A64 memory tagging, including pointer arithmetic and allocation-tag transfers.
pub const MTE: u64 = 1 << 59;
/// A64 block allocation-tag transfers. Also enables MTE.
pub const MTE2: u64 = 1 << 60;
/// FEAT_CPA checked pointer arithmetic.
pub const CPA: u64 = 1 << 61;
const MATRIX_EXT: u64 =
    SME | SME2 | SME_I16I64 | SME_F64F64 | SME_B16B16 | SVE_B16B16 | SVE_BFSCALE | SME_F16F16;
/// Mixed-width conversions between scalar SIMD&FP registers (FEAT_FPRCVT).
pub const FPRCVT: u64 = 1 << 48;
/// Advanced SIMD table lookups with packed 2- and 4-bit indices.
pub const LUT: u64 = 1 << 49;
/// Advanced SIMD floating-point absolute minimum and maximum.
pub const FAMINMAX: u64 = 1 << 50;
/// Advanced SIMD FP8 format conversions and floating-point scale.
pub const FP8: u64 = 1 << 51;
/// Advanced SIMD two-way FP8 dot product.
pub const FP8DOT2: u64 = 1 << 52;
/// Advanced SIMD four-way FP8 dot product.
pub const FP8DOT4: u64 = 1 << 53;
/// Advanced SIMD FP8 widening multiply-accumulate.
pub const FP8FMA: u64 = 1 << 54;
/// Advanced SIMD FP8 matrix multiply with FP16 accumulation.
pub const F8F16MM: u64 = 1 << 55;
/// Advanced SIMD FP8 matrix multiply with FP32 accumulation.
pub const F8F32MM: u64 = 1 << 56;
const MIXED_EXT: u64 = LUT | FAMINMAX | FP8 | FP8DOT2 | FP8DOT4 | FP8FMA | F8F16MM | F8F32MM;
/// Scoped A64 vendor preset. Other Arm features remain individually selectable.
pub const APPLE_M1_MAX: Profile = A64.with_options(APPLE_M1_SYS | APPLE_AMX);
/// The base cryptographic extensions: [`AES`], [`PMULL`], [`SHA1`] and [`SHA256`].
pub const CRYPTO: u64 = AES | PMULL | SHA1 | SHA256;
/// [`CRYPTO`] with [`SHA512`], [`SHA3`], [`SM3`] and [`SM4`].
pub const CRYPTO_EXT: u64 = CRYPTO | SHA512 | SHA3 | SM3 | SM4;
/// Standard A64 features for LLVM 23.1.5's `apple-m1` compiler target.
/// This models instruction availability, independent of OS support and
/// execution privilege. To add the M1 Max vendor names and AMX forms,
/// combine `APPLE_M1_LLVM.options` with `APPLE_M1_MAX.options`.
pub const APPLE_M1_LLVM: Profile = A64
    .with_options(
        CRYPTO
            | SHA512
            | SHA3
            | CRC32
            | FP16
            | RDM
            | DOTPROD
            | FCMA
            | FHM
            | JSCVT
            | FRINTTS
            | FLAGM
            | FLAGM2
            | LSE
            | LOR
            | LRCPC
            | LRCPC2
            | PAUTH,
    )
    .with_extensions(ext::SB | ext::UAO | ext::PAN | ext::SSBS | ext::DIT);
const VECTOR_EXT: u64 =
    SVE | SVE2 | F32MM | F64MM | MATRIX_EXT | CRYPTO_EXT | RDM | DOTPROD | BF16 | I8MM | FCMA | FHM;
#[cfg(feature = "wip-arm32")]
const NEON_EXT: u64 = CRYPTO | RDM | DOTPROD | I8MM | FCMA | FHM;
// Register IDs. W0 to W30 are 0 to 30 and X0 to X30 are 32 to 62.
/// Register ID of the 64-bit stack pointer SP.
pub const SP: u16 = 64;
/// Register ID of the 32-bit stack pointer WSP.
pub const WSP: u16 = 65;
/// Register ID of the 64-bit zero register XZR.
pub const XZR: u16 = 63;
/// Register ID of the 32-bit zero register WZR.
pub const WZR: u16 = 31;
/// Register ID of the program counter, the base of PC-relative memory operands.
pub const PC: u16 = 66;
/// All four condition flags in the [`Effects`](varcha_core::Effects) flag masks.
pub const NZCV: u32 = 0xf;
/// The carry flag C in the effects flag masks.
pub const CF: u32 = 2;
/// The overflow flag V in the effects flag masks.
pub const VF: u32 = 1;
/// The zero flag Z in the effects flag masks.
pub const ZF: u32 = 4;
/// The negative flag N in the effects flag masks.
pub const NF: u32 = 8;
/// Modifier bit: the transfer writes the updated address back to its base
/// register, as with pre- and post-index addressing.
pub const WRITEBACK: u64 = 1 << 8;
/// Modifier bit: post-index addressing, together with [`WRITEBACK`].
pub const POST_INDEX: u64 = 1 << 9;
#[cfg(feature = "wip-arm32")]
pub const INTERWORK: u64 = 1 << 10;
/// Modifier bit: ADRP, which forms the address of a 4 KiB page.
pub const PAGE: u64 = 1 << 11;
/// Modifier bit: an SVE or SME form with scalable vector operands.
pub const SCALABLE: u64 = 1 << 14;
/// Modifier bit: a branch with link, which writes the return address to X30.
pub const LINK: u64 = 1 << 15;
/// A memory index is present, including register number zero.
pub const INDEXED: u64 = 1 << 28;
/// Ignored DUP or INS encoding bits, retained for exact reconstruction.
pub const COPY_UNUSED: u64 = 31 << 32;
/// Atomic or exclusive encoding with a Should-Be-One bit clear.
pub const ATOMIC_SBO: u64 = 1 << 37;
/// Transfer using the unprivileged data access variant.
pub const UNPRIVILEGED: u64 = 1 << 40;
/// A64 SME form. See [sme::info] for execution-state requirements.
pub const MATRIX: u64 = 1 << 42;
/// ADDG or SUBG with a nonzero Should-Be-Zero field. See [mte::info].
pub const MTE_SBZ: u64 = 1 << 43;
/// SETGO with a Should-Be-One bit clear in Rs. See [mops::info].
pub const MOPS_SBO: u64 = 1 << 44;
/// A TIndex immediate, TENTER, SB, CFINV, XAFLAG or AXFLAG encoding contains
/// nonzero Should-Be-Zero bits.
pub const SYSTEM_SBZ: u64 = 1 << 45;
/// SMULH or UMULH with a Should-Be-One bit clear in Ra.
pub const INTEGER_SBO: u64 = 1 << 48;
/// FCMP or FCMPE against zero with a nonzero Should-Be-Zero Rm field.
pub const FP_SBZ: u64 = 1 << 49;
const PRED: u64 = 1 << 7;
/// The four-bit condition field of a conditional form, such as B.cond, CSEL,
/// CCMP or FCSEL, or `None` for a form without one.
pub fn condition(i: &Instruction<'_>) -> Option<u8> {
    (i.modifiers & PRED != 0).then_some((i.modifiers & 15) as u8)
}
#[cfg(feature = "wip-arm32")]
pub fn vector_then(i: &Instruction<'_>) -> Option<bool> {
    (i.modifiers & IN_VPT != 0).then_some(i.modifiers & (1 << 20) == 0)
}
#[cfg(feature = "wip-arm32")]
pub fn predicate_state(i: &Instruction<'_>) -> State {
    let s = (i.modifiers >> 16) & 255;
    if i.modifiers & IN_IT != 0 {
        State { a: s, b: 0 }
    } else if i.modifiers & IN_VPT != 0 {
        State { a: 0, b: s }
    } else {
        State::default()
    }
}
fn pred(i: &mut Instruction<'_>, cond: u32) {
    i.modifiers |= PRED | cond as u64;
    i.effects.read |= [ZF, CF, NF, VF, CF | ZF, NF | VF, NF | VF | ZF, 0][(cond >> 1) as usize];
}
fn set<'a>(
    i: &mut Instruction<'a>,
    code: u32,
    name: &'static str,
    ops: &[Operand<'a>],
    reads: u8,
    writes: u8,
) {
    i.code = code;
    i.mnemonic = name;
    i.operands[..ops.len()].copy_from_slice(ops);
    i.effects.reads = reads;
    i.effects.writes = writes;
}
fn sign(x: u32, n: u32) -> i64 {
    ((x << (32 - n)) as i32 >> (32 - n)) as i64
}
fn memory(base: u16, displacement: i64, width: u16) -> Memory {
    Memory {
        base,
        displacement,
        width,
        ..Memory::default()
    }
}
/// Arm options in `Profile::extensions_1` shared with the runtime facade.
/// A64 defines none.
#[cfg(not(feature = "wip-arm32"))]
pub const EXTENSIONS_1: u64 = 0;
/// Arm options in Profile::extensions_1 shared with the runtime facade.
#[cfg(feature = "wip-arm32")]
pub const EXTENSIONS_1: u64 = mve::FLOAT
    | mve::MAIN
    | status::SECURITY
    | status::PACBTI
    | cde::MASK
    | thumb16::BASELINE
    | R_PROFILE
    | R_SP_ONLY;

#[cfg(feature = "wip-arm32")]
fn invalid_legacy_profile(p: Profile) -> bool {
    p.extensions_1 & !EXTENSIONS_1 != 0
        || p.extensions_1 & R_PROFILE != 0
            && (!matches!(p.mode, 16 | 32)
                || p.options & !(BIG_ENDIAN | CRYPTO | CRC32 | NO_FP | NO_ASIMD) != 0)
        || p.extensions_1 & R_SP_ONLY != 0
            && (p.extensions_1 & R_PROFILE == 0 || p.options & (CRYPTO | NO_FP) != 0)
        || thumb16::baseline(p)
            && (p.mode != 16
                || p.options & M_PROFILE == 0
                || p.options & !(M_PROFILE | BIG_ENDIAN | NO_FP) != 0
                || p.extensions_1 & !(thumb16::BASELINE | status::SECURITY) != 0)
        || p.extensions_1 & (mve::MAIN | status::SECURITY | status::PACBTI | cde::MASK) != 0
            && (p.mode != 16 || p.options & M_PROFILE == 0)
        || p.extensions_1 & status::PACBTI != 0
            && p.extensions_1 & mve::MAIN == 0
            && p.options & MVE == 0
        || p.extensions_1 & mve::FLOAT != 0
            && (p.mode != 16
                || p.options & (M_PROFILE | MVE | FP16) != M_PROFILE | MVE | FP16
                || p.options & (M_FP | M_FP64) == 0)
        || match p.mode {
            16 if p.options & M_PROFILE != 0 => {
                p.options & !(BIG_ENDIAN | M_PROFILE | MVE | DSP | M_FP | M_FP64 | FP16 | NO_FP)
                    != 0
                    || p.options & FP16 != 0 && p.options & (M_FP | M_FP64) == 0
                    || p.options & NO_FP != 0 && p.options & (M_FP | M_FP64 | MVE) != 0
            }
            16 | 32 => {
                p.options
                    & !(BIG_ENDIAN | NEON_EXT | CRC32 | NO_FP | NO_ASIMD | FP16 | BF16 | JSCVT)
                    != 0
                    || p.options & NO_FP != 0 && p.options & (FP16 | BF16 | JSCVT) != 0
                    || p.options & (NO_FP | NO_ASIMD) != 0 && p.options & NEON_EXT != 0
            }
            _ => true,
        }
}

/// Validate mode and option combinations independent of a byte address.
pub fn check_profile(p: Profile) -> Result<()> {
    if p.target != Target::Arm
        || p.extensions & !ext::MASK != 0
        || p.mode != 64 && p.extensions != 0
        || p.extensions_2 != 0
        || match p.mode {
            64 => {
                p.extensions_1 != 0
                    || p.options
                        & !(VECTOR_EXT
                            | MIXED_EXT
                            | FPRCVT
                            | NO_FP
                            | NO_ASIMD
                            | FP16
                            | JSCVT
                            | FRINTTS
                            | CRC32
                            | LSE
                            | LOR
                            | LRCPC
                            | LRCPC2
                            | LSE128
                            | MTE
                            | MTE2
                            | CPA
                            | CMPBR
                            | PAUTH
                            | PAUTH_LR
                            | HBC
                            | CSSC
                            | FLAGM
                            | FLAGM2
                            | APPLE_M1_SYS
                            | APPLE_AMX)
                        != 0
                    || p.options & NO_FP != 0 && p.options & (FP16 | JSCVT | FRINTTS | FPRCVT) != 0
                    || p.options & NO_FP != 0 && p.extensions & ext::LSFE != 0
                    || p.extensions & ext::HALF_SIMD != 0 && p.options & (NO_FP | NO_ASIMD) != 0
                    || p.options & (VECTOR_EXT | MIXED_EXT) != 0
                        && p.options & (NO_FP | NO_ASIMD) != 0
                    || p.options & (F32MM | F64MM) != 0 && p.options & (SVE | SVE2) == 0
                    || p.options & (SME_I16I64 | SME_F64F64) != 0 && p.options & (SME | SME2) == 0
                    || p.options & (SME_B16B16 | SME_F16F16) != 0 && p.options & SME2 == 0
                    || p.options & (SVE_B16B16 | SVE_BFSCALE) != 0 && p.options & (SVE2 | SME2) == 0
            }
            #[cfg(feature = "wip-arm32")]
            16 | 32 => invalid_legacy_profile(p),
            _ => true,
        }
    {
        return Err(Error::Profile);
    }
    Ok(())
}
fn validate(p: Profile, ip: u64) -> Result<()> {
    check_profile(p)?;
    check_ip(&p, ip)
}
#[inline]
fn check_ip(p: &Profile, ip: u64) -> Result<()> {
    let thumb = cfg!(feature = "wip-arm32") && p.mode == 16;
    if ip & if thumb { 1 } else { 3 } != 0 {
        return Err(Error::Alignment);
    }
    if cfg!(feature = "wip-arm32") && p.mode != 64 && ip > u32::MAX as u64 {
        return Err(Error::Range);
    }
    Ok(())
}
/// Decode one A64 instruction from the first four bytes of `bytes`, at
/// address `ip`.
///
/// `state` must be the default; it is returned unchanged. A recognized form
/// that the profile does not enable decodes with `available` false.
///
/// # Errors
///
/// Returns [`Error::Profile`] for an invalid profile, [`Error::Alignment`] when `ip` is not a multiple of four,
/// [`Error::Context`] for a nondefault state, [`Error::NeedMore`] or
/// [`Error::Truncated`] for fewer than four bytes, and [`Error::Invalid`] for
/// an unallocated or reserved encoding.
///
/// # Examples
///
/// ```
/// use varcha_arm::{A64, decode};
/// use varcha_core::{Error, Flow, State};
///
/// let ret = [0xc0, 0x03, 0x5f, 0xd6];
/// let (i, _) = decode(A64, &ret, 0x1000, State::default(), true)?;
/// assert_eq!((i.mnemonic, i.flow, i.advance), ("ret", Flow::Return, 4));
/// assert_eq!(decode(A64, &ret[..2], 0x1000, State::default(), false), Err(Error::NeedMore(2)));
/// # #[cfg(feature = "format")]
/// # {
/// let mut text = String::new();
/// varcha_arm::format(&i, varcha_core::Syntax::Default, &mut text).unwrap();
/// assert_eq!(text, "ret");
/// # }
/// # Ok::<(), Error>(())
/// ```
pub fn decode(
    p: Profile,
    bytes: &[u8],
    ip: u64,
    state: State,
    final_input: bool,
) -> Result<(Instruction<'_>, State)> {
    check_profile(p)?;
    let (source, w) = word(&p, bytes, ip, state, final_input)?;
    let mut i = Instruction::new(p, ip, source, 0, "");
    #[cfg(feature = "wip-arm32")]
    if p.mode != 64 {
        let next = legacy(&mut i, w, state)?;
        return Ok((i, next));
    }
    a64::decode(&mut i, w)?;
    Ok((i, state))
}
#[cfg(feature = "wip-arm32")]
fn legacy(i: &mut Instruction<'_>, w: u32, state: State) -> Result<State> {
    if i.profile.mode == 32 {
        arm32::arm(i, w)?;
        Ok(state)
    } else {
        arm32::thumb(i, w, state)
    }
}
// A64 borrows exactly one word. Carry its width in the type so retained
// instructions need only one pointer to the input.
#[cfg(not(feature = "wip-arm32"))]
type EncodedWord = [u8; 4];
#[cfg(feature = "wip-arm32")]
type EncodedWord = [u8];

#[inline]
fn word<'a>(
    p: &Profile,
    bytes: &'a [u8],
    ip: u64,
    state: State,
    final_input: bool,
) -> Result<(&'a EncodedWord, u32)> {
    check_ip(p, ip)?;
    if (!cfg!(feature = "wip-arm32") || p.mode != 16) && state != State::default() {
        return Err(Error::Context);
    }
    #[cfg(not(feature = "wip-arm32"))]
    {
        require(bytes, 4, final_input)?;
        let b = bytes.first_chunk().expect("checked four-byte input");
        Ok((b, u32::from_le_bytes(*b)))
    }
    #[cfg(feature = "wip-arm32")]
    {
        let big = p.options & BIG_ENDIAN != 0;
        let half = |a, b| {
            if big {
                u16::from_be_bytes([a, b]) as u32
            } else {
                u16::from_le_bytes([a, b]) as u32
            }
        };
        let (w, n) = if p.mode == 16 {
            require(bytes, 2, final_input)?;
            let hi = half(bytes[0], bytes[1]);
            if hi >= 0xe800 {
                require(bytes, 4, final_input)?;
                ((hi << 16) | half(bytes[2], bytes[3]), 4)
            } else {
                (hi, 2)
            }
        } else {
            require(bytes, 4, final_input)?;
            let b = [bytes[0], bytes[1], bytes[2], bytes[3]];
            (
                if big {
                    u32::from_be_bytes(b)
                } else {
                    u32::from_le_bytes(b)
                },
                4,
            )
        };
        Ok((&bytes[..n], w))
    }
}
#[cfg(feature = "encode")]
fn r(o: Operand<'_>) -> Result<u32> {
    match o {
        Reg(n) => Ok(if n == SP || n == WSP {
            31
        } else {
            u32::from(n) & 31
        }),
        _ => Err(Error::Operand),
    }
}
#[cfg(feature = "encode")]
fn imm(o: Operand<'_>) -> Result<u32> {
    if let Imm(n) = o {
        u32::try_from(n).map_err(|_| Error::Range)
    } else {
        Err(Error::Operand)
    }
}
#[cfg(feature = "encode")]
fn to(o: Operand<'_>) -> Result<u64> {
    if let To(n) = o {
        Ok(n)
    } else {
        Err(Error::Operand)
    }
}
fn offset(d: i64, shift: u32, bits: u32) -> Result<u32> {
    if d & ((1 << shift) - 1) != 0 {
        return Err(Error::Alignment);
    }
    let d = d >> shift;
    if sign(d as u32, bits) != d {
        return Err(Error::Range);
    }
    Ok((d as u32) & ((1 << bits) - 1))
}
/// A64 MOPS sequences may only move as a unit.
pub fn check_move(i: &Instruction<'_>) -> Result<()> {
    if mops::Form::of(i).is_some() {
        return Err(Error::Context);
    }
    #[cfg(not(feature = "wip-arm32"))]
    if i.profile.mode != 64 {
        return Err(Error::Profile);
    }
    #[cfg(feature = "wip-arm32")]
    {
        transfer::check_position(i)?;
        if vfp::fixed_pc(i) || prefetch::fixed_pc(i) {
            return Err(Error::Context);
        }
        if i.profile.mode == 16
            && (i.code == 0xbf01 || mve::starts_group(i) || i.modifiers & (IN_IT | IN_VPT) != 0)
        {
            return Err(Error::Context);
        }
    }
    Ok(())
}
/// Encode `i` at address `ip` into `out` and return the length, four bytes.
///
/// The word is built from the edited fields and decoded again to check that
/// it reproduces the form ID, modifiers and operands.
///
/// # Errors
///
/// Returns the profile and alignment errors of [`decode`] for the profile and
/// `ip`, [`Error::Context`] when `ip` differs from `i.ip` for an instruction
/// that cannot move (such as a MOPS stage), [`Error::Operand`] when the word
/// does not reproduce the instruction, [`Error::Profile`] for an unavailable
/// SIMD form, and [`Error::Capacity`] when `out` holds fewer than four bytes.
/// Field encoders can also return [`Error::Range`] or [`Error::Alignment`].
#[cfg(feature = "encode")]
pub fn encode(i: &Instruction<'_>, ip: u64, out: &mut [u8]) -> Result<usize> {
    validate(i.profile, ip)?;
    if ip != i.ip {
        check_move(i)?
    }
    #[cfg(not(feature = "wip-arm32"))]
    let (b, len, state) = (a64::encode(i, ip)?.to_le_bytes(), 4, State::default());
    #[cfg(feature = "wip-arm32")]
    let (b, len, state) = {
        let (w, len) = match i.profile.mode {
            64 => (a64::encode(i, ip)?, 4),
            32 => (arm32::encode_arm(i, ip)?, 4),
            _ => arm32::encode_thumb(i, ip)?,
        };
        let big = i.profile.options & BIG_ENDIAN != 0;
        let raw = if len == 2 && big {
            w << 16
        } else if len == 4 && i.profile.mode == 16 && !big {
            w.rotate_left(16)
        } else {
            w
        };
        let b = if big {
            raw.to_be_bytes()
        } else {
            raw.to_le_bytes()
        };
        (b, len, predicate_state(i))
    };
    // Validate edited register classes, reserved bits and every operand before committing.
    let (check, _) = decode(i.profile, &b[..len], ip, state, true)?;
    if check.code != i.code || check.modifiers != i.modifiers || check.operands != i.operands {
        return Err(Error::Operand);
    }
    // Resolve A64 SIMD requirements with the same selectors that validated
    // this word. Public callers can change both the profile and available.
    if (!check.available || !i.available) && simd::Op::of(&check).is_some() {
        return Err(Error::Profile);
    }
    varcha_core::emit(out, &b[..len])
}

/// Encode a complete A64 MOPS group. Reject missing, extra or reordered slots.
#[cfg(feature = "encode")]
pub fn encode_group(group: &[Instruction<'_>], ip: u64, out: &mut [u8]) -> Result<usize> {
    let first = group.first().ok_or(Error::Context)?;
    if first.profile.mode == 64 {
        return mops::encode_group(group, ip, out);
    }
    #[cfg(feature = "wip-arm32")]
    {
        encode_thumb_group(group, ip, out)
    }
    #[cfg(not(feature = "wip-arm32"))]
    {
        Err(Error::Profile)
    }
}
#[cfg(all(feature = "encode", feature = "wip-arm32"))]
fn encode_thumb_group(group: &[Instruction<'_>], ip: u64, out: &mut [u8]) -> Result<usize> {
    let first = &group[0];
    if first.profile.mode != 16
        || first.code != 0xbf01 && !mve::starts_group(first)
        || !(2..=5).contains(&group.len())
    {
        return Err(Error::Context);
    }
    validate(first.profile, first.ip)?;
    validate(first.profile, ip)?;
    let mut buffer = [0; 20];
    let mut used = 0usize;
    let mut next = State::default();
    for (index, ins) in group.iter().enumerate() {
        if ins.profile != first.profile
            || ins.ip != first.profile.next_ip(first.ip, used as u64)
            || (index > 0 && next == State::default())
            || predicate_state(ins) != next
        {
            return Err(Error::Context);
        }
        let mut moved = *ins;
        moved.ip = first.profile.next_ip(ip, used as u64);
        let n = encode(&moved, moved.ip, &mut buffer[used..])?;
        // Layout maps one entry per member. Even if two width edits
        // cancel in the total length, neither may change its own span.
        if ins.advance != n as u64 || !ins.bytes.is_empty() && ins.bytes.len() != n {
            return Err(Error::Context);
        }
        let (fresh, after) = decode(moved.profile, &buffer[used..used + n], moved.ip, next, true)?;
        if !fresh.available {
            return Err(Error::Profile);
        }
        if moved.ip != ins.ip {
            // Derive PC reads from the final encoding, not stale edit metadata.
            transfer::check_position(&fresh)?;
            if vfp::fixed_pc(&fresh) {
                return Err(Error::Context);
            }
        }
        next = after;
        used += n;
    }
    if next != State::default() {
        return Err(Error::Context);
    }
    varcha_core::emit(out, &buffer[..used])
}
/// Validate an A64 instruction's current form and operands and return an
/// independent, editable value. Discard its original bytes and recompute
/// derived metadata. Retain the original for byte-exact replay.
#[cfg(feature = "asm")]
pub fn exact(i: &Instruction<'_>) -> Result<Instruction<'static>> {
    validate(i.profile, i.ip)?;
    if i.profile.mode != 64 || !i.available {
        return Err(Error::Profile);
    }
    let mut template = *i;
    template.bytes = &[];
    let word = a64::encode(&template, i.ip)?;
    let mut checked = Instruction::new(i.profile, i.ip, &[], 0, "");
    a64::decode(&mut checked, word)?;
    if checked.code != i.code || checked.modifiers != i.modifiers || checked.operands != i.operands
    {
        return Err(Error::Operand);
    }
    if !checked.available {
        return Err(Error::Profile);
    }
    checked.advance = 4;
    Ok(checked)
}

/// A direct B to `target`, or BL when `link` is set, at address `ip`. The
/// instruction is checked by encoding it.
///
/// # Errors
///
/// Returns [`Error::Profile`] for a mode other than 64, and the errors of
/// [`encode`], such as [`Error::Range`] for a target out of reach or
/// [`Error::Alignment`] for a misaligned target.
#[cfg(feature = "asm")]
pub fn branch(p: Profile, ip: u64, target: u64, link: bool) -> Result<Instruction<'static>> {
    let c = match (p.mode, link) {
        (64, false) => 0x14000000,
        (64, true) => 0x94000000,
        #[cfg(feature = "wip-arm32")]
        (32, false) => 0x0a000000,
        #[cfg(feature = "wip-arm32")]
        (32, true) => 0x0b000000,
        #[cfg(feature = "wip-arm32")]
        (16, false) => 0xf0009000,
        #[cfg(feature = "wip-arm32")]
        (16, true) => 0xf000d000,
        _ => return Err(Error::Profile),
    };
    let mut i = Instruction::new(
        p,
        ip,
        &[],
        c,
        if link {
            "bl"
        } else if p.mode == 16 {
            "b.w"
        } else {
            "b"
        },
    );
    i.advance = 4;
    i.operands[0] = To(target);
    i.flow = if link { Flow::Call } else { Flow::Branch };
    if link {
        i.modifiers = LINK
    }
    encode(&i, ip, &mut [0; 4])?;
    Ok(i)
}

/// Construct an explicit ADRP + ADD pair for a 64-bit address.
/// The caller names the destination X register by its architectural number.
#[cfg(feature = "asm")]
pub fn page_address(p: Profile, ip: u64, xd: u8, target: u64) -> Result<[Instruction<'static>; 2]> {
    if p.mode != 64 {
        return Err(Error::Profile);
    }
    if xd > 30 {
        return Err(Error::Operand);
    }
    let reg = Reg(32 + u16::from(xd));
    let mut page = Instruction::new(p, ip, &[], 0, "");
    set(
        &mut page,
        0x90000000,
        "adrp",
        &[reg, To(target & !4095)],
        0,
        1,
    );
    page.modifiers = PAGE;
    page.advance = 4;
    let mut add = Instruction::new(p, ip.checked_add(4).ok_or(Error::Overflow)?, &[], 0, "");
    set(
        &mut add,
        0x91000000,
        "add",
        &[reg, reg, Imm(target & 4095), Imm(0)],
        2,
        1,
    );
    add.advance = 4;
    for ins in [&page, &add] {
        encode(ins, ins.ip, &mut [0; 4])?;
    }
    Ok([page, add])
}
