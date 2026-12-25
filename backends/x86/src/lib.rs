//! x86 instruction toolkit built from explicit, non-generated rules.
//!
//! Decodes, formats, encodes, selects and analyzes 16-, 32- and 64-bit x86
//! with no allocation. A [`Profile`] with target `X86` selects the mode and
//! the feature words; [`DEFAULT`] is 64-bit mode with the usual features, and
//! [`check_profile`] validates any other profile. Instructions use the shared
//! [`Instruction`] record. [`CompactDecoder`] reads smaller borrowed views and
//! the owned 48-byte [`Inst`] record. The `format`, `info`, `encode` and `asm`
//! features add listings, effects, encoding and selection.
//!
//! Register IDs are the raw values of [`Register`]. Form IDs are locked in
//! `FORMS.psv` and keep their meaning across releases.
//!
//! # Examples
//!
//! Decode one instruction:
//!
//! ```
//! use varcha_core::{Operand, State};
//! use varcha_x86::{DEFAULT, Register, decode};
//!
//! let (i, _) = decode(DEFAULT, &[0x48, 0x89, 0xd8], 0x1000, State::default(), true)?;
//! assert_eq!(i.mnemonic, "mov");
//! assert_eq!(i.operands(), &[Register::RAX.operand(), Register::RBX.operand()]);
//! assert_eq!(i.advance, 3);
//! # Ok::<(), varcha_core::Error>(())
//! ```
//!
//! Format it (feature `format`):
//!
//! ```
//! # #[cfg(feature = "format")]
//! # {
//! use varcha_core::{State, Syntax};
//! use varcha_x86::{DEFAULT, decode, format};
//!
//! let (i, _) = decode(DEFAULT, &[0x48, 0x89, 0xd8], 0x1000, State::default(), true)?;
//! let mut text = String::new();
//! format(&i, Syntax::Intel, &mut text).unwrap();
//! assert_eq!(text, "mov rax, rbx");
//! text.clear();
//! format(&i, Syntax::Gas, &mut text).unwrap();
//! assert_eq!(text, "movq %rbx, %rax");
//! # }
//! # Ok::<(), varcha_core::Error>(())
//! ```
//!
//! Select a form by mnemonic and encode it (features `asm` and `encode`):
//!
//! ```
//! # #[cfg(feature = "asm")]
//! # {
//! use varcha_x86::{DEFAULT, Mnemonic, Modifiers, Register, encode, select};
//!
//! let args = [Register::RCX.operand(), Register::RAX.operand()];
//! let add = select(DEFAULT, Mnemonic::Add, &args, Modifiers::NONE)?;
//! let mut out = [0u8; 15];
//! let len = encode(&add, 0x1000, &mut out)?;
//! assert_eq!(&out[..len], &[0x48, 0x01, 0xc1]);
//! # }
//! # Ok::<(), varcha_core::Error>(())
//! ```
//!
//! Read an owned record, which borrows neither the input nor the decoder, and
//! expand it to the general record:
//!
//! ```
//! use varcha_x86::{CompactDecoder, DEFAULT};
//!
//! let decoder = CompactDecoder::new(DEFAULT)?;
//! let record = decoder.decode_inst(&[0x48, 0x01, 0xc1], 0x1000, true)?;
//! assert_eq!((record.mnemonic(), record.len()), ("add", 3));
//! let again = record.to_instruction(DEFAULT, &[0x48, 0x01, 0xc1]);
//! assert_eq!(again.mnemonic, "add");
//! # Ok::<(), varcha_core::Error>(())
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use varcha_core::{
    Effects, Error, Flow, Instruction, Memory, Operand, Profile, Result, State, Target,
};
mod ace;
pub use ace::{
    ACE1, AMX_AVX512, AceMxcsr, AceOp, AceScale, AceScaleFormat, BsrAccess, ace_mxcsr, ace_op,
    ace_scale, ace_source_pair, bsr_access,
};
mod amx;
mod apx;
mod avx10;
pub mod cpuid;
mod vector_form;
#[cfg(feature = "asm")]
mod vector_select;
pub use avx10::convert::AvxConvert;
pub use avx10::int4::Int4Convert;
pub use avx10::interleave::AvxInterleave;
#[cfg(feature = "encode")]
pub use avx10::matrix::vpmldsabflydq;
pub use avx10::matrix::{BflyControl, Bmm, bfly_control};
pub use avx10::{Comx, MovZxc, avx10_version};
pub use vector_form::VectorForm;
#[cfg(feature = "asm")]
pub use vector_select::{
    VectorCandidate, VectorIndex, VectorIndexStorage, VectorMnemonic, VectorOptions, VectorPrefix,
    select_knc, select_vector,
};
mod avx10_aux;
pub use avx10_aux::Avx10Aux;
mod conditional;
#[cfg(feature = "encode")]
mod construct;
mod cyrix;
pub use cyrix::{
    CYRIX, CYRIX_DDI, CYRIX_DMI, CYRIX_EMMI, CYRIX_FPU, CYRIX_SHR, CYRIX_SMINT_0F7E, CYRIX_SMM,
    CyrixEffects, CyrixOp, cyrix_effects, cyrix_op,
};
mod bf16;
mod bit_string;
pub use bit_string::{BitStringUse, bit_string_use};
mod d3now;
mod diagnostics;
mod early;
mod effects;
mod usage;
pub use usage::*;
mod evex;
mod far;
mod features;
pub use features::{ext, ext_1, ext_2, opt};
mod fixed01;
pub use fixed01::{
    CLZERO, FRED, Fixed01, INVLPGB, MCOMMIT, MONITOR, MONITORX, MSRLIST, OSS, PCONFIG, PKU, RDPRU,
    RDTSCP, RMPQUERY, SERIALIZE, SEV_ES, SEV_SNP, SGX1, SKINIT, SMAP, SVM, TDX, TSE, TSXLDTRK,
    UifAccess, WRMSRNS, fixed01_op,
};
mod forms;
mod generation;
pub use generation::{Generation, form_generation, generation, profile_generation};
mod inst;
pub use inst::{Inst, OpKind, form_name};
#[cfg(feature = "encode")]
mod fp16;
mod hints;
mod historical;
pub use historical::{
    ALTINST, CL1INVMB, CMPXCHG486A, HISTORICAL, HistoricalOp, JMPE, LOADALL286, LOADALL386,
    PCOMMIT, UDBG, UMOV, XBTS, historical_op,
};
mod keylocker;
mod knc;
mod map1;
mod map2;
mod map38;
pub use keylocker::{KeyLockerOp, Legacy38Implicit, key_locker_op, legacy38_implicit};
mod descriptor;
mod map3a;
mod map56;
mod mmx;
mod mpx;
mod msr;
pub use msr::{MSR_IMM, MsrOp, USER_MSR, msr_op};
#[cfg(feature = "encode")]
mod opinfo;
#[cfg(feature = "encode")]
pub use opinfo::{
    Encoding, Field, Forms, InstructionString, MandatoryPrefix, OpCodeString, OpFlags, OpInfo,
    OpcodeMap, OperandKind, OperandShape, RegisterClass, VectorLength, WBit, forms, op_info,
    op_info_for, representative,
};
mod opmask;
mod padlock;
#[cfg(feature = "format")]
mod print;
mod processors;
mod read;
mod rtm;
mod satcvtds;
#[cfg(feature = "encode")]
pub use satcvtds::SatCvtDs;
mod segments;
#[cfg(feature = "asm")]
mod select;
mod simd0f;
pub use mpx::{MPX, MpxOp, mpx_op};
mod system;
pub use descriptor::{DescriptorOp, descriptor_op};
#[cfg(feature = "encode")]
pub use simd0f::Simd0f;
pub use simd0f::is_simd0f;
pub use system::{SystemOp, loaded_segment, system_op};
#[cfg(feature = "encode")]
mod simd38;
#[cfg(feature = "encode")]
mod simd3a;
mod state;
pub use state::{StateOp, is_state, state_op};
mod strings;
mod vector;
#[cfg(feature = "encode")]
mod write;
mod x87;
mod xop;
pub use amx::{AmxOp, amx_destination_pair, is_amx};
pub use knc::{
    Conversion, KNC, KNIGHTS_CORNER, KncForm, MvexOptions, MvexRounding, MvexTransform, Swizzle,
    knc_form, mvex_options,
};
pub use xop::{Xop, is_xop};

#[cfg(feature = "encode")]
pub use apx::{cfcmov, cmov_ndd, jmpabs, setzu};
pub use apx::{conditional_move_effects, is_jmpabs};
#[cfg(feature = "encode")]
pub use bf16::Bf16;
pub use conditional::{DFV, SCC, SourceCondition, conditional_compare, conditional_effects};
#[cfg(feature = "encode")]
pub use construct::*;
pub use d3now::{D3NowOp, d3now_op};
pub use diagnostics::*;
pub use effects::*;
pub use evex::{BROADCAST, EvexOptions, MASK, ROUNDING, Rounding, ZEROING, evex_options};
pub use far::{FarPointer, far_offset_bits, far_pointer};
#[cfg(feature = "encode")]
pub use far::{far_call, far_indirect, far_jmp};
#[cfg(feature = "encode")]
pub use fp16::Fp16;
pub use hints::{HINT_66, HINT_F2, HINT_F3, HintStatus, Hle, has_bnd_prefix, hint_status, hle};
#[cfg(feature = "encode")]
pub use map1::Evex0f;
#[cfg(feature = "encode")]
pub use map2::Evex38;
#[cfg(feature = "encode")]
pub use mmx::MmxOp;
pub use opmask::MaskOp;
pub use padlock::{
    PadLockAccess, PadLockFeatures, PadLockInfo, PadLockModel, PadLockOp, padlock_info,
    padlock_info_for,
};
#[cfg(feature = "format")]
pub use print::{
    Affixes, ConditionA, ConditionAe, ConditionB, ConditionBe, ConditionE, ConditionG, ConditionGe,
    ConditionL, ConditionLe, ConditionNe, ConditionNp, ConditionP, Conditions, FormatOptions,
    Immediates, InstFormatter, MemorySize, NumberBase, OperandOptions, OperandOptionsProvider,
    format, format_inst, format_inst_with, format_with, format_with_provider, render, render_with,
    render_with_provider,
};
pub use processors::{
    GENERATION_MODELS, GenerationModel, PROCESSORS, Processor, Vendor, generation_model, processor,
};
pub use read::{
    CompactDecoder, CompactInstruction, Fields, Span, decode, decode_fields, decode_summary,
};
#[cfg(feature = "encode")]
pub use rtm::xbegin;
pub use rtm::{is_xbegin, relative_target_bits};
#[cfg(feature = "encode")]
pub use segments::segment_stack;
#[cfg(feature = "asm")]
pub use select::{Mnemonic, Modifiers, mnemonics, select, select_named};
#[cfg(feature = "encode")]
pub use simd3a::Simd3a;
#[cfg(feature = "encode")]
pub use simd38::{FloatShape, Fma, FmaOp, FmaOrder, Simd38, VectorEncoding, Vmovrs, WidthPair};
#[cfg(feature = "encode")]
pub use strings::string;
pub use strings::{Repeat, StringInfo, StringOp, string_info};
#[cfg(feature = "encode")]
pub use write::{
    AddressField, InstEncoder, address_operand, address_span, encode, encode_fields, encode_inst,
    set_address,
};
pub use x87::{X87C1Source, X87Condition, X87StackEffect, x87_condition, x87_stack};
#[cfg(feature = "encode")]
pub use x87::{X87Op, x87};

/// Profile feature. APX forms are recognized even on profiles that cannot execute them.
pub const APX: u64 = 1;
/// Profile option bit in `Profile::options` for BMI1: ANDN, BEXTR, BLSI, BLSMSK, BLSR and TZCNT.
pub const BMI1: u64 = 1 << 1;
/// Profile option bit in `Profile::options` for LZCNT: count leading zero bits.
pub const LZCNT: u64 = 1 << 2;
/// Profile option bit in `Profile::options` for POPCNT: count set bits.
pub const POPCNT: u64 = 1 << 3;
/// Profile option bit in `Profile::options` for AVX: VEX-encoded 128- and 256-bit floating-point and SSE forms.
pub const AVX: u64 = 1 << 4;
/// Profile option bit in `Profile::options` for AVX2: 256-bit VEX integer forms, gathers and variable shifts.
pub const AVX2: u64 = 1 << 5;
/// Profile option bit in `Profile::options` for AVX-512 Foundation: the EVEX encodings.
pub const AVX512F: u64 = 1 << 6;
/// Profile option bit in `Profile::options` for AVX512VL: 128- and 256-bit EVEX vector lengths.
pub const AVX512VL: u64 = 1 << 7;
/// Profile option bit in `Profile::options` for AVX512BW: EVEX byte and word forms and 64-bit opmask forms.
pub const AVX512BW: u64 = 1 << 8;
/// Profile option bit in `Profile::options` for AVX512DQ: EVEX doubleword and quadword forms.
pub const AVX512DQ: u64 = 1 << 9;
/// Profile option bit in `Profile::options` for SSSE3: supplemental SSE3 forms.
pub const SSSE3: u64 = 1 << 13;
/// Profile option bit in `Profile::options` for SSE4.1.
pub const SSE41: u64 = 1 << 14;
/// Profile option bit in `Profile::options` for SSE4.2: CRC32 and the explicit- and implicit-length string comparisons.
pub const SSE42: u64 = 1 << 15;
/// Profile option bit in `Profile::options` for FMA: VEX fused multiply-add with three operands.
pub const FMA: u64 = 1 << 16;
/// Profile option bit in `Profile::options` for F16C: VCVTPH2PS and VCVTPS2PH.
pub const F16C: u64 = 1 << 17;
/// Profile option bit in `Profile::options` for AVX512CD: conflict detection.
pub const AVX512CD: u64 = 1 << 18;
/// Profile option bit in `Profile::options` for AVX512_VNNI: EVEX VPDPBUSD, VPDPBUSDS, VPDPWSSD and VPDPWSSDS.
pub const AVX512VNNI: u64 = 1 << 19;
/// Profile option bit in `Profile::options` for AVX512_BITALG: VPOPCNTB, VPOPCNTW and VPSHUFBITQMB.
pub const AVX512BITALG: u64 = 1 << 20;
/// Profile option bit in `Profile::options` for AVX512_VPOPCNTDQ: VPOPCNTD and VPOPCNTQ.
pub const AVX512VPOPCNTDQ: u64 = 1 << 21;
/// Profile option bit in `Profile::options` for AVX512_VBMI: byte permutes and VPMULTISHIFTQB.
pub const AVX512VBMI: u64 = 1 << 22;
/// Profile option bit in `Profile::options` for AVX512_VBMI2: byte and word compress and expand, and concatenated shifts.
pub const AVX512VBMI2: u64 = 1 << 23;
/// Profile option bit in `Profile::options` for AVX512_IFMA: EVEX VPMADD52LUQ and VPMADD52HUQ.
pub const AVX512IFMA: u64 = 1 << 24;
/// Profile option bit in `Profile::options` for AVX512_BF16: VCVTNE2PS2BF16, VCVTNEPS2BF16 and VDPBF16PS.
pub const AVX512BF16: u64 = 1 << 25;
/// Profile option bit in `Profile::options` for PCLMULQDQ: carry-less multiplication.
pub const PCLMULQDQ: u64 = 1 << 26;
/// Profile option bit in `Profile::options` for VPCLMULQDQ: carry-less multiplication on 256- and 512-bit vectors.
pub const VPCLMULQDQ: u64 = 1 << 27;
/// Profile option bit in `Profile::options` for AES-NI: AES round, key-generation and inverse-mix-column instructions.
pub const AES: u64 = 1 << 28;
/// Profile option bit in `Profile::options` for SHA extensions: the SHA-1 and SHA-256 message and round instructions.
pub const SHA: u64 = 1 << 29;
/// Profile option bit in `Profile::options` for GFNI: Galois field affine transforms and multiplication.
pub const GFNI: u64 = 1 << 30;
/// Profile option bit in `Profile::options` for AVX512_FP16: half-precision EVEX arithmetic.
pub const AVX512FP16: u64 = 1 << 31;
/// Profile option bit in `Profile::options` for BMI2: BZHI, MULX, PDEP, PEXT, RORX, SARX, SHLX and SHRX.
pub const BMI2: u64 = 1 << 32;
/// Profile option bit in `Profile::options` for AMD FMA4: fused multiply-add with four operands.
pub const FMA4: u64 = 1 << 33;
/// Profile option bit in `Profile::options` for AMD XOP: the XOP-encoded instructions.
pub const XOP: u64 = 1 << 34;
/// Profile option bit in `Profile::options` for HRESET: history reset.
pub const HRESET: u64 = 1 << 35;
/// Profile option bit in `Profile::options` for AVX SM3: VSM3MSG1, VSM3MSG2 and VSM3RNDS2.
pub const SM3: u64 = 1 << 36;
/// Profile option bit in `Profile::options` for MMX: instructions on the MM registers.
pub const MMX: u64 = 1 << 37;
/// Profile option bit in `Profile::options` for VAES: AES rounds on 256- and 512-bit vectors.
pub const VAES: u64 = 1 << 38;
/// Profile option bit in `Profile::options` for AVX512ER (Xeon Phi): exponential and reciprocal approximations.
pub const AVX512ER: u64 = 1 << 39;
/// Profile option bit in `Profile::options` for AVX512_VP2INTERSECT: VP2INTERSECTD and VP2INTERSECTQ.
pub const AVX512VP2INTERSECT: u64 = 1 << 40;
/// Profile option bit in `Profile::options` for AVX512_4VNNIW (Xeon Phi): VP4DPWSSD and VP4DPWSSDS.
pub const AVX5124VNNIW: u64 = 1 << 41;
/// Profile option bit in `Profile::options` for AVX512_4FMAPS (Xeon Phi): V4FMADDPS, V4FMADDSS, V4FNMADDPS and V4FNMADDSS.
pub const AVX5124FMAPS: u64 = 1 << 42;
/// Profile option bit in `Profile::options` for AVX512PF (Xeon Phi): gather and scatter prefetches.
pub const AVX512PF: u64 = 1 << 43;
/// Model APX_F without the optional conditional, NDD and NF subfeature.
pub const NO_NCI_NDD_NF: u64 = 1 << 44;
/// Profile option bit in `Profile::options` for ADX: ADCX and ADOX.
pub const ADX: u64 = 1 << 45;
/// Profile option bit in `Profile::options` for MOVBE: move with byte swap.
pub const MOVBE: u64 = 1 << 46;
/// Profile option bit in `Profile::options` for MOVRS: read-shared loads.
pub const MOVRS: u64 = 1 << 47;
/// Profile option bit in `Profile::options` for MOVDIRI: direct store of a doubleword or quadword.
pub const MOVDIRI: u64 = 1 << 48;
/// Profile option bit in `Profile::options` for MOVDIR64B: direct store of 64 bytes.
pub const MOVDIR64B: u64 = 1 << 49;
/// Profile option bit in `Profile::options` for ENQCMD and ENQCMDS: enqueue a command.
pub const ENQCMD: u64 = 1 << 50;
/// Profile option bit in `Profile::options` for INVPCID: invalidate process-context identifier.
pub const INVPCID: u64 = 1 << 51;
/// Profile option bit in `Profile::options` for VMX: the virtual-machine extensions.
pub const VMX: u64 = 1 << 52;
/// Profile option bit in `Profile::options` for CET shadow stacks: the shadow-stack management instructions.
pub const CET_SS: u64 = 1 << 53;
/// Profile option bit in `Profile::options` for CMPCCXADD: compare and add if the condition holds.
pub const CMPCCXADD: u64 = 1 << 54;
/// Request rejection of known encoding violations instead of a diagnostic record.
/// This does not turn the decoder into a complete legality or privilege checker.
pub const STRICT_ENCODING: u64 = 1 << 55;
/// AMD memory aliases for 0F 0D /2 through /7, separate from Intel PREFETCHWT1.
pub const AMD_PREFETCH: u64 = 1 << 56;
/// CPUID.01H:EDX.CX8 enables CMPXCHG8B.
pub const CX8: u64 = 1 << 57;
/// Profile option bit in `Profile::options` for PREFETCHW: prefetch with intent to write.
pub const PREFETCHW: u64 = 1 << 58;
/// Profile option bit in `Profile::options` for PREFETCHWT1: Intel prefetch with intent to write, with T1 locality. See also
/// [`AMD_PREFETCH`].
pub const PREFETCHWT1: u64 = 1 << 59;
/// Profile option bit in `Profile::options` for PREFETCHIT0 and PREFETCHIT1: code prefetches.
pub const PREFETCHI: u64 = 1 << 60;
/// Profile option bit in `Profile::options` for CLDEMOTE: cache line demote.
pub const CLDEMOTE: u64 = 1 << 61;
/// CPUID.01H:ECX.CX16 enables CMPXCHG16B in 64-bit mode.
pub const CX16: u64 = 1 << 62;
/// Honor AMD's 16-bit operand-size override for near transfers in long mode.
/// With REX.W, AMD FF /3 and /5 read 16:32 far pointers instead of Intel 16:64.
pub const AMD_BRANCHES: u64 = 1 << 63;
/// Every feature bit of `Profile::options`. The behaviour options [`NO_X87`],
/// [`NO_SSE3`], [`NO_CMOV`], [`NO_NCI_NDD_NF`], [`STRICT_ENCODING`],
/// [`AMD_PREFETCH`] and [`AMD_BRANCHES`] are not included; see [`ALL_OPTIONS`].
pub const ALL_FEATURES: u64 = APX
    | BMI1
    | LZCNT
    | POPCNT
    | AVX
    | AVX2
    | AVX512F
    | AVX512VL
    | AVX512BW
    | AVX512DQ
    | SSSE3
    | SSE41
    | SSE42
    | FMA
    | F16C
    | AVX512CD
    | AVX512VNNI
    | AVX512BITALG
    | AVX512VPOPCNTDQ
    | AVX512VBMI
    | AVX512VBMI2
    | AVX512IFMA
    | AVX512BF16
    | PCLMULQDQ
    | VPCLMULQDQ
    | AES
    | SHA
    | GFNI
    | AVX512FP16
    | BMI2
    | FMA4
    | XOP
    | HRESET
    | SM3
    | MMX
    | VAES
    | AVX512ER
    | AVX512VP2INTERSECT
    | AVX5124VNNIW
    | AVX5124FMAPS
    | AVX512PF
    | ADX
    | MOVBE
    | MOVRS
    | MOVDIRI
    | MOVDIR64B
    | ENQCMD
    | INVPCID
    | VMX
    | CET_SS
    | CMPCCXADD
    | CX8
    | CX16
    | PREFETCHW
    | PREFETCHWT1
    | PREFETCHI
    | CLDEMOTE;
/// Exclude legacy x87 operations and WAIT from the assumed baseline.
pub const NO_X87: u64 = 1 << 10;
/// Exclude instructions requiring SSE3, including x87 FISTTP.
pub const NO_SSE3: u64 = 1 << 11;
/// Exclude integer CMOVcc and the x87 conditional moves and EFLAGS comparisons.
pub const NO_CMOV: u64 = 1 << 12;
/// Mask of accepted profile options. Use ALL_FEATURES to enable every feature.
pub const ALL_OPTIONS: u64 = ALL_FEATURES
    | NO_X87
    | NO_SSE3
    | NO_CMOV
    | NO_NCI_NDD_NF
    | STRICT_ENCODING
    | AMD_PREFETCH
    | AMD_BRANCHES;
// Every bit now has an owner. Reintroduce a mask check when extending profiles.
const _: () = assert!(ALL_OPTIONS == u64::MAX);
/// CPUID.07H:EBX.RTM and HLE, in the supplementary extension word.
pub const RTM: u64 = 1;
/// Extension bit in `Profile::extensions` for HLE: the XACQUIRE and XRELEASE lock-elision hints.
pub const HLE: u64 = 2;
/// AMD trailing bit manipulation, including immediate BEXTR.
pub const TBM: u64 = 4;
/// AMD Lightweight Profiling.
pub const LWP: u64 = 8;
/// Feature families are independent. Named modern CPUs do not inherit
/// retired or vendor-specific extensions from the generic profiles.
pub const D3NOW: u64 = 1 << 4;
/// Extension bit in `Profile::extensions` for AMD extended 3DNow!: PF2IW, PFNACC, PFPNACC, PI2FW and PSWAPD.
pub const D3NOWEXT: u64 = 1 << 5;
/// Extension bit in `Profile::extensions` for the Cyrix 3DNow! additions PFRCPV and PFRSQRTV.
pub const CYRIX_D3NOW: u64 = 1 << 6;
/// Extension bit in `Profile::extensions` for the VIA PadLock random number generator: XSTORE.
pub const PADLOCK_RNG: u64 = 1 << 7;
/// Extension bit in `Profile::extensions` for the VIA PadLock AES engine: XCRYPTECB, XCRYPTCBC, XCRYPTCFB and XCRYPTOFB.
pub const PADLOCK_ACE: u64 = 1 << 8;
/// Extension bit in `Profile::extensions` for the VIA PadLock hash engine: XSHA1 and XSHA256.
pub const PADLOCK_PHE: u64 = 1 << 9;
/// Extension bit in `Profile::extensions` for the VIA PadLock Montgomery multiplier: MONTMUL.
pub const PADLOCK_PMM: u64 = 1 << 10;
/// Extension bit in `Profile::extensions` for Zhaoxin GMI: the SM3 hash and the SM4 cipher.
pub const PADLOCK_GMI: u64 = 1 << 11;
/// Extension bit in `Profile::extensions` for the second PadLock Montgomery multiplier: MONTMUL2 and XMODEXP.
pub const PADLOCK_PMM2: u64 = 1 << 12;
/// Extension bit in `Profile::extensions` for the second PadLock hash engine: XSHA384 and XSHA512.
pub const PADLOCK_PHE2: u64 = 1 << 13;
/// Extension bit in `Profile::extensions` for the second PadLock random number generator: XRNG2.
pub const PADLOCK_RNG2: u64 = 1 << 14;
/// Extension bit in `Profile::extensions` for Zhaoxin GMI SM2 public-key operations.
pub const GMI_SM2: u64 = 1 << 15;
/// Extension bit in `Profile::extensions` for the second PadLock AES engine: XCRYPTCTR.
pub const PADLOCK_ACE2: u64 = 1 << 16;
/// AMD SSE4a, independent of SSE4.1.
pub const SSE4A: u64 = 1 << 17;
/// Extension bit in `Profile::extensions` for RAO-INT: the remote atomics AADD, AAND, AOR and AXOR.
pub const RAO_INT: u64 = 1 << 18;
/// Extension bit in `Profile::extensions` for Key Locker: LOADIWKEY. The other Key Locker instructions also need
/// [`AESKLE`].
pub const KL: u64 = 1 << 19;
/// Extension bit in `Profile::extensions` for AES Key Locker instructions, together with [`KL`].
pub const AESKLE: u64 = 1 << 20;
/// Extension bit in `Profile::extensions` for the wide Key Locker instructions AESENCWIDE128KL, AESDECWIDE128KL,
/// AESENCWIDE256KL and AESDECWIDE256KL, together with [`KL`] and [`AESKLE`].
pub const WIDE_KL: u64 = 1 << 21;
/// AMD alternate CR8 encoding using F0. Changes the meaning of LOCK.
pub const ALT_MOV_CR8: u64 = 1 << 22;
/// UD0 ends at 0F FF on these implementations. Others consume ModRM.
pub const SHORT_UD0: u64 = 1 << 23;
/// Extension bit in `Profile::extensions` for AVX-VNNI: VEX VPDPBUSD, VPDPBUSDS, VPDPWSSD and VPDPWSSDS.
pub const AVX_VNNI: u64 = 1 << 24;
/// Extension bit in `Profile::extensions` for AVX-VNNI-INT8: the VEX byte dot products with signed and unsigned sources.
pub const AVX_VNNI_INT8: u64 = 1 << 25;
/// Extension bit in `Profile::extensions` for AVX-VNNI-INT16: the VEX word dot products with signed and unsigned sources.
pub const AVX_VNNI_INT16: u64 = 1 << 26;
/// Extension bit in `Profile::extensions` for AVX-NE-CONVERT: BF16 and FP16 broadcasts and conversions without exceptions.
pub const AVX_NE_CONVERT: u64 = 1 << 27;
/// Extension bit in `Profile::extensions` for AVX-IFMA: VEX VPMADD52LUQ and VPMADD52HUQ.
pub const AVX_IFMA: u64 = 1 << 28;
/// Extension bit in `Profile::extensions` for SHA512: VSHA512MSG1, VSHA512MSG2 and VSHA512RNDS2.
pub const SHA512: u64 = 1 << 29;
/// Extension bit in `Profile::extensions` for SM4: VSM4KEY4 and VSM4RNDS4.
pub const SM4: u64 = 1 << 30;
/// Extension bit in `Profile::extensions` for AMX-TILE: tile configuration, loads, stores and zeroing.
pub const AMX_TILE: u64 = 1 << 31;
/// Extension bit in `Profile::extensions` for AMX-INT8: the 8-bit integer tile dot products.
pub const AMX_INT8: u64 = 1 << 32;
/// Extension bit in `Profile::extensions` for AMX-BF16: TDPBF16PS.
pub const AMX_BF16: u64 = 1 << 33;
/// Extension bit in `Profile::extensions` for AMX-FP16: TDPFP16PS.
pub const AMX_FP16: u64 = 1 << 34;
/// Extension bit in `Profile::extensions` for AMX-COMPLEX: TCMMIMFP16PS and TCMMRLFP16PS.
pub const AMX_COMPLEX: u64 = 1 << 35;
/// Historical AMX-TF32, removed from Intel's June 2026 specification.
pub const AMX_TF32: u64 = 1 << 36;
/// Historical AMX-TRANSPOSE, removed from Intel's September 2025 specification.
pub const AMX_TRANSPOSE: u64 = 1 << 37;
/// Extension bit in `Profile::extensions` for AMX-MOVRS: read-shared tile loads such as TILELOADDRS.
pub const AMX_MOVRS: u64 = 1 << 38;
/// Extension bit in `Profile::extensions` for AMX-FP8: FP8 tile dot products such as TDPBF8PS.
pub const AMX_FP8: u64 = 1 << 39;
/// Extension bit in `Profile::extensions` for FXSAVE and FXRSTOR.
pub const FXSR: u64 = 1 << 41;
/// Extension bit in `Profile::extensions` for XSAVE, XRSTOR, XGETBV and XSETBV.
pub const XSAVE: u64 = 1 << 42;
/// Extension bit in `Profile::extensions` for XSAVEOPT.
pub const XSAVEOPT: u64 = 1 << 43;
/// Extension bit in `Profile::extensions` for XSAVEC.
pub const XSAVEC: u64 = 1 << 44;
/// Extension bit in `Profile::extensions` for XSAVES and XRSTORS.
pub const XSAVES: u64 = 1 << 45;
/// Extension bit in `Profile::extensions` for CLFLUSH.
pub const CLFSH: u64 = 1 << 46;
/// Extension bit in `Profile::extensions` for CLFLUSHOPT.
pub const CLFLUSHOPT: u64 = 1 << 47;
/// Extension bit in `Profile::extensions` for CLWB.
pub const CLWB: u64 = 1 << 48;
/// Extension bit in `Profile::extensions` for RDFSBASE, RDGSBASE, WRFSBASE and WRGSBASE.
pub const FSGSBASE: u64 = 1 << 49;
/// Extension bit in `Profile::extensions` for RDRAND.
pub const RDRAND: u64 = 1 << 50;
/// Extension bit in `Profile::extensions` for RDSEED.
pub const RDSEED: u64 = 1 << 51;
/// Extension bit in `Profile::extensions` for RDPID.
pub const RDPID: u64 = 1 << 52;
/// Extension bit in `Profile::extensions` for WAITPKG: UMONITOR, UMWAIT and TPAUSE.
pub const WAITPKG: u64 = 1 << 53;
/// Extension bit in `Profile::extensions` for PTWRITE.
pub const PTWRITE: u64 = 1 << 54;
/// Extension bit in `Profile::extensions` for user interrupts: UIRET, TESTUI, CLUI, STUI and SENDUIPI.
pub const UINTR: u64 = 1 << 55;
/// Extension bit in `Profile::extensions` for RDMSR and WRMSR.
pub const MSR: u64 = 1 << 56;
/// Extension bit in `Profile::extensions` for RDPMC.
pub const RDPMC: u64 = 1 << 57;
/// Extension bit in `Profile::extensions` for SYSENTER and SYSEXIT.
pub const SEP: u64 = 1 << 58;
/// Extension bit in `Profile::extensions` for SYSCALL and SYSRET.
pub const SYSCALL: u64 = 1 << 59;
/// Extension bit in `Profile::extensions` for SMX: GETSEC.
pub const SMX: u64 = 1 << 60;
/// Extension bit in `Profile::extensions` for WBNOINVD. See also [`NO_WBNOINVD`].
pub const WBNOINVD: u64 = 1 << 61;
/// Extension bit in `Profile::extensions` for RSM, the return from system management mode.
pub const SMM: u64 = 1 << 62;
/// Every feature bit of `Profile::extensions`. The alternative decodings
/// [`ALT_MOV_CR8`] and [`SHORT_UD0`] are not included; see [`EXTENSION_MASK`].
pub const ALL_EXTENSIONS: u64 = RTM
    | FXSR
    | XSAVE
    | XSAVEOPT
    | XSAVEC
    | XSAVES
    | CLFSH
    | CLFLUSHOPT
    | CLWB
    | FSGSBASE
    | RDRAND
    | RDSEED
    | RDPID
    | WAITPKG
    | PTWRITE
    | UINTR
    | SSE4A
    | RAO_INT
    | KL
    | AESKLE
    | WIDE_KL
    | MSR
    | RDPMC
    | SEP
    | SYSCALL
    | SMX
    | WBNOINVD
    | SMM
    | HLE
    | TBM
    | LWP
    | D3NOW
    | D3NOWEXT
    | CYRIX_D3NOW
    | PADLOCK_RNG
    | PADLOCK_ACE
    | PADLOCK_PHE
    | PADLOCK_PMM
    | PADLOCK_GMI
    | PADLOCK_PMM2
    | PADLOCK_PHE2
    | PADLOCK_RNG2
    | GMI_SM2
    | PADLOCK_ACE2
    | AVX_VNNI
    | AVX_VNNI_INT8
    | AVX_VNNI_INT16
    | AVX_NE_CONVERT
    | AVX_IFMA
    | SHA512
    | SM4
    | AMX_TILE
    | AMX_INT8
    | AMX_BF16
    | AMX_FP16
    | AMX_COMPLEX
    | AMX_TF32
    | AMX_TRANSPOSE
    | AMX_MOVRS
    | AMX_FP8;
/// All recognized bits, including alternative decodings that change the
/// instruction length or interpretation of otherwise illegal prefixes.
pub const EXTENSION_MASK: u64 = ALL_EXTENSIONS | ALT_MOV_CR8 | SHORT_UD0;
/// Extended system features occupy Profile::extensions_1.
pub const LKGS: u64 = 1;
/// The system features of `Profile::extensions_1`: [`LKGS`], the features of
/// the zero-operand 0F 01 forms (see [`Fixed01`]), [`USER_MSR`] and [`MSR_IMM`].
pub const SYSTEM_EXTENSIONS: u64 = LKGS | fixed01::EXTENSIONS | USER_MSR | MSR_IMM;
/// AVX10 enabled. Extension-specific switches such as SM4 still apply.
pub const AVX10: u64 = 1 << 54;
/// Select IBHF in the F3 REX.W 0F 1E F8 hint slot.
pub const IBHF: u64 = 1 << 55;
/// XED's Pentium interpretation of REP on LOOPcc and string operations.
/// In the 16/32-bit P5 dialect the first repeat prefix takes priority.
pub const P5_REP: u64 = 1 << 56;
/// Revision 2 AVX10 encodings require both AVX10 and AVX10_2.
pub const AVX10_2: u64 = 1 << 57;
/// AVX10 version 3, in combination with the base AVX10 bit.
pub const AVX10_3: u64 = 1 << 39;
/// ACE v1 AVX10_V2_AUX. `CPUID(24H, 1).ECX[3]` also enables this subset of AVX10.3.
pub const AVX10_2_AUX: u64 = 1 << 58;
/// `CPUID 24H.1.ECX[2]` independently enables FP8/FP16 conversion and VNNI integer forms.
pub const AVX10_1_AUX: u64 = 1 << 59;
/// AVX10 bit matrix multiply and per-byte bit reversal.
pub const AVX10_BMM: u64 = 1 << 60;
/// AVX10 packed ML-DSA butterfly.
pub const AVX10_BFLY: u64 = 1 << 61;
/// The `Profile::extensions_1` bits of [`DEFAULT`].
pub const DEFAULT_EXTENSIONS_1: u64 = SYSTEM_EXTENSIONS
    | AVX10
    | IBHF
    | AVX10_2
    | AVX10_BMM
    | AVX10_BFLY
    | AVX10_2_AUX
    | AVX10_3
    | ACE1
    | AMX_AVX512;
/// Historical coprocessor aliases. The decoder also recognizes them
/// structurally on modern profiles without claiming CPU support.
pub const OLD_FPU: u64 = 1 << 25;
/// MOV to/from legacy test registers TR0–TR7.
pub const MOV_TR: u64 = 1 << 26;
/// Read the hint space as two-operand reserved NOPs before classifying assigned aliases.
pub const FORCE_RESERVED_NOP: u64 = 1 << 47;
/// Preserve F3 90 as a repeated NOP.
pub const NO_PAUSE: u64 = 1 << 48;
/// Preserve F3 0F 09 as WBINVD with an ignored repeat prefix.
pub const NO_WBNOINVD: u64 = 1 << 49;
/// The target predates LAHF and SAHF in long mode.
pub const NO_LAHF_SAHF64: u64 = 1 << 50;
/// LSS, LFS and LGS offset width is limited to 32 bits.
pub const AMD_SEGMENT_LOAD: u64 = 1 << 51;
/// Every recognized bit of `Profile::extensions_1`. All 64 bits are assigned.
pub const EXTENSION_1_MASK: u64 = DEFAULT_EXTENSIONS_1
    | AVX10_1_AUX
    | P5_REP
    | OLD_FPU
    | MOV_TR
    | MPX
    | KNC
    | HISTORICAL
    | cyrix::EXTENSIONS
    | FORCE_RESERVED_NOP
    | NO_PAUSE
    | NO_WBNOINVD
    | NO_LAHF_SAHF64
    | AMD_SEGMENT_LOAD;
// All `extensions_1` bits are assigned. Restore the unknown-bit test if a bit is retired.
const _: () = assert!(EXTENSION_1_MASK == u64::MAX);
/// Additional feature bits in Profile::extensions_2.
pub const ACE_2: u64 = 1;
/// Extension bit in `Profile::extensions_2` for the FP16 ACE operation TOP2PHPS,
/// together with [`ACE1`].
pub const ACE_OP_FP16: u64 = 1 << 1;
/// Extension bit in `Profile::extensions_2` for the FP32 ACE operation TOP1PS,
/// together with [`ACE1`].
pub const ACE_OP_FP32: u64 = 1 << 2;
/// Extension bit in `Profile::extensions_2` for the FP64 ACE operation TOP1PD,
/// together with [`ACE1`].
pub const ACE_OP_FP64: u64 = 1 << 3;
/// Interpret 0F as POP CS instead of the two-byte opcode escape (16-bit only).
pub const POP_CS: u64 = 1 << 4;
/// MOV to/from segment registers uses two selector bits and permits CS loads (16-bit only).
pub const EARLY_SEGMENT: u64 = 1 << 5;
/// Interpret 60..6F, including 62 and 64..67, as aliases of short Jcc (16-bit only).
pub const EARLY_JCC: u64 = 1 << 6;
/// Interpret C0/C1/C8/C9 as aliases of C2/C3/CA/CB returns (16-bit only).
pub const EARLY_RET: u64 = 1 << 7;
/// C6/C7 ignore the ModRM.reg field and always move an immediate (16-bit only).
pub const EARLY_MOV_IMM: u64 = 1 << 8;
/// F1 aliases F0. Original primary operations admit LOCK without a memory destination.
pub const EARLY_LOCK: u64 = 1 << 9;
/// FF /7 has the same 16-bit PUSH semantics as FF /6.
pub const EARLY_PUSH: u64 = 1 << 10;
/// Optional 8086/8088 decoding rules. Other opcode families retain normal decoding.
pub const EARLY_16: u64 =
    POP_CS | EARLY_SEGMENT | EARLY_JCC | EARLY_RET | EARLY_MOV_IMM | EARLY_LOCK | EARLY_PUSH;
/// The `Profile::extensions_2` bits of [`DEFAULT`]: [`ACE_2`] and the three
/// ACE floating-point bits.
pub const DEFAULT_EXTENSIONS_2: u64 = ACE_2 | ACE_OP_FP16 | ACE_OP_FP32 | ACE_OP_FP64;
// Processor generations before CPUID, in `Profile::extensions_2`. Each bit
// excludes the forms one generation introduced and requires the bits of
// every later generation. See GENERATIONS.md and `Generation::profile_bits`.
/// Exclude the 80186 and 80188 additions.
pub const NO_80186: u64 = 1 << 11;
/// Exclude the 80286 and 80287 additions.
pub const NO_80286: u64 = 1 << 12;
/// Exclude the 80386 and 80387 additions, including 32-bit operand and
/// address sizes and FS and GS (16-bit only).
pub const NO_80386: u64 = 1 << 13;
/// Exclude the 80486 additions.
pub const NO_80486: u64 = 1 << 14;
/// Exclude the CPUID instruction of later 80486 steppings.
pub const NO_CPUID: u64 = 1 << 15;
/// Exclude every later form, whatever the CPUID feature bits of the profile.
pub const NO_CPUID_FEATURES: u64 = 1 << 16;
/// All generation bits. None of them is valid in long mode.
pub const GENERATIONS: u64 =
    NO_80186 | NO_80286 | NO_80386 | NO_80486 | NO_CPUID | NO_CPUID_FEATURES;
/// Every recognized bit of `Profile::extensions_2`.
pub const EXTENSION_2_MASK: u64 = DEFAULT_EXTENSIONS_2 | EARLY_16 | GENERATIONS;
/// The default profile: 64-bit mode with [`ALL_FEATURES`], [`ALL_EXTENSIONS`],
/// [`DEFAULT_EXTENSIONS_1`] and [`DEFAULT_EXTENSIONS_2`]. Alternative
/// decodings, opt-in dialects and behaviour options, which lie outside those
/// sets, stay clear.
pub const DEFAULT: Profile = Profile::new(Target::X86, 64)
    .with_options(ALL_FEATURES)
    .with_extensions(ALL_EXTENSIONS)
    .with_extensions_1(DEFAULT_EXTENSIONS_1)
    .with_extensions_2(DEFAULT_EXTENSIONS_2);

// Instruction modifiers, in `Instruction::modifiers`.
/// Modifier bit: the APX no-flags form ({nf}), which does not update RFLAGS.
pub const NF: u64 = 1;
/// Modifier bit: the APX new-data-destination form, which writes a separate
/// destination register.
pub const NDD: u64 = 2;
/// Modifier bit: the instruction uses an APX REX2 prefix.
pub const REX2: u64 = 4;
/// Modifier bit: the instruction uses an EVEX prefix.
pub const EVEX: u64 = 8;
/// Modifier bit: the instruction has a LOCK prefix.
pub const LOCK: u64 = 16;
/// An explicit LOCK prefix appeared on a forbidden form or operand combination.
/// Set only by structural decoding. Preserve the bytes via replay.
pub const INVALID_LOCK: u64 = 1 << 63;
/// A recognized form has a reserved field, invalid addressing mode or
/// forbidden operand combination. The record supports inspection and replay.
pub const INVALID_ENCODING: u64 = 1 << 62;
/// Modifier bit: an address-size override prefix (67h). See [`address_bits`].
pub const ADDR_OVERRIDE: u64 = 32;
/// A short branch uses the alternate IP width while keeping a one-byte delta.
pub const REL_IP_OVERRIDE: u64 = 64;
/// Modifier field: the segment override prefix byte (26h, 2Eh, 36h, 3Eh, 64h or
/// 65h) in bits 8 through 15, or zero without an override.
pub const SEGMENT_MASK: u64 = 0xff00;
/// Balanced push/pop hint, encoded in REX2.W or in EVEX.W for the paired forms.
pub const PPX: u64 = 1 << 24;
/// Zero upper bits of a register destination on SETcc and immediate IMUL.
pub const ZU: u64 = 1 << 25;
const APX_BITS: u64 = NF | NDD | REX2 | EVEX;

/// Validate the mode and the complete feature profile without reading an instruction.
#[inline]
pub fn check_profile(p: Profile) -> Result<()> {
    if p.target != Target::X86 {
        return Err(Error::Unsupported);
    }
    if !matches!(p.mode, 16 | 32 | 64)
        || p.extensions & !EXTENSION_MASK != 0
        || p.extensions_2 & !EXTENSION_2_MASK != 0
        || p.extensions_2 & EARLY_16 != 0 && p.mode != 16
        || p.extensions_1 & KNC != 0 && p.mode != 64
        || p.extensions_1 & (cyrix::EXTENSIONS | P5_REP) != 0 && p.mode == 64
        || generation::invalid(p)
    {
        Err(Error::Profile)
    } else {
        Ok(())
    }
}

use check_profile as check;

/// Effective address width in bits for a validated x86 profile and instruction.
/// For example, 67h in long mode selects 32-bit addresses, including EIP-relative fixups.
pub const fn address_bits(p: Profile, mods: u64) -> u8 {
    if mods & ADDR_OVERRIDE == 0 {
        p.mode as u8
    } else if p.mode == 32 {
        16
    } else {
        32
    }
}

// Word addressing encodes one of eight fixed register pairs. The
// constructor accepts either spelling, including a lone register in
// the index slot. Return the ModRM field and the order used on decode.
fn modrm16_pair(base: u16, index: u16) -> Option<(u8, u16, u16)> {
    use Register as R;
    const PAIRS: [(u16, u16); 8] = [
        (R::BX.id(), R::SI.id()),
        (R::BX.id(), R::DI.id()),
        (R::BP.id(), R::SI.id()),
        (R::BP.id(), R::DI.id()),
        (R::SI.id(), 0),
        (R::DI.id(), 0),
        (R::BP.id(), 0),
        (R::BX.id(), 0),
    ];
    let rm = PAIRS
        .iter()
        .position(|&pair| pair == (base, index) || pair == (index, base))?;
    let (base, index) = PAIRS[rm];
    Some((rm as u8, base, index))
}

/// The raw register ID is one-based. Zero is reserved for absent address components.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Register(u16);
impl Register {
    /// The 8-bit register AL.
    pub const AL: Self = Self(1);
    /// The 8-bit register CL.
    pub const CL: Self = Self(2);
    /// The 8-bit register DL.
    pub const DL: Self = Self(3);
    /// The 8-bit register BL.
    pub const BL: Self = Self(4);
    /// The 8-bit register SPL.
    pub const SPL: Self = Self(5);
    /// The 8-bit register BPL.
    pub const BPL: Self = Self(6);
    /// The 8-bit register SIL.
    pub const SIL: Self = Self(7);
    /// The 8-bit register DIL.
    pub const DIL: Self = Self(8);
    /// The 8-bit register AH, bits 8 through 15 of AX.
    pub const AH: Self = Self(129);
    /// The 8-bit register CH, bits 8 through 15 of CX.
    pub const CH: Self = Self(130);
    /// The 8-bit register DH, bits 8 through 15 of DX.
    pub const DH: Self = Self(131);
    /// The 8-bit register BH, bits 8 through 15 of BX.
    pub const BH: Self = Self(132);
    /// The 16-bit register AX.
    pub const AX: Self = Self(33);
    /// The 16-bit register CX.
    pub const CX: Self = Self(34);
    /// The 16-bit register DX.
    pub const DX: Self = Self(35);
    /// The 16-bit register BX.
    pub const BX: Self = Self(36);
    /// The 16-bit register SP.
    pub const SP: Self = Self(37);
    /// The 16-bit register BP.
    pub const BP: Self = Self(38);
    /// The 16-bit register SI.
    pub const SI: Self = Self(39);
    /// The 16-bit register DI.
    pub const DI: Self = Self(40);
    /// The 32-bit register EAX.
    pub const EAX: Self = Self(65);
    /// The 32-bit register ECX.
    pub const ECX: Self = Self(66);
    /// The 32-bit register EDX.
    pub const EDX: Self = Self(67);
    /// The 32-bit register EBX.
    pub const EBX: Self = Self(68);
    /// The 32-bit register ESP.
    pub const ESP: Self = Self(69);
    /// The 32-bit register EBP.
    pub const EBP: Self = Self(70);
    /// The 32-bit register ESI.
    pub const ESI: Self = Self(71);
    /// The 32-bit register EDI.
    pub const EDI: Self = Self(72);
    /// The 64-bit register RAX.
    pub const RAX: Self = Self(97);
    /// The 64-bit register RCX.
    pub const RCX: Self = Self(98);
    /// The 64-bit register RDX.
    pub const RDX: Self = Self(99);
    /// The 64-bit register RBX.
    pub const RBX: Self = Self(100);
    /// The 64-bit register RSP.
    pub const RSP: Self = Self(101);
    /// The 64-bit register RBP.
    pub const RBP: Self = Self(102);
    /// The 64-bit register RSI.
    pub const RSI: Self = Self(103);
    /// The 64-bit register RDI.
    pub const RDI: Self = Self(104);
    /// x87 stack top. The other stack entries are relative to TOP.
    pub const ST0: Self = Self(237);
    /// The x87 register ST(`index`), relative to TOP.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Operand`] for an index above 7.
    pub const fn st(index: u8) -> Result<Self> {
        if index >= 8 {
            Err(Error::Operand)
        } else {
            Ok(Self(Self::ST0.0 + index as u16))
        }
    }
    /// Whether this is an x87 register ST(0) through ST(7).
    pub const fn is_st(self) -> bool {
        self.0 >= Self::ST0.0 && self.0 <= 244
    }
    /// An MMX register. Its physical alias of x87 state is implicit.
    pub const fn mm(index: u8) -> Result<Self> {
        if index >= 8 {
            Err(Error::Operand)
        } else {
            Ok(Self(245 + index as u16))
        }
    }
    /// Whether this is an MMX register MM0 through MM7.
    pub const fn is_mm(self) -> bool {
        self.0 >= 245 && self.0 <= 252
    }
    /// AH, CH, DH or BH for index 0 through 3. These registers cannot
    /// be combined with a REX, REX2 or vector prefix.
    pub const fn high8(index: u8) -> Result<Self> {
        if index < 4 {
            Ok(Self(Self::AH.0 + index as u16))
        } else {
            Err(Error::Operand)
        }
    }
    /// The general register numbered `index` with width `bits`, 8, 16, 32 or
    /// 64. Numbers 16 through 31 are the APX extended registers. With 8 bits,
    /// numbers 4 through 7 select SPL, BPL, SIL and DIL; use [`Self::high8`]
    /// for AH through BH.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Operand`] for an index above 31 or another width.
    pub const fn gpr(index: u8, bits: u16) -> Result<Self> {
        if index >= 32 {
            return Err(Error::Operand);
        }
        let base = match bits {
            8 => 1,
            16 => 33,
            32 => 65,
            64 => 97,
            _ => return Err(Error::Operand),
        };
        Ok(Self(base + index as u16))
    }
    /// The vector register XMM`index`, 0 through 31.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Operand`] for an index above 31.
    pub const fn xmm(index: u8) -> Result<Self> {
        if index >= 32 {
            Err(Error::Operand)
        } else {
            Ok(Self(133 + index as u16 + if index >= 16 { 16 } else { 0 }))
        }
    }
    /// The vector register YMM`index`, 0 through 31.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Operand`] for an index above 31.
    pub const fn ymm(index: u8) -> Result<Self> {
        if index >= 32 {
            Err(Error::Operand)
        } else {
            Ok(Self(149 + index as u16 + if index >= 16 { 16 } else { 0 }))
        }
    }
    /// The vector register ZMM`index`, 0 through 31.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Operand`] for an index above 31.
    pub const fn zmm(index: u8) -> Result<Self> {
        if index >= 32 {
            Err(Error::Operand)
        } else {
            Ok(Self(197 + index as u16))
        }
    }
    /// Whether this is a vector register XMM0 through XMM31.
    pub const fn is_xmm(self) -> bool {
        matches!(self.0, 133..=148 | 165..=180)
    }
    /// Whether this is a vector register YMM0 through YMM31.
    pub const fn is_ymm(self) -> bool {
        matches!(self.0, 149..=164 | 181..=196)
    }
    /// Whether this is a vector register ZMM0 through ZMM31.
    pub const fn is_zmm(self) -> bool {
        matches!(self.0, 197..=228)
    }
    /// Explicit mask operands include k0. The optional writemask uses k1–k7.
    pub const fn opmask(index: u8) -> Result<Self> {
        if index >= 8 {
            Err(Error::Operand)
        } else {
            Ok(Self(229 + index as u16))
        }
    }
    /// Whether this is an opmask register K0 through K7.
    pub const fn is_opmask(self) -> bool {
        self.0 >= 229 && self.0 <= 236
    }
    /// AMX tile registers are numbered tmm0 through tmm7.
    pub const fn tmm(index: u8) -> Result<Self> {
        if index < 8 {
            Ok(Self(261 + index as u16))
        } else {
            Err(Error::Operand)
        }
    }
    /// Whether this is an AMX tile register TMM0 through TMM7.
    pub const fn is_tmm(self) -> bool {
        self.0 >= 261 && self.0 <= 268
    }
    /// ACE v1's 1024-bit block scale register.
    pub const BSR0: Self = Self(389);
    /// The register with raw ID `id`, as found in [`Operand::Reg`] and
    /// [`Memory`] fields.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Operand`] for zero or an ID above that of [`Self::BSR0`].
    pub const fn from_id(id: u16) -> Result<Self> {
        if id > 0 && id <= Self::BSR0.0 {
            Ok(Self(id))
        } else {
            Err(Error::Operand)
        }
    }
    /// The raw one-based register ID used in [`Operand::Reg`] and in
    /// [`Memory::base`] and [`Memory::index`].
    pub const fn id(self) -> u16 {
        self.0
    }
    /// This register as an [`Operand::Reg`].
    pub const fn operand(self) -> Operand<'static> {
        Operand::Reg(self.0)
    }
    /// The register's number within its class, such as 3 for RBX, EBX and
    /// BL, 17 for XMM17 or 2 for ST(2). AH through BH are numbered 0 through 3.
    pub const fn index(self) -> u8 {
        if self.0 == Self::BSR0.0 {
            0
        } else if self.is_bnd() {
            (self.0 - 341) as u8
        } else if self.0 >= 357 {
            16 + ((self.0 - 357) & 15) as u8
        } else if self.is_system() {
            ((self.0 - 269) & 15) as u8
        } else if self.is_tmm() {
            (self.0 - 261) as u8
        } else if self.segment_field() {
            (self.0 - Self::ES.0) as u8
        } else if self.is_mm() {
            (self.0 - 245) as u8
        } else if self.is_st() {
            (self.0 - Self::ST0.0) as u8
        } else if self.is_opmask() {
            (self.0 - 229) as u8
        } else if self.0 >= 197 {
            (self.0 - 197) as u8
        } else if self.0 >= 133 {
            ((self.0 - 133) % 16) as u8 + if self.0 >= 165 { 16 } else { 0 }
        } else if self.is_high8() {
            (self.0 - 129) as u8
        } else {
            ((self.0 - 1) % 32) as u8
        }
    }
    /// Whether this is AH, CH, DH or BH.
    pub const fn is_high8(self) -> bool {
        self.0 >= 129 && self.0 <= 132
    }
    /// A tile has runtime-configured dimensions and reports zero bits.
    pub const fn bits(self) -> u16 {
        if self.0 == Self::BSR0.0 {
            1024
        } else if self.is_bnd() {
            128
        } else if self.is_tr() {
            32
        } else if self.is_system() {
            if self.0 >= 301 { 64 } else { 32 }
        } else if self.is_tmm() {
            0
        } else if self.segment_field() {
            16
        } else if self.is_st() {
            80
        } else if self.is_mm() || self.is_opmask() {
            64
        } else if self.0 >= 197 {
            512
        } else if matches!(self.0,149..=164|181..=196) {
            256
        } else if self.0 >= 133 {
            128
        } else if self.is_high8() {
            8
        } else {
            8 << ((self.0 - 1) / 32)
        }
    }
    /// A memory operand based on this register with displacement `disp` and a
    /// size of `width` bits, without an index.
    pub fn memory(self, disp: i64, width: u16) -> Memory {
        Memory {
            base: self.id(),
            displacement: disp,
            width,
            scale: 1,
            ..Default::default()
        }
    }
    fn field(index: u8, size: u8, extended: bool) -> Self {
        if size == 64 {
            Self(197 + index as u16)
        } else if size == 16 {
            Self(133 + index as u16 + if index >= 16 { 16 } else { 0 })
        } else if size == 32 {
            Self(149 + index as u16 + if index >= 16 { 16 } else { 0 })
        } else if size == 1 && !extended && (4..8).contains(&index) {
            Self(125 + index as u16)
        } else {
            Self(1 + size.trailing_zeros() as u16 * 32 + index as u16)
        }
    }
}
impl<'a> From<Register> for Operand<'a> {
    fn from(r: Register) -> Self {
        Self::Reg(r.id())
    }
}

/// An x86 condition code. The discriminant is the four-bit `cc` field of
/// Jcc, SETcc and CMOVcc, so `Condition::E as u8` is 4.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Condition {
    /// Overflow (OF = 1).
    O,
    /// No overflow (OF = 0).
    No,
    /// Below, unsigned (CF = 1). Also spelled C and NAE.
    B,
    /// Above or equal, unsigned (CF = 0). Also spelled NC and NB.
    Ae,
    /// Equal (ZF = 1). Also spelled Z.
    E,
    /// Not equal (ZF = 0). Also spelled NZ.
    Ne,
    /// Below or equal, unsigned (CF = 1 or ZF = 1). Also spelled NA.
    Be,
    /// Above, unsigned (CF = 0 and ZF = 0). Also spelled NBE.
    A,
    /// Sign (SF = 1).
    S,
    /// No sign (SF = 0).
    Ns,
    /// Parity even (PF = 1). Also spelled PE.
    P,
    /// Parity odd (PF = 0). Also spelled PO.
    Np,
    /// Less, signed (SF ≠ OF). Also spelled NGE.
    L,
    /// Greater or equal, signed (SF = OF). Also spelled NL.
    Ge,
    /// Less or equal, signed (ZF = 1 or SF ≠ OF). Also spelled NG.
    Le,
    /// Greater, signed (ZF = 0 and SF = OF). Also spelled NLE.
    G,
}

/// Address arithmetic wraps at the effective instruction-pointer width.
fn wrap(x: u64, bits: u8) -> u64 {
    match bits {
        16 => x as u16 as u64,
        32 => x as u32 as u64,
        _ => x,
    }
}
/// Width in bits at which the instruction pointer wraps after adding a signed
/// branch displacement. Pass the encoded relative field size in bytes (1, 2 or 4)
/// and the instruction's original modifiers. A rel32 in long mode wraps at 64 bits.
/// Short branches use the operand size, independently of the address-size override.
/// AMD rel16 in long mode truncates the result to 16 bits.
pub fn branch_bits(p: Profile, size: u8, mods: u64) -> u8 {
    if size == 1 && mods & REL_IP_OVERRIDE != 0 {
        if p.mode == 16 { 32 } else { 16 }
    } else if size == 1 || p.mode == 64 && !(size == 2 && p.options & AMD_BRANCHES != 0) {
        p.mode as u8
    } else {
        size.saturating_mul(8)
    }
}

/// Ordinary effects of a packed x86 record under `profile`, leaving shift
/// and rotate count `CL` unknown.
///
/// # Errors
///
/// Returns [`Error::Profile`] when `profile` is not an x86 profile matching
/// `inst.mode()`.
#[inline]
pub fn effects_inst(inst: &Inst, profile: Profile) -> Result<Effects> {
    if profile.target != Target::X86 || profile.mode != inst.mode() {
        return Err(Error::Profile);
    }
    Ok(analyze_inst(inst, profile, None))
}
