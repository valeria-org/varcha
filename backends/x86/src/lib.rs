//! Handwritten x86 instruction toolkit.
#![no_std]
#![forbid(unsafe_code)]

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
    Immediates, InstFormatter, MemorySize, NumberBase, format, format_inst, format_inst_with,
    format_with, render, render_with,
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
pub use select::{Mnemonic, Modifiers, mnemonics, select};
#[cfg(feature = "encode")]
pub use simd3a::Simd3a;
#[cfg(feature = "encode")]
pub use simd38::{FloatShape, Fma, FmaOp, FmaOrder, Simd38, VectorEncoding, Vmovrs, WidthPair};
#[cfg(feature = "encode")]
pub use strings::string;
pub use strings::{Repeat, StringInfo, StringOp, string_info};
#[cfg(feature = "encode")]
pub use write::{AddressField, address_operand, address_span, encode, encode_fields, set_address};
pub use x87::{X87C1Source, X87Condition, X87StackEffect, x87_condition, x87_stack};
#[cfg(feature = "encode")]
pub use x87::{X87Op, x87};

/// Profile feature. APX forms are recognized even on profiles that cannot execute them.
pub const APX: u64 = 1;
pub const BMI1: u64 = 1 << 1;
pub const LZCNT: u64 = 1 << 2;
pub const POPCNT: u64 = 1 << 3;
pub const AVX: u64 = 1 << 4;
pub const AVX2: u64 = 1 << 5;
pub const AVX512F: u64 = 1 << 6;
pub const AVX512VL: u64 = 1 << 7;
pub const AVX512BW: u64 = 1 << 8;
pub const AVX512DQ: u64 = 1 << 9;
pub const SSSE3: u64 = 1 << 13;
pub const SSE41: u64 = 1 << 14;
pub const SSE42: u64 = 1 << 15;
pub const FMA: u64 = 1 << 16;
pub const F16C: u64 = 1 << 17;
pub const AVX512CD: u64 = 1 << 18;
pub const AVX512VNNI: u64 = 1 << 19;
pub const AVX512BITALG: u64 = 1 << 20;
pub const AVX512VPOPCNTDQ: u64 = 1 << 21;
pub const AVX512VBMI: u64 = 1 << 22;
pub const AVX512VBMI2: u64 = 1 << 23;
pub const AVX512IFMA: u64 = 1 << 24;
pub const AVX512BF16: u64 = 1 << 25;
pub const PCLMULQDQ: u64 = 1 << 26;
pub const VPCLMULQDQ: u64 = 1 << 27;
pub const AES: u64 = 1 << 28;
pub const SHA: u64 = 1 << 29;
pub const GFNI: u64 = 1 << 30;
pub const AVX512FP16: u64 = 1 << 31;
pub const BMI2: u64 = 1 << 32;
pub const FMA4: u64 = 1 << 33;
pub const XOP: u64 = 1 << 34;
pub const HRESET: u64 = 1 << 35;
pub const SM3: u64 = 1 << 36;
pub const MMX: u64 = 1 << 37;
pub const VAES: u64 = 1 << 38;
pub const AVX512ER: u64 = 1 << 39;
pub const AVX512VP2INTERSECT: u64 = 1 << 40;
pub const AVX5124VNNIW: u64 = 1 << 41;
pub const AVX5124FMAPS: u64 = 1 << 42;
pub const AVX512PF: u64 = 1 << 43;
/// Model APX_F without the optional conditional, NDD and NF subfeature.
pub const NO_NCI_NDD_NF: u64 = 1 << 44;
pub const ADX: u64 = 1 << 45;
pub const MOVBE: u64 = 1 << 46;
pub const MOVRS: u64 = 1 << 47;
pub const MOVDIRI: u64 = 1 << 48;
pub const MOVDIR64B: u64 = 1 << 49;
pub const ENQCMD: u64 = 1 << 50;
pub const INVPCID: u64 = 1 << 51;
pub const VMX: u64 = 1 << 52;
pub const CET_SS: u64 = 1 << 53;
pub const CMPCCXADD: u64 = 1 << 54;
/// Request rejection of known encoding violations instead of a diagnostic record.
/// This does not turn the decoder into a complete legality or privilege checker.
pub const STRICT_ENCODING: u64 = 1 << 55;
/// AMD memory aliases for 0F 0D /2 through /7, separate from Intel PREFETCHWT1.
pub const AMD_PREFETCH: u64 = 1 << 56;
/// CPUID.01H:EDX.CX8 enables CMPXCHG8B.
pub const CX8: u64 = 1 << 57;
pub const PREFETCHW: u64 = 1 << 58;
pub const PREFETCHWT1: u64 = 1 << 59;
pub const PREFETCHI: u64 = 1 << 60;
pub const CLDEMOTE: u64 = 1 << 61;
/// CPUID.01H:ECX.CX16 enables CMPXCHG16B in 64-bit mode.
pub const CX16: u64 = 1 << 62;
/// Honor AMD's 16-bit operand-size override for near transfers in long mode.
/// With REX.W, AMD FF /3 and /5 read 16:32 far pointers instead of Intel 16:64.
pub const AMD_BRANCHES: u64 = 1 << 63;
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
pub const HLE: u64 = 2;
/// AMD trailing bit manipulation, including immediate BEXTR.
pub const TBM: u64 = 4;
/// AMD Lightweight Profiling.
pub const LWP: u64 = 8;
/// Feature families are independent. Named modern CPUs do not inherit
/// retired or vendor-specific extensions from the generic profiles.
pub const D3NOW: u64 = 1 << 4;
pub const D3NOWEXT: u64 = 1 << 5;
pub const CYRIX_D3NOW: u64 = 1 << 6;
pub const PADLOCK_RNG: u64 = 1 << 7;
pub const PADLOCK_ACE: u64 = 1 << 8;
pub const PADLOCK_PHE: u64 = 1 << 9;
pub const PADLOCK_PMM: u64 = 1 << 10;
pub const PADLOCK_GMI: u64 = 1 << 11;
pub const PADLOCK_PMM2: u64 = 1 << 12;
pub const PADLOCK_PHE2: u64 = 1 << 13;
pub const PADLOCK_RNG2: u64 = 1 << 14;
pub const GMI_SM2: u64 = 1 << 15;
pub const PADLOCK_ACE2: u64 = 1 << 16;
/// AMD SSE4a, independent of SSE4.1.
pub const SSE4A: u64 = 1 << 17;
pub const RAO_INT: u64 = 1 << 18;
pub const KL: u64 = 1 << 19;
pub const AESKLE: u64 = 1 << 20;
pub const WIDE_KL: u64 = 1 << 21;
/// AMD alternate CR8 encoding using F0. Changes the meaning of LOCK.
pub const ALT_MOV_CR8: u64 = 1 << 22;
/// UD0 ends at 0F FF on these implementations. Others consume ModRM.
pub const SHORT_UD0: u64 = 1 << 23;
pub const AVX_VNNI: u64 = 1 << 24;
pub const AVX_VNNI_INT8: u64 = 1 << 25;
pub const AVX_VNNI_INT16: u64 = 1 << 26;
pub const AVX_NE_CONVERT: u64 = 1 << 27;
pub const AVX_IFMA: u64 = 1 << 28;
pub const SHA512: u64 = 1 << 29;
pub const SM4: u64 = 1 << 30;
pub const AMX_TILE: u64 = 1 << 31;
pub const AMX_INT8: u64 = 1 << 32;
pub const AMX_BF16: u64 = 1 << 33;
pub const AMX_FP16: u64 = 1 << 34;
pub const AMX_COMPLEX: u64 = 1 << 35;
/// Historical AMX-TF32, removed from Intel's June 2026 specification.
pub const AMX_TF32: u64 = 1 << 36;
/// Historical AMX-TRANSPOSE, removed from Intel's September 2025 specification.
pub const AMX_TRANSPOSE: u64 = 1 << 37;
pub const AMX_MOVRS: u64 = 1 << 38;
pub const AMX_FP8: u64 = 1 << 39;
pub const FXSR: u64 = 1 << 41;
pub const XSAVE: u64 = 1 << 42;
pub const XSAVEOPT: u64 = 1 << 43;
pub const XSAVEC: u64 = 1 << 44;
pub const XSAVES: u64 = 1 << 45;
pub const CLFSH: u64 = 1 << 46;
pub const CLFLUSHOPT: u64 = 1 << 47;
pub const CLWB: u64 = 1 << 48;
pub const FSGSBASE: u64 = 1 << 49;
pub const RDRAND: u64 = 1 << 50;
pub const RDSEED: u64 = 1 << 51;
pub const RDPID: u64 = 1 << 52;
pub const WAITPKG: u64 = 1 << 53;
pub const PTWRITE: u64 = 1 << 54;
pub const UINTR: u64 = 1 << 55;
pub const MSR: u64 = 1 << 56;
pub const RDPMC: u64 = 1 << 57;
pub const SEP: u64 = 1 << 58;
pub const SYSCALL: u64 = 1 << 59;
pub const SMX: u64 = 1 << 60;
pub const WBNOINVD: u64 = 1 << 61;
pub const SMM: u64 = 1 << 62;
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
/// Extended system features occupy Profile::extensions_hi.
pub const LKGS: u64 = 1;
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
/// Features selected by the generic profile in the third option word.
pub const DEFAULT_EXTENSIONS_HI: u64 = SYSTEM_EXTENSIONS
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
pub const EXTENSION_HI_MASK: u64 = DEFAULT_EXTENSIONS_HI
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
// All high-word bits are assigned. Restore the unknown-bit test if a bit is retired.
const _: () = assert!(EXTENSION_HI_MASK == u64::MAX);
/// Additional feature bits in Profile::extensions_2.
pub const ACE_2: u64 = 1;
pub const ACE_OP_FP16: u64 = 1 << 1;
pub const ACE_OP_FP32: u64 = 1 << 2;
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
pub const EXTENSION_2_MASK: u64 = DEFAULT_EXTENSIONS_2 | EARLY_16 | GENERATIONS;
pub const DEFAULT: Profile = Profile::new(Target::X86, 64)
    .with_options(ALL_FEATURES)
    .with_extensions(ALL_EXTENSIONS)
    .with_extensions_hi(DEFAULT_EXTENSIONS_HI)
    .with_extensions_2(DEFAULT_EXTENSIONS_2);

/// Instruction modifiers.
pub const NF: u64 = 1;
pub const NDD: u64 = 2;
pub const REX2: u64 = 4;
pub const EVEX: u64 = 8;
pub const LOCK: u64 = 16;
/// An explicit LOCK prefix appeared on a forbidden form or operand combination.
/// Set only by structural decoding. Preserve the bytes via replay.
pub const INVALID_LOCK: u64 = 1 << 63;
/// A recognized form has a reserved field, invalid addressing mode or
/// forbidden operand combination. The record supports inspection and replay.
pub const INVALID_ENCODING: u64 = 1 << 62;
pub const ADDR_OVERRIDE: u64 = 32;
/// A short branch uses the alternate IP width while keeping a one-byte delta.
pub const REL_IP_OVERRIDE: u64 = 64;
pub const SEGMENT_MASK: u64 = 0xff00;
/// Balanced push/pop hint, encoded in REX2.W or in EVEX.W for the paired forms.
pub const PPX: u64 = 1 << 24;
/// Zero upper bits of a register destination on SETcc and immediate IMUL.
pub const ZU: u64 = 1 << 25;
const APX_BITS: u64 = NF | NDD | REX2 | EVEX;

/// Validate the mode and the complete feature profile without reading an instruction.
pub fn check_profile(p: Profile) -> Result<()> {
    if p.target != Target::X86
        || !matches!(p.mode, 16 | 32 | 64)
        || p.extensions & !EXTENSION_MASK != 0
        || p.extensions_2 & !EXTENSION_2_MASK != 0
        || p.extensions_2 & EARLY_16 != 0 && p.mode != 16
        || p.extensions_hi & KNC != 0 && p.mode != 64
        || p.extensions_hi & (cyrix::EXTENSIONS | P5_REP) != 0 && p.mode == 64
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
    pub const AL: Self = Self(1);
    pub const CL: Self = Self(2);
    pub const DL: Self = Self(3);
    pub const BL: Self = Self(4);
    pub const SPL: Self = Self(5);
    pub const BPL: Self = Self(6);
    pub const SIL: Self = Self(7);
    pub const DIL: Self = Self(8);
    pub const AH: Self = Self(129);
    pub const CH: Self = Self(130);
    pub const DH: Self = Self(131);
    pub const BH: Self = Self(132);
    pub const AX: Self = Self(33);
    pub const CX: Self = Self(34);
    pub const DX: Self = Self(35);
    pub const BX: Self = Self(36);
    pub const SP: Self = Self(37);
    pub const BP: Self = Self(38);
    pub const SI: Self = Self(39);
    pub const DI: Self = Self(40);
    pub const EAX: Self = Self(65);
    pub const ECX: Self = Self(66);
    pub const EDX: Self = Self(67);
    pub const EBX: Self = Self(68);
    pub const ESP: Self = Self(69);
    pub const EBP: Self = Self(70);
    pub const ESI: Self = Self(71);
    pub const EDI: Self = Self(72);
    pub const RAX: Self = Self(97);
    pub const RCX: Self = Self(98);
    pub const RDX: Self = Self(99);
    pub const RBX: Self = Self(100);
    pub const RSP: Self = Self(101);
    pub const RBP: Self = Self(102);
    pub const RSI: Self = Self(103);
    pub const RDI: Self = Self(104);
    /// x87 stack top. The other stack entries are relative to TOP.
    pub const ST0: Self = Self(237);
    pub const fn st(index: u8) -> Result<Self> {
        if index >= 8 {
            Err(Error::Operand)
        } else {
            Ok(Self(Self::ST0.0 + index as u16))
        }
    }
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
    pub const fn xmm(index: u8) -> Result<Self> {
        if index >= 32 {
            Err(Error::Operand)
        } else {
            Ok(Self(133 + index as u16 + if index >= 16 { 16 } else { 0 }))
        }
    }
    pub const fn ymm(index: u8) -> Result<Self> {
        if index >= 32 {
            Err(Error::Operand)
        } else {
            Ok(Self(149 + index as u16 + if index >= 16 { 16 } else { 0 }))
        }
    }
    pub const fn zmm(index: u8) -> Result<Self> {
        if index >= 32 {
            Err(Error::Operand)
        } else {
            Ok(Self(197 + index as u16))
        }
    }
    /// Explicit mask operands include k0. The optional writemask uses k1–k7.
    pub const fn opmask(index: u8) -> Result<Self> {
        if index >= 8 {
            Err(Error::Operand)
        } else {
            Ok(Self(229 + index as u16))
        }
    }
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
    pub const fn is_tmm(self) -> bool {
        self.0 >= 261 && self.0 <= 268
    }
    /// ACE v1's 1024-bit block scale register.
    pub const BSR0: Self = Self(389);
    pub const fn from_id(id: u16) -> Result<Self> {
        if id > 0 && id <= Self::BSR0.0 {
            Ok(Self(id))
        } else {
            Err(Error::Operand)
        }
    }
    pub const fn id(self) -> u16 {
        self.0
    }
    pub const fn operand(self) -> Operand<'static> {
        Operand::Reg(self.0)
    }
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
        } else if self.high_byte() {
            (self.0 - 129) as u8
        } else {
            ((self.0 - 1) % 32) as u8
        }
    }
    pub const fn high_byte(self) -> bool {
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
        } else if self.high_byte() {
            8
        } else {
            8 << ((self.0 - 1) / 32)
        }
    }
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

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Condition {
    O,
    No,
    B,
    Ae,
    E,
    Ne,
    Be,
    A,
    S,
    Ns,
    P,
    Np,
    L,
    Ge,
    Le,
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
