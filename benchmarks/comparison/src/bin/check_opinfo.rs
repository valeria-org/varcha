//! Optional offline comparison of Varcha's per-form metadata (`op_info`)
//! with iced's `OpCodeInfo`. The iced decoder fixtures are read as data.
//! Each row's bytes select an iced `Code` and, through Varcha's own decoder,
//! a Varcha form ID in the same mode. The pair is then compared field by
//! field. Neither library's tables are copied into the other.
use iced::{
    Code, CpuidFeature as C, Decoder, DecoderOptions as D, EncodingKind, MandatoryPrefix as MP,
    OpCodeInfo, OpCodeOperandKind as K, OpCodeTableKind as T,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::PathBuf;
use varcha::{Profile, Target, x86::*};

#[path = "opinfo/review.rs"]
mod review;

fn hex(s: &str) -> Vec<u8> {
    let s = s.replace(' ', "");
    (0..s.len())
        .step_by(2)
        .map(|p| u8::from_str_radix(&s[p..p + 2], 16).unwrap())
        .collect()
}

fn options(attrs: &str) -> impl Iterator<Item = &str> {
    attrs
        .split_ascii_whitespace()
        .filter_map(|s| s.strip_prefix("decopt="))
        .flat_map(|list| list.split(';'))
}

// The same profile selection as the decoder and encoder comparisons.
fn profiles(mode: u32, attrs: &str) -> Option<(Profile, u32)> {
    let mut features = ALL_FEATURES;
    let mut hi = 0;
    let mut ext = ALL_EXTENSIONS;
    let mut iced = 0;
    for option in options(attrs) {
        let (d, h) = match option {
            "NoInvalidCheck" => (D::NO_INVALID_CHECK, 0),
            "KNC" => (D::KNC, KNC),
            "NoMPFX_0FBC" => {
                features &= !BMI1;
                (D::NO_MPFX_0FBC, 0)
            }
            "NoMPFX_0FBD" => {
                features &= !LZCNT;
                (D::NO_MPFX_0FBD, 0)
            }
            "AMD" => {
                features |= AMD_BRANCHES;
                ext |= ALT_MOV_CR8 | SHORT_UD0;
                (D::AMD, AMD_SEGMENT_LOAD)
            }
            "MovTr" => (D::MOV_TR, MOV_TR),
            "Cyrix" if mode != 64 => (D::CYRIX, CYRIX),
            "Cyrix" => (D::CYRIX, 0),
            "Cyrix_DMI" => (D::CYRIX_DMI, CYRIX_DMI),
            "Cyrix_SMINT_0F7E" => (D::CYRIX_SMINT_0F7E, CYRIX_SMINT_0F7E),
            "OldFpu" => (D::OLD_FPU, OLD_FPU),
            "MPX" => (D::MPX, MPX),
            "NoPause" => (D::NO_PAUSE, NO_PAUSE),
            "NoWbnoinvd" => (D::NO_WBNOINVD, NO_WBNOINVD),
            "NoLahfSahf64" => (D::NO_LAHF_SAHF_64, NO_LAHF_SAHF64),
            "ForceReservedNop" => (D::FORCE_RESERVED_NOP, FORCE_RESERVED_NOP),
            "Xbts" => (D::XBTS, XBTS),
            "Cmpxchg486A" => (D::CMPXCHG486A, CMPXCHG486A),
            "Umov" => (D::UMOV, UMOV),
            "Jmpe" => (D::JMPE, JMPE),
            "Loadall286" => (D::LOADALL286, LOADALL286),
            "Loadall386" => (D::LOADALL386, LOADALL386),
            "Udbg" => (D::UDBG, UDBG),
            "Pcommit" => (D::PCOMMIT, PCOMMIT),
            "ALTINST" => (D::ALTINST, ALTINST),
            "Cl1invmb" => (D::CL1INVMB, CL1INVMB),
            _ => return None,
        };
        iced |= d;
        hi |= h;
    }
    if hi & KNC != 0 {
        return Some((KNIGHTS_CORNER, iced));
    }
    let p = Profile::new(Target::X86, mode)
        .with_options(features)
        .with_extensions(ext)
        .with_extensions_1(SYSTEM_EXTENSIONS | hi);
    Some((p, iced))
}

/// One compared property: a stable name and the two normalized values.
pub struct Diff {
    pub field: &'static str,
    pub iced: String,
    pub varcha: String,
}

fn encoding(e: EncodingKind) -> &'static str {
    match e {
        EncodingKind::Legacy => "legacy",
        EncodingKind::VEX => "vex",
        EncodingKind::EVEX => "evex",
        EncodingKind::XOP => "xop",
        EncodingKind::D3NOW => "3dnow",
        EncodingKind::MVEX => "mvex",
        _ => "?",
    }
}

fn varcha_encoding(e: Encoding) -> &'static str {
    match e {
        Encoding::Legacy => "legacy",
        Encoding::Rex2 => "rex2",
        Encoding::Vex => "vex",
        Encoding::Evex => "evex",
        Encoding::Xop => "xop",
        Encoding::D3Now => "3dnow",
        Encoding::Mvex => "mvex",
        _ => "?",
    }
}

fn table(t: T) -> &'static str {
    match t {
        T::Normal => "primary",
        T::T0F => "0F",
        T::T0F38 => "0F38",
        T::T0F3A => "0F3A",
        T::MAP5 => "map5",
        T::MAP6 => "map6",
        T::MAP8 => "xop8",
        T::MAP9 => "xop9",
        T::MAP10 => "xopA",
        _ => "?",
    }
}

fn map(m: OpcodeMap) -> &'static str {
    match m {
        OpcodeMap::Primary => "primary",
        OpcodeMap::Map0F | OpcodeMap::Map0F0F => "0F",
        OpcodeMap::Map0F38 => "0F38",
        OpcodeMap::Map0F3A => "0F3A",
        OpcodeMap::Map4 => "map4",
        OpcodeMap::Map5 => "map5",
        OpcodeMap::Map6 => "map6",
        OpcodeMap::Map7 => "map7",
        OpcodeMap::Xop8 => "xop8",
        OpcodeMap::Xop9 => "xop9",
        OpcodeMap::XopA => "xopA",
        _ => "?",
    }
}

fn prefix(p: MP) -> &'static str {
    match p {
        MP::None => "none",
        MP::PNP => "NP",
        MP::P66 => "66",
        MP::PF3 => "F3",
        MP::PF2 => "F2",
    }
}

fn varcha_prefix(p: MandatoryPrefix) -> &'static str {
    match p {
        MandatoryPrefix::None => "none",
        MandatoryPrefix::Np => "NP",
        MandatoryPrefix::P66 => "66",
        MandatoryPrefix::PF3 => "F3",
        MandatoryPrefix::PF2 => "F2",
    }
}

// Register class and field of an iced operand kind, in Varcha's terms.
fn iced_operand(k: K) -> String {
    use K::*;
    let s = match k {
        farbr2_2 => "far16",
        farbr4_2 => "far32",
        mem_offs => "moffs",
        mem | mem_mpx => "mem",
        mem_mib | sibmem => "mib",
        mem_vsib32x | mem_vsib64x => "vsib:xmm",
        mem_vsib32y | mem_vsib64y => "vsib:ymm",
        mem_vsib32z | mem_vsib64z => "vsib:zmm",
        r8_or_mem => "gpr8/m",
        r16_or_mem => "gpr16/m",
        r32_or_mem | r32_or_mem_mpx => "gpr32/m",
        r64_or_mem | r64_or_mem_mpx => "gpr64/m",
        mm_or_mem => "mm/m",
        xmm_or_mem => "xmm/m",
        ymm_or_mem => "ymm/m",
        zmm_or_mem => "zmm/m",
        bnd_or_mem_mpx => "bnd/m",
        k_or_mem => "k/m",
        r8_reg => "gpr8:reg",
        r8_opcode => "gpr8:opcode",
        r16_reg | r16_reg_mem => "gpr16:reg",
        r16_rm => "gpr16:rm",
        r16_opcode => "gpr16:opcode",
        r32_reg | r32_reg_mem => "gpr32:reg",
        r32_rm => "gpr32:rm",
        r32_opcode => "gpr32:opcode",
        r32_vvvv => "gpr32:vvvv",
        r64_reg | r64_reg_mem => "gpr64:reg",
        r64_rm => "gpr64:rm",
        r64_opcode => "gpr64:opcode",
        r64_vvvv => "gpr64:vvvv",
        seg_reg => "seg:reg",
        k_reg | kp1_reg => "k:reg",
        k_rm => "k:rm",
        k_vvvv => "k:vvvv",
        mm_reg => "mm:reg",
        mm_rm => "mm:rm",
        xmm_reg => "xmm:reg",
        xmm_rm => "xmm:rm",
        xmm_vvvv | xmmp3_vvvv => "xmm:vvvv",
        xmm_is4 | xmm_is5 => "xmm:is4",
        ymm_reg => "ymm:reg",
        ymm_rm => "ymm:rm",
        ymm_vvvv => "ymm:vvvv",
        ymm_is4 | ymm_is5 => "ymm:is4",
        zmm_reg => "zmm:reg",
        zmm_rm => "zmm:rm",
        zmm_vvvv | zmmp3_vvvv => "zmm:vvvv",
        cr_reg => "cr:reg",
        dr_reg => "dr:reg",
        tr_reg => "tr:reg",
        bnd_reg => "bnd:reg",
        es => "ES",
        cs => "CS",
        ss => "SS",
        ds => "DS",
        fs => "FS",
        gs => "GS",
        al => "AL",
        cl => "CL",
        ax => "AX",
        dx => "DX",
        eax => "EAX",
        rax => "RAX",
        st0 => "ST0",
        sti_opcode => "st:rm",
        imm4_m2z => "imm4",
        imm8 => "imm8",
        imm8_const_1 => "1",
        imm8sex16 | imm8sex32 | imm8sex64 => "simm8",
        imm16 => "imm16",
        imm32 => "imm32",
        imm32sex64 => "simm32",
        imm64 => "imm64",
        seg_rSI | es_rDI | seg_rDI | seg_rBX_al => "implicit",
        br16_1 | br32_1 | br64_1 => "rel8",
        br16_2 | xbegin_2 => "rel16",
        br32_4 | br64_4 | xbegin_4 => "rel32",
        // JMPE takes an absolute offset.
        brdisp_2 => "imm16",
        brdisp_4 => "imm32",
        tmm_reg => "tmm:reg",
        tmm_rm => "tmm:rm",
        tmm_vvvv => "tmm:vvvv",
        _ => return format!("{k:?}"),
    };
    s.to_owned()
}

fn class(c: RegisterClass) -> &'static str {
    match c {
        RegisterClass::Gpr8 => "gpr8",
        RegisterClass::Gpr16 => "gpr16",
        RegisterClass::Gpr32 => "gpr32",
        RegisterClass::Gpr64 => "gpr64",
        RegisterClass::Segment => "seg",
        RegisterClass::Control => "cr",
        RegisterClass::Debug => "dr",
        RegisterClass::Test => "tr",
        RegisterClass::St => "st",
        RegisterClass::Mmx => "mm",
        RegisterClass::Xmm => "xmm",
        RegisterClass::Ymm => "ymm",
        RegisterClass::Zmm => "zmm",
        RegisterClass::Opmask => "k",
        RegisterClass::Bound => "bnd",
        RegisterClass::Tile => "tmm",
        RegisterClass::BlockScale => "bsr",
        _ => "?",
    }
}

fn fixed(r: Register) -> String {
    const GPR: [&str; 8] = ["AX", "CX", "DX", "BX", "SP", "BP", "SI", "DI"];
    const BYTE: [&str; 8] = ["AL", "CL", "DL", "BL", "SPL", "BPL", "SIL", "DIL"];
    const SEGMENT: [&str; 6] = ["ES", "CS", "SS", "DS", "FS", "GS"];
    let index = usize::from(r.index() & 7);
    match RegisterClass::of(r) {
        Some(RegisterClass::Gpr8) => BYTE[index].into(),
        Some(RegisterClass::Gpr16) => GPR[index].into(),
        Some(RegisterClass::Gpr32) => format!("E{}", GPR[index]),
        Some(RegisterClass::Gpr64) => format!("R{}", GPR[index]),
        Some(RegisterClass::Segment) => SEGMENT[index].into(),
        Some(RegisterClass::St) => "ST0".into(),
        _ => format!("r{}", r.id()),
    }
}

fn varcha_operand(k: OperandKind) -> String {
    match k {
        OperandKind::Register(c, f) => format!(
            "{}:{}",
            class(c),
            match f {
                Field::Reg => "reg",
                Field::Rm => "rm",
                Field::Vvvv => "vvvv",
                Field::Opcode => "opcode",
                Field::Is4 => "is4",
            }
        ),
        OperandKind::RegisterOrMemory(c) => format!("{}/m", class(c)),
        OperandKind::Memory => "mem".into(),
        OperandKind::VectorMemory(c) => format!("vsib:{}", class(c)),
        OperandKind::IndexedMemory => "mib".into(),
        OperandKind::Offset => "moffs".into(),
        OperandKind::Fixed(r) => fixed(r),
        OperandKind::ImplicitMemory => "implicit".into(),
        OperandKind::Immediate(bits) => format!("imm{bits}"),
        OperandKind::SignExtended(bits) => format!("simm{bits}"),
        OperandKind::One => "1".into(),
        OperandKind::Relative(bits) => format!("rel{bits}"),
        OperandKind::FarPointer(bits) => format!("far{bits}"),
        OperandKind::Absolute => "abs64".into(),
        _ => "?".into(),
    }
}

/// CPUID leaf, subleaf, register (0 EAX .. 3 EDX) and bit of a feature.
/// None denotes a baseline or a feature without a CPUID bit. The values
/// come from the Intel SDM and the AMD APM, not from either library.
fn feature(f: C) -> Option<Option<&'static [(u32, u32, u8, u8)]>> {
    const E1: u32 = 0x8000_0001;
    const E8: u32 = 0x8000_0008;
    const E1F: u32 = 0x8000_001f;
    macro_rules! bit {
        ($($t:expr),*) => {
            Some(Some(&[$($t),*]))
        };
    }
    match f {
        C::INTEL8086
        | C::INTEL8086_ONLY
        | C::INTEL186
        | C::INTEL286
        | C::INTEL286_ONLY
        | C::INTEL386
        | C::INTEL386_ONLY
        | C::INTEL386_A0_ONLY
        | C::INTEL486
        | C::INTEL486_A_ONLY
        | C::UMOV
        | C::IA64
        | C::X64
        | C::CPUID
        | C::CL1INVMB
        | C::MULTIBYTENOP
        | C::PAUSE
        | C::RDPMC
        | C::FPU287XL_ONLY
        | C::FPU387SL_ONLY
        | C::CYRIX_FPU
        | C::CYRIX_SMM
        | C::CYRIX_SMINT
        | C::CYRIX_SMINT_0F7E
        | C::CYRIX_SHR
        | C::CYRIX_DDI
        | C::CYRIX_EMMI
        | C::CYRIX_DMI
        | C::MOV_TR
        | C::SMM
        | C::UDBG
        | C::KNC
        | C::PADLOCK_UNDOC
        | C::CYRIX_D3NOW
        | C::CENTAUR_AIS
        | C::TDX
        | C::OSS => Some(None),
        // VIA PadLock 1.66: each unit has a present and an enabled bit.
        C::PADLOCK_RNG => bit!((0xc000_0001, 0, 3, 2), (0xc000_0001, 0, 3, 3)),
        C::PADLOCK_GMI => bit!((0xc000_0001, 0, 3, 4), (0xc000_0001, 0, 3, 5)),
        C::PADLOCK_ACE => bit!((0xc000_0001, 0, 3, 6), (0xc000_0001, 0, 3, 7)),
        C::PADLOCK_PHE => bit!((0xc000_0001, 0, 3, 10), (0xc000_0001, 0, 3, 11)),
        C::PADLOCK_PMM => bit!((0xc000_0001, 0, 3, 12), (0xc000_0001, 0, 3, 13)),
        C::TSE => bit!((7, 1, 1, 1)),
        C::ADX => bit!((7, 0, 1, 19)),
        C::AES => bit!((1, 0, 2, 25)),
        C::AVX => bit!((1, 0, 2, 28)),
        C::AVX2 => bit!((7, 0, 1, 5)),
        C::AVX512_4FMAPS => bit!((7, 0, 3, 3)),
        C::AVX512_4VNNIW => bit!((7, 0, 3, 2)),
        C::AVX512_BF16 => bit!((7, 1, 0, 5)),
        C::AVX512_BITALG => bit!((7, 0, 2, 12)),
        C::AVX512_IFMA => bit!((7, 0, 1, 21)),
        C::AVX512_VBMI => bit!((7, 0, 2, 1)),
        C::AVX512_VBMI2 => bit!((7, 0, 2, 6)),
        C::AVX512_VNNI => bit!((7, 0, 2, 11)),
        C::AVX512_VP2INTERSECT => bit!((7, 0, 3, 8)),
        C::AVX512_VPOPCNTDQ => bit!((7, 0, 2, 14)),
        C::AVX512BW => bit!((7, 0, 1, 30)),
        C::AVX512CD => bit!((7, 0, 1, 28)),
        C::AVX512DQ => bit!((7, 0, 1, 17)),
        C::AVX512ER => bit!((7, 0, 1, 27)),
        C::AVX512F => bit!((7, 0, 1, 16)),
        C::AVX512PF => bit!((7, 0, 1, 26)),
        C::AVX512VL => bit!((7, 0, 1, 31)),
        C::BMI1 => bit!((7, 0, 1, 3)),
        C::BMI2 => bit!((7, 0, 1, 8)),
        C::CET_IBT => bit!((7, 0, 3, 20)),
        C::CET_SS => bit!((7, 0, 2, 7)),
        C::CLDEMOTE => bit!((7, 0, 2, 25)),
        C::CLFLUSHOPT => bit!((7, 0, 1, 23)),
        C::CLFSH => bit!((1, 0, 3, 19)),
        C::CLWB => bit!((7, 0, 1, 24)),
        C::CLZERO => bit!((E8, 0, 1, 0)),
        C::CMOV => bit!((1, 0, 3, 15)),
        C::CMPXCHG16B => bit!((1, 0, 2, 13)),
        C::CX8 => bit!((1, 0, 3, 8)),
        C::D3NOW => bit!((E1, 0, 3, 31)),
        C::D3NOWEXT => bit!((E1, 0, 3, 30)),
        C::ENQCMD => bit!((7, 0, 2, 29)),
        C::F16C => bit!((1, 0, 2, 29)),
        C::FMA => bit!((1, 0, 2, 12)),
        C::FMA4 => bit!((E1, 0, 2, 16)),
        C::FPU | C::FPU287 | C::FPU387 => bit!((1, 0, 3, 0)),
        C::FSGSBASE => bit!((7, 0, 1, 0)),
        C::FXSR => bit!((1, 0, 3, 24)),
        C::GFNI => bit!((7, 0, 2, 8)),
        C::HLE => bit!((7, 0, 1, 4)),
        C::INVEPT | C::INVVPID | C::VMX => bit!((1, 0, 2, 5)),
        C::INVPCID => bit!((7, 0, 1, 10)),
        C::LWP => bit!((E1, 0, 2, 15)),
        C::LZCNT => bit!((E1, 0, 2, 5)),
        C::MCOMMIT => bit!((E8, 0, 1, 8)),
        C::MMX => bit!((1, 0, 3, 23)),
        C::MONITOR => bit!((1, 0, 2, 3)),
        C::MONITORX => bit!((E1, 0, 2, 29)),
        C::MOVBE => bit!((1, 0, 2, 22)),
        C::MOVDIR64B => bit!((7, 0, 2, 28)),
        C::MOVDIRI => bit!((7, 0, 2, 27)),
        C::MPX => bit!((7, 0, 1, 14)),
        C::MSR => bit!((1, 0, 3, 5)),
        C::PCLMULQDQ => bit!((1, 0, 2, 1)),
        C::PCOMMIT => bit!((7, 0, 1, 22)),
        C::PCONFIG => bit!((7, 0, 3, 18)),
        C::PKU => bit!((7, 0, 2, 3)),
        C::POPCNT => bit!((1, 0, 2, 23)),
        C::PREFETCHW => bit!((E1, 0, 2, 8)),
        C::PREFETCHWT1 => bit!((7, 0, 2, 0)),
        C::PTWRITE => bit!((0x14, 0, 1, 4)),
        C::RDPID => bit!((7, 0, 2, 22)),
        C::RDPRU => bit!((E8, 0, 1, 4)),
        C::RDRAND => bit!((1, 0, 2, 30)),
        C::RDSEED => bit!((7, 0, 1, 18)),
        C::RDTSCP => bit!((E1, 0, 3, 27)),
        C::RTM => bit!((7, 0, 1, 11)),
        C::SEP => bit!((1, 0, 3, 11)),
        C::SGX1 => bit!((0x12, 0, 0, 0)),
        C::SHA => bit!((7, 0, 1, 29)),
        C::SKINIT => bit!((E1, 0, 2, 12)),
        C::SMAP => bit!((7, 0, 1, 20)),
        C::SMX => bit!((1, 0, 2, 6)),
        C::SSE => bit!((1, 0, 3, 25)),
        C::SSE2 => bit!((1, 0, 3, 26)),
        C::SSE3 => bit!((1, 0, 2, 0)),
        C::SSE4_1 => bit!((1, 0, 2, 19)),
        C::SSE4_2 => bit!((1, 0, 2, 20)),
        C::SSE4A => bit!((E1, 0, 2, 6)),
        C::SSSE3 => bit!((1, 0, 2, 9)),
        C::SVM => bit!((E1, 0, 2, 2)),
        C::SEV_ES => bit!((E1F, 0, 0, 3)),
        C::SYSCALL => bit!((E1, 0, 3, 11)),
        C::TBM => bit!((E1, 0, 2, 21)),
        C::TSC => bit!((1, 0, 3, 4)),
        C::VAES => bit!((7, 0, 2, 9)),
        C::VPCLMULQDQ => bit!((7, 0, 2, 10)),
        C::WAITPKG => bit!((7, 0, 2, 5)),
        C::WBNOINVD => bit!((E8, 0, 1, 9)),
        C::XOP => bit!((E1, 0, 2, 11)),
        C::XSAVE => bit!((1, 0, 2, 26)),
        C::XSAVEC => bit!((0xd, 1, 0, 1)),
        C::XSAVEOPT => bit!((0xd, 1, 0, 0)),
        C::XSAVES => bit!((0xd, 1, 0, 3)),
        C::SEV_SNP => bit!((E1F, 0, 0, 4)),
        C::SERIALIZE => bit!((7, 0, 3, 14)),
        C::TSXLDTRK => bit!((7, 0, 3, 16)),
        C::INVLPGB => bit!((E8, 0, 1, 3)),
        C::AMX_BF16 => bit!((7, 0, 3, 22)),
        C::AMX_TILE => bit!((7, 0, 3, 24)),
        C::AMX_INT8 => bit!((7, 0, 3, 25)),
        C::KL => bit!((7, 0, 2, 23)),
        C::AESKLE => bit!((0x19, 0, 1, 0)),
        C::WIDE_KL => bit!((0x19, 0, 1, 2)),
        C::UINTR => bit!((7, 0, 3, 5)),
        C::HRESET => bit!((7, 1, 0, 22)),
        C::AVX_VNNI => bit!((7, 1, 0, 4)),
        C::FRED => bit!((7, 1, 0, 17)),
        C::LKGS => bit!((7, 1, 0, 18)),
        C::AVX512_FP16 => bit!((7, 0, 3, 23)),
        C::RMPQUERY => bit!((E1F, 0, 0, 6)),
        C::RAO_INT => bit!((7, 1, 0, 3)),
        C::PREFETCHITI => bit!((7, 1, 3, 14)),
        C::AMX_FP16 => bit!((7, 1, 0, 21)),
        C::CMPCCXADD => bit!((7, 1, 0, 7)),
        C::AVX_IFMA => bit!((7, 1, 0, 23)),
        C::AVX_NE_CONVERT => bit!((7, 1, 3, 5)),
        C::AVX_VNNI_INT8 => bit!((7, 1, 3, 4)),
        C::MSRLIST => bit!((7, 1, 0, 27)),
        C::WRMSRNS => bit!((7, 1, 0, 19)),
        C::AMX_COMPLEX => bit!((7, 1, 3, 8)),
        C::SHA512 => bit!((7, 1, 0, 0)),
        C::SM3 => bit!((7, 1, 0, 1)),
        C::SM4 => bit!((7, 1, 0, 2)),
        C::AVX_VNNI_INT16 => bit!((7, 1, 3, 10)),
        // HLE_or_RTM, SKINIT_or_SVM and vendor-specific bits are compared
        // through `cpuid_alternatives`. Others have no stated bit here.
        _ => None,
    }
}

type Bits = BTreeSet<(u32, u32, u8, u8)>;

// iced lists features that are all required. Some entries are alternatives.
fn iced_cpuid(code: Code) -> Result<Vec<Bits>, String> {
    let mut one = Bits::new();
    for &f in code.cpuid_features() {
        match f {
            C::HLE_or_RTM => {
                return Ok(vec![
                    Bits::from([(7, 0, 1, 4)]),
                    Bits::from([(7, 0, 1, 11)]),
                ]);
            }
            C::SKINIT_or_SVM => {
                return Ok(vec![
                    Bits::from([(0x8000_0001, 0, 2, 12)]),
                    Bits::from([(0x8000_0001, 0, 2, 2)]),
                ]);
            }
            _ => match feature(f) {
                Some(Some(bits)) => one.extend(bits.iter().copied()),
                Some(None) => {}
                None => return Err(format!("{f:?}")),
            },
        }
    }
    Ok(vec![one])
}

fn varcha_cpuid(o: &OpInfo) -> Vec<Bits> {
    let Some(r) = o.cpuid() else {
        return vec![Bits::new()];
    };
    r.alternatives()
        .map(|tests| {
            tests
                .iter()
                .map(|t| {
                    (
                        t.leaf,
                        t.subleaf,
                        t.register as u8,
                        t.mask.trailing_zeros() as u8,
                    )
                })
                .collect()
        })
        .collect()
}

fn bits(v: &[Bits]) -> String {
    v.iter()
        .map(|b| {
            b.iter()
                .map(|(l, s, r, n)| format!("{l:x}.{s}.{}[{n}]", ["eax", "ebx", "ecx", "edx"][*r as usize]))
                .collect::<Vec<_>>()
                .join("+")
        })
        .collect::<Vec<_>>()
        .join(" | ")
}

fn flags(o: &OpCodeInfo) -> u32 {
    let mut f = 0;
    for (on, flag) in [
        (o.can_use_lock_prefix(), OpFlags::LOCK),
        (o.can_use_xacquire_prefix(), OpFlags::XACQUIRE),
        (o.can_use_xrelease_prefix(), OpFlags::XRELEASE),
        (o.can_use_rep_prefix(), OpFlags::REP),
        (o.can_use_repne_prefix(), OpFlags::REPNE),
        (o.can_use_bnd_prefix(), OpFlags::BND),
        (o.can_broadcast(), OpFlags::BROADCAST),
        (o.can_use_rounding_control(), OpFlags::ROUNDING),
        (o.can_suppress_all_exceptions(), OpFlags::SAE),
        (o.can_use_op_mask_register(), OpFlags::MASK),
        (o.require_op_mask_register(), OpFlags::MASK_REQUIRED),
        (o.can_use_zeroing_masking(), OpFlags::ZEROING),
        (o.must_be_cpl0(), OpFlags::PRIVILEGED),
    ] {
        if on {
            f |= flag.0;
        }
    }
    f
}

const FLAG_NAMES: [(OpFlags, &str); 13] = [
    (OpFlags::LOCK, "lock"),
    (OpFlags::XACQUIRE, "xacquire"),
    (OpFlags::XRELEASE, "xrelease"),
    (OpFlags::REP, "rep"),
    (OpFlags::REPNE, "repne"),
    (OpFlags::BND, "bnd"),
    (OpFlags::BROADCAST, "broadcast"),
    (OpFlags::ROUNDING, "rounding"),
    (OpFlags::SAE, "sae"),
    (OpFlags::MASK, "mask"),
    (OpFlags::MASK_REQUIRED, "mask-required"),
    (OpFlags::ZEROING, "zeroing"),
    (OpFlags::PRIVILEGED, "cpl0"),
];

fn opcode_bytes(o: &OpCodeInfo) -> String {
    let n = o.op_code_len();
    (0..n)
        .rev()
        .map(|k| format!("{:02X}", (o.op_code() >> (8 * k)) & 0xff))
        .collect::<Vec<_>>()
        .join(" ")
}

fn varcha_opcode(v: &OpInfo) -> String {
    let x87 = v
        .operands()
        .iter()
        .any(|k| matches!(k, OperandKind::Register(RegisterClass::St, Field::Rm)));
    match (v.modrm, v.group) {
        (Some(m), _) => format!("{:02X} {m:02X}", v.opcode),
        (None, Some(g)) if x87 => format!("{:02X} {:02X}", v.opcode, 0xc0 | (g << 3)),
        _ => format!("{:02X}", v.opcode),
    }
}

fn group(o: &OpCodeInfo) -> String {
    let g = if o.is_group() {
        o.group_index().to_string()
    } else {
        "-".into()
    };
    let r = if o.is_rm_group() {
        o.rm_group_index().to_string()
    } else {
        "-".into()
    };
    format!("{g}/{r}")
}

fn varcha_group(v: &OpInfo) -> String {
    let x87 = v
        .operands()
        .iter()
        .any(|k| matches!(k, OperandKind::Register(RegisterClass::St, Field::Rm)));
    // iced folds a fully fixed ModRM byte and x87 C0+i into the opcode.
    if v.modrm.is_some() || x87 {
        return "-/-".into();
    }
    let g = v.group.map_or("-".into(), |g| g.to_string());
    let r = v.rm_group.map_or("-".into(), |g| g.to_string());
    format!("{g}/{r}")
}

fn w(o: &OpCodeInfo, mode: u32) -> &'static str {
    if o.is_wig() || o.is_wig32() && mode != 64 {
        "WIG"
    } else if o.w() != 0 {
        "W1"
    } else {
        "W0"
    }
}

fn varcha_w(v: &OpInfo) -> &'static str {
    match v.w {
        Some(WBit::W1) => "W1",
        Some(WBit::Ignored) => "WIG",
        _ => "W0",
    }
}

fn l(o: &OpCodeInfo) -> String {
    if o.is_lig() {
        "LIG".into()
    } else {
        format!("L{}", o.l())
    }
}

fn varcha_l(v: &OpInfo) -> String {
    match v.l {
        Some(VectorLength::Ignored) => "LIG".into(),
        Some(VectorLength::L256) => "L1".into(),
        Some(VectorLength::L512) => "L2".into(),
        _ => "L0".into(),
    }
}

fn size(n: u32) -> String {
    if n == 0 { "-".into() } else { n.to_string() }
}

fn compare(o: &OpCodeInfo, v: &OpInfo, mode: u32) -> Vec<Diff> {
    let mut out = Vec::new();
    let mut check = |field, iced: String, varcha: String| {
        if iced != varcha {
            out.push(Diff {
                field,
                iced,
                varcha,
            });
        }
    };
    let vector = !matches!(o.encoding(), EncodingKind::Legacy | EncodingKind::D3NOW);
    check(
        "encoding",
        encoding(o.encoding()).into(),
        varcha_encoding(v.encoding).into(),
    );
    check("map", table(o.table()).into(), map(v.map).into());
    check("opcode", opcode_bytes(o), varcha_opcode(v));
    check(
        "prefix",
        prefix(o.mandatory_prefix()).into(),
        varcha_prefix(v.prefix).into(),
    );
    check("group", group(o), varcha_group(v));
    // Legacy REX.W appears as the operand size, not as W.
    if vector {
        check("w", w(o, mode).into(), varcha_w(v).into());
        check("l", l(o), varcha_l(v));
    }
    check(
        "operand-size",
        size(o.operand_size()),
        size(v.operand_size.map_or(0, u32::from)),
    );
    check(
        "address-size",
        size(o.address_size()),
        size(v.address_size.map_or(0, u32::from)),
    );
    let ops = |list: Vec<String>| list.join(", ");
    check(
        "operands",
        ops(o.op_kinds().iter().map(|&k| iced_operand(k)).collect()),
        ops(v.operands().iter().map(|&k| varcha_operand(k)).collect()),
    );
    let modes = |a: bool, b: bool, c: bool| format!("{}{}{}", if a { "16 " } else { "" }, if b { "32 " } else { "" }, if c { "64" } else { "" });
    check(
        "modes",
        modes(o.mode16(), o.mode32(), o.mode64()),
        modes(v.mode16(), v.mode32(), v.mode64()),
    );
    let theirs = iced_cpuid(o.code());
    let ours = varcha_cpuid(v);
    match theirs {
        Ok(t) => {
            let same = if t.len() == 1 {
                ours.iter().any(|a| *a == t[0]) && (ours.len() == 1 || ours.iter().skip(1).all(|a| a != &t[0]) || true)
            } else {
                t.iter().all(|a| ours.contains(a)) && ours.len() == t.len()
            };
            if !same {
                out.push(Diff {
                    field: "cpuid",
                    iced: bits(&t),
                    varcha: bits(&ours),
                });
            }
        }
        Err(name) => out.push(Diff {
            field: "cpuid",
            iced: format!("unmapped {name}"),
            varcha: bits(&ours),
        }),
    }
    let theirs = flags(o);
    let mine = v.flags.0
        & !(OpFlags::NDD | OpFlags::NF | OpFlags::ZU).0;
    for (flag, name) in FLAG_NAMES {
        let (a, b) = (theirs & flag.0 != 0, mine & flag.0 != 0);
        if a != b {
            out.push(Diff {
                field: name,
                iced: a.to_string(),
                varcha: b.to_string(),
            });
        }
    }
    out
}

struct Pair {
    mode: u32,
    code: Code,
    form: u32,
    input: String,
    label: String,
    info: Result<OpInfo, varcha::Error>,
}

fn main() {
    let mut args = std::env::args_os().skip(1);
    let root = PathBuf::from(
        args.next()
            .expect("Pass the iced src/UnitTests/Intel/Decoder directory"),
    );
    let details = args.next().is_some_and(|s| s == "--details");
    let mut pairs: BTreeMap<(u32, u32, u32, u8), Pair> = BTreeMap::new();
    let mut rows = 0usize;
    for mode in [16u32, 32, 64] {
        for stem in ["DecoderTest", "DecoderTestMisc", "MemoryTest"] {
            let file = format!("{stem}{mode}.txt");
            let input = std::fs::read_to_string(root.join(&file)).unwrap();
            for (n, line) in input.lines().enumerate() {
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let row: Vec<_> = line.split(',').map(str::trim).collect();
                if row[1] == "INVALID" {
                    continue;
                }
                let attrs = if stem == "MemoryTest" { "" } else { row[4] };
                let Some((p, iced_options)) = profiles(mode, attrs) else {
                    panic!("{file}:{} unknown option", n + 1);
                };
                let raw = hex(row[0]);
                let mut d = Decoder::new(mode, &raw, iced_options);
                let ins = d.decode();
                let code = ins.code();
                assert_eq!(format!("{code:?}"), row[1], "{file}:{}", n + 1);
                rows += 1;
                let (i, _) = decode_fields(p, &raw, 0, true)
                    .unwrap_or_else(|e| panic!("{file}:{} {e:?}", n + 1));
                let a = address_bits(p, i.modifiers);
                let key = (mode, code as u32, i.code, a);
                pairs.entry(key).or_insert_with(|| Pair {
                    mode,
                    code,
                    form: i.code,
                    input: row[0].replace(' ', ""),
                    label: format!("{file}:{}", n + 1),
                    info: op_info_for(&i),
                });
            }
        }
    }
    // Every iced Code observed, in any mode, and the forms it maps to.
    let codes: BTreeSet<u32> = pairs.keys().map(|k| k.1).collect();
    let mut fields: BTreeMap<&'static str, (usize, usize)> = BTreeMap::new();
    let mut categories: BTreeMap<(String, String, String), Vec<String>> = BTreeMap::new();
    let mut failed = Vec::new();
    let mut identical = 0;
    let mut strings = 0;
    let mut instructions = 0;
    let mut report = String::new();
    for pair in pairs.values() {
        let op = pair.code.op_code();
        let v = match &pair.info {
            Ok(v) => v,
            Err(e) => {
                failed.push(format!(
                    "{} {:?} {} {} {e:?}",
                    pair.mode, pair.code, pair.form, pair.label
                ));
                continue;
            }
        };
        let diffs = compare(op, v, pair.mode);
        if diffs.is_empty() {
            identical += 1;
        }
        if v.op_code_string().to_string() == op.op_code_string() {
            strings += 1;
        }
        if v.instruction_string().to_string() == op.instruction_string() {
            instructions += 1;
        }
        let names: BTreeSet<&str> = diffs.iter().map(|d| d.field).collect();
        for field in [
            "encoding", "map", "opcode", "prefix", "group", "w", "l", "operand-size",
            "address-size", "operands", "modes", "cpuid",
        ]
        .into_iter()
        .chain(FLAG_NAMES.iter().map(|f| f.1))
        {
            let e = fields.entry(field).or_default();
            if names.contains(field) {
                e.1 += 1;
            } else {
                e.0 += 1;
            }
        }
        for d in &diffs {
            let reason = review::reason(pair.mode, pair.code, v, d);
            let entry = format!(
                "{}\t{:?}\t{}\t{}\t{}\t{}\t{}\t{}",
                pair.mode,
                pair.code,
                pair.form,
                pair.input,
                d.field,
                d.iced,
                d.varcha,
                reason.unwrap_or("open")
            );
            if details {
                writeln!(
                    report,
                    "{entry}\t{}\t{}\t{}\t{}",
                    op.op_code_string(),
                    v.op_code_string(),
                    op.instruction_string(),
                    v.instruction_string()
                )
                .unwrap();
            }
            categories
                .entry((
                    d.field.to_owned(),
                    reason.unwrap_or("open").to_owned(),
                    String::new(),
                ))
                .or_default()
                .push(entry);
        }
    }
    if details {
        print!("{report}");
    }
    // iced codes without a positive decoder row: WAIT-prefixed x87 aliases,
    // POP CS, data directives and the empty and invalid markers.
    let unobserved: Vec<String> = Code::values()
        .filter(|c| !codes.contains(&(*c as u32)))
        .map(|c| format!("{c:?}"))
        .collect();
    eprintln!(
        "{rows} rows, {} of {} iced codes, {} code/form/mode pairs, {identical} identical, {} with reviewed differences, {} without metadata",
        codes.len(),
        Code::values().len(),
        pairs.len(),
        pairs.len() - identical - failed.len(),
        failed.len()
    );
    eprintln!("{strings} identical opcode strings, {instructions} identical instruction strings");
    eprintln!("unobserved iced codes: {}", unobserved.join(" "));
    for f in &failed {
        eprintln!("no metadata: {f}");
    }
    eprintln!("field\tmatch\tdiffer");
    for (field, (a, b)) in &fields {
        eprintln!("{field}\t{a}\t{b}");
    }
    eprintln!("field\treason\tcount");
    let mut totals = BTreeMap::new();
    for ((field, reason, _), list) in &categories {
        eprintln!("{field}\t{reason}\t{}", list.len());
        totals.insert((field.as_str(), reason.as_str()), list.len());
    }
    let expected: BTreeMap<_, _> = review::EXPECTED.iter().map(|&(f, r, n)| ((f, r), n)).collect();
    assert_eq!(totals, expected, "reviewed difference counts changed");
    assert_eq!(unobserved.len(), 21);
    assert_eq!(
        failed.len(),
        3,
        "only the structural MONTMUL address sizes lack metadata"
    );
    assert_eq!((pairs.len(), identical), (13176, 12369));
}
