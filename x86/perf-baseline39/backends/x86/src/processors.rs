//! Explicit model selection. CPU identity is never inferred from identical
//! feature masks, host CPUID, or instruction bytes. See PROCESSORS.md.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Vendor {
    Intel,
    Amd,
}

/// A scoped decode baseline and the separately evidenced flag model.
/// The feature mask describes the subset represented by this decoder.
/// It makes no guarantees about CPUID exposure, OS state, or execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Processor {
    pub name: &'static str,
    pub vendor: Vendor,
    pub options: u64,
    /// Low extension word in 64-bit mode. Use `profile` for legacy modes.
    pub extensions: u64,
    /// High extension word, independent of the low word and the flag model.
    pub extensions_hi: u64,
    pub flags: CpuProfile,
    /// Optional external reference for offline comparison only.
    pub archive: Option<&'static str>,
}

impl Processor {
    /// Select a decode baseline for the requested code width. The 16- and
    /// 32-bit choices assume legacy protected mode for system-call features.
    pub fn profile(self, mode: u32) -> Result<Profile> {
        let extensions = match (self.vendor, mode) {
            (Vendor::Intel, 16 | 32) => self.extensions & !SYSCALL,
            (Vendor::Amd, 16 | 32) => self.extensions | SEP,
            _ => self.extensions,
        };
        let p = Profile::new(Target::X86, mode)
            .with_options(self.options)
            .with_extensions(extensions)
            .with_extensions_hi(self.extensions_hi);
        check(p)?;
        Ok(p)
    }
}

// Features common to the scoped Broadwell-or-later Intel and Zen models.
// Include both AVX and AVX2 so removing AVX2 does not implicitly remove AVX.
const BASE: u64 = MMX
    | SSSE3
    | SSE41
    | SSE42
    | POPCNT
    | PCLMULQDQ
    | AES
    | AVX
    | F16C
    | AVX2
    | BMI1
    | BMI2
    | FMA
    | LZCNT
    | MOVBE
    | ADX
    | PREFETCHW
    | CX8
    | CX16;
const INTEL: u64 = BASE | INVPCID | VMX;
const WIDE: u64 = AVX512F | AVX512VL | AVX512CD | AVX512DQ | AVX512BW;
const RAPTOR: u64 = INTEL | SHA | GFNI | CET_SS | VAES | VPCLMULQDQ | MOVDIRI | MOVDIR64B | HRESET;
const ZEN2: u64 = BASE | SHA | AMD_PREFETCH | AMD_BRANCHES;
const ZEN4: u64 = ZEN2
    | INVPCID
    | VAES
    | VPCLMULQDQ
    | WIDE
    | AVX512IFMA
    | AVX512VBMI
    | AVX512VBMI2
    | AVX512VNNI
    | AVX512BITALG
    | AVX512VPOPCNTDQ
    | AVX512BF16
    | GFNI
    | CET_SS;

// Keep this projection independent of the generic decoder's ALL_EXTENSIONS.
// In particular, TSX, OS enablement and the short UD0 dialect need their own
// evidence. Processor masks and supporting CPUID samples are in PROCESSORS.md.
const COMMON_LOW: u64 =
    FXSR | XSAVE | XSAVEOPT | FSGSBASE | RDRAND | RDSEED | CLFSH | MSR | RDPMC | SYSCALL;
const BROADWELL_LOW: u64 = COMMON_LOW | SEP;
const STATE: u64 = XSAVEC | XSAVES | CLFLUSHOPT;
const COFFEE_LOW: u64 = BROADWELL_LOW | STATE;
const SKYLAKE_X_LOW: u64 = COFFEE_LOW | CLWB;
const RAPTOR_LOW: u64 = SKYLAKE_X_LOW | RDPID | WAITPKG | PTWRITE | AVX_VNNI | KL | WIDE_KL;
const ZEN_LOW: u64 = COMMON_LOW | STATE | CLWB | RDPID | SSE4A | ALT_MOV_CR8 | WBNOINVD;
const COMMON_HIGH: u64 = MONITOR | SMAP | RDTSCP;
const RAPTOR_HIGH: u64 = COMMON_HIGH | PKU | SERIALIZE;
const ZEN_HIGH: u64 = COMMON_HIGH | SVM | SKINIT | MONITORX | CLZERO | RDPRU | AMD_SEGMENT_LOAD;

const fn intel(
    name: &'static str,
    options: u64,
    extensions: u64,
    extensions_hi: u64,
    flags: CpuProfile,
    archive: Option<&'static str>,
) -> Processor {
    Processor {
        name,
        vendor: Vendor::Intel,
        options,
        extensions,
        extensions_hi,
        flags,
        archive,
    }
}

/// Select by name. Entries can share a decode baseline without sharing any
/// evidence about undefined flags. Ordinals have no persistent meaning.
pub const PROCESSORS: &[Processor] = &[
    intel(
        "intel-i7-6850k",
        INTEL,
        BROADWELL_LOW,
        COMMON_HIGH,
        CpuProfile::Architectural,
        Some("isa-6850k.zip"),
    ),
    intel(
        "intel-i7-9750h",
        INTEL,
        COFFEE_LOW,
        COMMON_HIGH,
        CpuProfile::Architectural,
        Some("isa-9750h.zip"),
    ),
    intel(
        "intel-i9-9980xe",
        INTEL | WIDE,
        SKYLAKE_X_LOW,
        COMMON_HIGH,
        CpuProfile::Architectural,
        Some("isa-9980xe.zip"),
    ),
    intel(
        "intel-xeon-silver-4110",
        INTEL | WIDE,
        SKYLAKE_X_LOW,
        COMMON_HIGH | PKU,
        CpuProfile::XeonSilver4110,
        None,
    ),
    intel(
        "intel-i5-9600kf-hypervisor",
        INTEL,
        COFFEE_LOW,
        COMMON_HIGH,
        CpuProfile::Intel9600KFHypervisor,
        None,
    ),
    intel(
        "intel-i9-13900-p",
        RAPTOR,
        RAPTOR_LOW,
        RAPTOR_HIGH,
        CpuProfile::Intel13900P,
        None,
    ),
    intel(
        "intel-i9-13900-e",
        RAPTOR,
        RAPTOR_LOW,
        RAPTOR_HIGH,
        CpuProfile::Intel13900E,
        None,
    ),
    Processor {
        name: "amd-ryzen-9-3900x",
        vendor: Vendor::Amd,
        options: ZEN2,
        extensions: ZEN_LOW,
        extensions_hi: ZEN_HIGH,
        flags: CpuProfile::Ryzen3900X,
        archive: None,
    },
    Processor {
        name: "amd-ryzen-7-7700x",
        vendor: Vendor::Amd,
        options: ZEN4,
        extensions: ZEN_LOW,
        extensions_hi: ZEN_HIGH | PKU,
        flags: CpuProfile::Ryzen7700X,
        archive: None,
    },
];

pub fn processor(name: &str) -> Result<Processor> {
    PROCESSORS
        .iter()
        .copied()
        .find(|cpu| cpu.name == name)
        .ok_or(Error::Profile)
}
