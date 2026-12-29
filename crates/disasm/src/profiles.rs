//! Built-in configurations and target-local option names for binding discovery.
//! A preset is an input to a decoder. It makes no claim of complete ISA coverage.
use super::*;

/// Extra target-local bits stored in `Profile::extensions`.
pub fn profile_extensions(target: Target) -> &'static [(&'static str, u64)] {
    match target {
        #[cfg(feature = "x86")]
        Target::X86 => &[
            ("rtm", x86::RTM),
            ("hle", x86::HLE),
            ("tbm", x86::TBM),
            ("lwp", x86::LWP),
            ("3dnow", x86::D3NOW),
            ("3dnowext", x86::D3NOWEXT),
            ("cyrix-3dnow", x86::CYRIX_D3NOW),
            ("padlock-rng", x86::PADLOCK_RNG),
            ("padlock-ace", x86::PADLOCK_ACE),
            ("padlock-phe", x86::PADLOCK_PHE),
            ("padlock-pmm", x86::PADLOCK_PMM),
            ("padlock-gmi", x86::PADLOCK_GMI),
            ("padlock-pmm2", x86::PADLOCK_PMM2),
            ("padlock-phe2", x86::PADLOCK_PHE2),
            ("padlock-rng2", x86::PADLOCK_RNG2),
            ("gmi-sm2", x86::GMI_SM2),
            ("padlock-ace2", x86::PADLOCK_ACE2),
            ("sse4a", x86::SSE4A),
            ("rao-int", x86::RAO_INT),
            ("kl", x86::KL),
            ("aeskle", x86::AESKLE),
            ("wide-kl", x86::WIDE_KL),
            ("avx-vnni", x86::AVX_VNNI),
            ("avx-vnni-int8", x86::AVX_VNNI_INT8),
            ("avx-vnni-int16", x86::AVX_VNNI_INT16),
            ("avx-ne-convert", x86::AVX_NE_CONVERT),
            ("avx-ifma", x86::AVX_IFMA),
            ("sha512", x86::SHA512),
            ("sm4", x86::SM4),
            ("amx-tile", x86::AMX_TILE),
            ("amx-int8", x86::AMX_INT8),
            ("amx-bf16", x86::AMX_BF16),
            ("amx-fp16", x86::AMX_FP16),
            ("amx-complex", x86::AMX_COMPLEX),
            ("amx-tf32", x86::AMX_TF32),
            ("amx-transpose", x86::AMX_TRANSPOSE),
            ("amx-movrs", x86::AMX_MOVRS),
            ("amx-fp8", x86::AMX_FP8),
            ("fxsr", x86::FXSR),
            ("xsave", x86::XSAVE),
            ("xsaveopt", x86::XSAVEOPT),
            ("xsavec", x86::XSAVEC),
            ("xsaves", x86::XSAVES),
            ("clfsh", x86::CLFSH),
            ("clflushopt", x86::CLFLUSHOPT),
            ("clwb", x86::CLWB),
            ("fsgsbase", x86::FSGSBASE),
            ("rdrand", x86::RDRAND),
            ("rdseed", x86::RDSEED),
            ("rdpid", x86::RDPID),
            ("waitpkg", x86::WAITPKG),
            ("ptwrite", x86::PTWRITE),
            ("uintr", x86::UINTR),
            ("alt-mov-cr8", x86::ALT_MOV_CR8),
            ("short-ud0", x86::SHORT_UD0),
            ("msr", x86::MSR),
            ("rdpmc", x86::RDPMC),
            ("sep", x86::SEP),
            ("syscall", x86::SYSCALL),
            ("smx", x86::SMX),
            ("wbnoinvd", x86::WBNOINVD),
            ("smm", x86::SMM),
        ],
        #[cfg(feature = "arm")]
        Target::Arm => &[
            ("wfxt", arm::ext::WFXT),
            ("sb", arm::ext::SB),
            ("xs", arm::ext::XS),
            ("sysreg128", arm::ext::SYSREG128),
            ("sysinstr128", arm::ext::SYSINSTR128),
            ("uao", arm::ext::UAO),
            ("pan", arm::ext::PAN),
            ("ssbs", arm::ext::SSBS),
            ("dit", arm::ext::DIT),
            ("nmi", arm::ext::NMI),
            ("ebep", arm::ext::EBEP),
            ("rprfm", arm::ext::RPRFM),
            ("the", arm::ext::THE),
            ("d128", arm::ext::D128),
            ("mops", arm::ext::MOPS),
            ("mops-go", arm::ext::MOPS_GO),
            ("sme-mop4", arm::ext::SME_MOP4),
            ("sme-f8f32", arm::ext::SME_F8F32),
            ("sme-f8f16", arm::ext::SME_F8F16),
            ("sme-tmop", arm::ext::SME_TMOP),
            ("s1poe2", arm::ext::S1POE2),
            ("tev", arm::ext::TEV),
            ("lsfe", arm::ext::LSFE),
            ("lrcpc3", arm::ext::LRCPC3),
            ("ls64", arm::ext::LS64),
            ("ls64-v", arm::ext::LS64_V),
            ("ls64-accdata", arm::ext::LS64_ACCDATA),
            ("gcs", arm::ext::GCS),
            ("sme2p1", arm::ext::SME2P1),
            ("sme2p2", arm::ext::SME2P2),
            ("sme2p3", arm::ext::SME2P3),
            ("sme-lutv2", arm::ext::SME_LUTV2),
            ("lscp", arm::ext::LSCP),
            ("f16f32dot", arm::ext::F16F32DOT),
            ("f16mm", arm::ext::F16MM),
            ("f16f32mm", arm::ext::F16F32MM),
            ("lsui", arm::ext::LSUI),
            ("sve2p1", arm::ext::SVE2P1),
            ("sve2p2", arm::ext::SVE2P2),
            ("sve2p3", arm::ext::SVE2P3),
            ("sve-aes", arm::ext::SVE_AES),
            ("ssve-aes", arm::ext::SSVE_AES),
            ("sve-sha3", arm::ext::SVE_SHA3),
            ("sve-sm4", arm::ext::SVE_SM4),
            ("sve-aes2", arm::ext::SVE_AES2),
            ("sve-pmull128", arm::ext::SVE_PMULL128),
            ("sve-bitperm", arm::ext::SVE_BITPERM),
            ("ssve-bitperm", arm::ext::SSVE_BITPERM),
            ("ssve-fp8dot2", arm::ext::SSVE_FP8DOT2),
            ("ssve-fp8dot4", arm::ext::SSVE_FP8DOT4),
            ("ssve-fp8fma", arm::ext::SSVE_FP8FMA),
            ("sve-b16mm", arm::ext::SVE_B16MM),
            ("sve-f16f32mm", arm::ext::SVE_F16F32MM),
            ("sve-perm256", arm::ext::SVE_PERM256),
            ("ssve-fexpa", arm::ext::SSVE_FEXPA),
        ],
        #[cfg(feature = "riscv")]
        Target::Riscv => &[
            ("m", riscv::ext::M),
            ("a", riscv::ext::A),
            ("f", riscv::ext::F),
            ("d", riscv::ext::D),
            ("q", riscv::ext::Q),
            ("c", riscv::ext::C),
            ("zicsr", riscv::ext::ZICSR),
            ("zifencei", riscv::ext::ZIFENCEI),
            ("zca", riscv::ext::ZCA),
            ("zcf", riscv::ext::ZCF),
            ("zcd", riscv::ext::ZCD),
            ("zcb", riscv::ext::ZCB),
            ("zba", riscv::ext::ZBA),
            ("zbb", riscv::ext::ZBB),
            ("zbc", riscv::ext::ZBC),
            ("zbs", riscv::ext::ZBS),
            ("zicond", riscv::ext::ZICOND),
            ("zawrs", riscv::ext::ZAWRS),
            ("zfh", riscv::ext::ZFH),
            ("zfa", riscv::ext::ZFA),
            ("zbkb", riscv::ext::ZBKB),
            ("zbkc", riscv::ext::ZBKC),
            ("zbkx", riscv::ext::ZBKX),
            ("zknd", riscv::ext::ZKND),
            ("zkne", riscv::ext::ZKNE),
            ("zknh", riscv::ext::ZKNH),
            ("zksed", riscv::ext::ZKSED),
            ("zksh", riscv::ext::ZKSH),
        ],
        _ => &[],
    }
}

/// Additional target-local features in the independent `Profile::extensions_1`
/// word. Bit numbers are relative to that word.
pub fn profile_extensions_1(target: Target) -> &'static [(&'static str, u64)] {
    match target {
        #[cfg(feature = "arm")]
        Target::Arm => {
            const {
                &[
                    ("mve-fp", arm::mve::FLOAT),
                    ("v8.1m", arm::mve::MAIN),
                    ("m-security", arm::status::SECURITY),
                    ("m-pacbti", arm::status::PACBTI),
                    ("m-baseline", arm::thumb16::BASELINE),
                    ("r-profile", arm::R_PROFILE),
                    ("r-sp-only", arm::R_SP_ONLY),
                    ("cdecp0", arm::cde::extension(0)),
                    ("cdecp1", arm::cde::extension(1)),
                    ("cdecp2", arm::cde::extension(2)),
                    ("cdecp3", arm::cde::extension(3)),
                    ("cdecp4", arm::cde::extension(4)),
                    ("cdecp5", arm::cde::extension(5)),
                    ("cdecp6", arm::cde::extension(6)),
                    ("cdecp7", arm::cde::extension(7)),
                ]
            }
        }
        #[cfg(feature = "x86")]
        Target::X86 => &[
            ("lkgs", x86::LKGS),
            ("oss", x86::OSS),
            ("pconfig", x86::PCONFIG),
            ("monitor", x86::MONITOR),
            ("smap", x86::SMAP),
            ("sgx1", x86::SGX1),
            ("svm", x86::SVM),
            ("skinit", x86::SKINIT),
            ("pku", x86::PKU),
            ("rdtscp", x86::RDTSCP),
            ("monitorx", x86::MONITORX),
            ("clzero", x86::CLZERO),
            ("rdpru", x86::RDPRU),
            ("invlpgb", x86::INVLPGB),
            ("sev-es", x86::SEV_ES),
            ("sev-snp", x86::SEV_SNP),
            ("rmpquery", x86::RMPQUERY),
            ("mcommit", x86::MCOMMIT),
            ("fred", x86::FRED),
            ("msrlist", x86::MSRLIST),
            ("wrmsrns", x86::WRMSRNS),
            ("tse", x86::TSE),
            ("tdx", x86::TDX),
            ("serialize", x86::SERIALIZE),
            ("tsxldtrk", x86::TSXLDTRK),
            ("old-fpu", x86::OLD_FPU),
            ("mov-tr", x86::MOV_TR),
            ("knc", x86::KNC),
            ("mpx", x86::MPX),
            ("xbts", x86::XBTS),
            ("umov", x86::UMOV),
            ("jmpe", x86::JMPE),
            ("cmpxchg486a", x86::CMPXCHG486A),
            ("udbg", x86::UDBG),
            ("loadall286", x86::LOADALL286),
            ("loadall386", x86::LOADALL386),
            ("pcommit", x86::PCOMMIT),
            ("altinst", x86::ALTINST),
            ("cl1invmb", x86::CL1INVMB),
            ("cyrix-shr", x86::CYRIX_SHR),
            ("cyrix-smm", x86::CYRIX_SMM),
            ("cyrix-ddi", x86::CYRIX_DDI),
            ("cyrix-emmi", x86::CYRIX_EMMI),
            ("cyrix-fpu", x86::CYRIX_FPU),
            ("cyrix-dmi", x86::CYRIX_DMI),
            ("cyrix-smint-0f7e", x86::CYRIX_SMINT_0F7E),
            ("no-pause", x86::NO_PAUSE),
            ("no-wbnoinvd", x86::NO_WBNOINVD),
            ("no-lahf-sahf64", x86::NO_LAHF_SAHF64),
            ("force-reserved-nop", x86::FORCE_RESERVED_NOP),
            ("amd-segment-load", x86::AMD_SEGMENT_LOAD),
            ("user-msr", x86::USER_MSR),
            ("msr-imm", x86::MSR_IMM),
            ("avx10", x86::AVX10),
            ("ibhf", x86::IBHF),
            ("p5-rep", x86::P5_REP),
            ("avx10-2", x86::AVX10_2),
            ("avx10-1-aux", x86::AVX10_1_AUX),
            ("avx10-2-aux", x86::AVX10_2_AUX),
            ("avx10-bmm", x86::AVX10_BMM),
            ("avx10-bfly", x86::AVX10_BFLY),
            ("avx10-3", x86::AVX10_3),
            ("ace-1", x86::ACE1),
            ("amx-avx512", x86::AMX_AVX512),
        ],
        _ => &[],
    }
}

/// Features stored in the third extension word, `Profile::extensions_2`.
pub fn profile_extensions_2(target: Target) -> &'static [(&'static str, u64)] {
    match target {
        #[cfg(feature = "x86")]
        Target::X86 => &[
            ("ace-2", x86::ACE_2),
            ("ace-op-fp16", x86::ACE_OP_FP16),
            ("ace-op-fp32", x86::ACE_OP_FP32),
            ("ace-op-fp64", x86::ACE_OP_FP64),
            ("pop-cs", x86::POP_CS),
            ("early-segment", x86::EARLY_SEGMENT),
            ("early-jcc", x86::EARLY_JCC),
            ("early-ret", x86::EARLY_RET),
            ("early-mov-imm", x86::EARLY_MOV_IMM),
            ("early-lock", x86::EARLY_LOCK),
            ("early-push", x86::EARLY_PUSH),
            ("no-80186", x86::NO_80186),
            ("no-80286", x86::NO_80286),
            ("no-80386", x86::NO_80386),
            ("no-80486", x86::NO_80486),
            ("no-cpuid", x86::NO_CPUID),
            ("no-cpuid-features", x86::NO_CPUID_FEATURES),
        ],
        _ => &[],
    }
}

/// Query enabled target presets. Names are unique within a target. Do not
/// persist an entry's ordinal. Additional options can select other profiles.
pub fn presets(target: Target) -> &'static [(&'static str, Profile)] {
    #[allow(unreachable_patterns)]
    match target {
        #[cfg(feature = "x86")]
        Target::X86 => {
            const X86: &[(&str, Profile)] = &[
                (
                    "x86-16",
                    Profile::new(Target::X86, 16)
                        .with_options(x86::ALL_FEATURES & !x86::APX)
                        .with_extensions(x86::ALL_EXTENSIONS)
                        .with_extensions_1(x86::DEFAULT_EXTENSIONS_1),
                ),
                (
                    "x86-32",
                    Profile::new(Target::X86, 32)
                        .with_options(x86::ALL_FEATURES & !x86::APX)
                        .with_extensions(x86::ALL_EXTENSIONS)
                        .with_extensions_1(x86::DEFAULT_EXTENSIONS_1),
                ),
                ("x86-64", x86::DEFAULT),
                ("x86-knc", x86::KNIGHTS_CORNER),
                (
                    "x86-16-early",
                    Profile::new(Target::X86, 16)
                        .with_options(x86::ALL_FEATURES & !x86::APX)
                        .with_extensions(x86::ALL_EXTENSIONS)
                        .with_extensions_1(x86::DEFAULT_EXTENSIONS_1)
                        .with_extensions_2(x86::EARLY_16),
                ),
            ];
            X86
        }
        #[cfg(feature = "arm")]
        Target::Arm => {
            const ARM: &[(&str, Profile)] = &[
                ("a64", arm::A64),
                ("apple-m1-max", arm::APPLE_M1_MAX),
                ("a32", arm::A32),
                ("t32", arm::THUMB),
                ("a32-r", arm::A32_R),
                ("t32-r", arm::THUMB_R),
                ("a64-fp16", arm::A64.with_options(arm::FP16)),
                ("a64-sme", arm::A64.with_options(arm::SME)),
                ("a64-sme2", arm::A64.with_options(arm::SME2)),
                ("a64-sve", arm::A64.with_options(arm::SVE)),
                ("a64-sve2", arm::A64.with_options(arm::SVE | arm::SVE2)),
                (
                    "a64-atomics",
                    arm::A64
                        .with_options(arm::LSE | arm::LOR | arm::LRCPC | arm::LRCPC2 | arm::LSE128),
                ),
                (
                    "a64-crypto",
                    arm::A64.with_options(arm::CRYPTO | arm::CRC32),
                ),
                (
                    "a64-crypto-ext",
                    arm::A64.with_options(arm::CRYPTO_EXT | arm::CRC32),
                ),
                (
                    "a64-simd-ext",
                    arm::A64.with_options(
                        arm::FP16
                            | arm::CRYPTO_EXT
                            | arm::RDM
                            | arm::DOTPROD
                            | arm::FHM
                            | arm::FCMA
                            | arm::BF16
                            | arm::I8MM
                            | arm::JSCVT
                            | arm::FRINTTS
                            | arm::CRC32,
                    ),
                ),
                ("apple-m1-llvm", arm::APPLE_M1_LLVM),
                (
                    "a32-crypto",
                    arm::A32.with_options(arm::CRYPTO | arm::CRC32),
                ),
                (
                    "t32-crypto",
                    arm::THUMB.with_options(arm::CRYPTO | arm::CRC32),
                ),
                ("t32-m", arm::THUMB.with_options(arm::M_PROFILE)),
                (
                    "t32-m-fp",
                    arm::THUMB.with_options(arm::M_PROFILE | arm::M_FP),
                ),
                (
                    "t32-m-fp64",
                    arm::THUMB.with_options(arm::M_PROFILE | arm::M_FP64),
                ),
                (
                    "t32-dsp",
                    arm::THUMB.with_options(arm::M_PROFILE | arm::DSP),
                ),
                (
                    "t32-mve",
                    arm::THUMB.with_options(arm::M_PROFILE | arm::MVE),
                ),
            ];
            ARM
        }
        #[cfg(feature = "mips")]
        Target::Mips => {
            const MIPS: &[(&str, Profile)] = &[
                ("mips32r2", mips::MIPS32),
                ("mips32r2-fp64", mips::MIPS32.with_options(mips::FP64)),
                ("mips64r2", mips::MIPS64),
                ("mips64r2-fp32", mips::MIPS64.with_options(mips::FP32)),
                ("mips32r5-ufr", mips::MIPS32.with_options(mips::UFR)),
                (
                    "mips32r6-fre",
                    mips::MIPS32.with_options(mips::R6 | mips::FRE),
                ),
                ("mips32r6", mips::MIPS32.with_options(mips::R6)),
                ("mips64r6", mips::MIPS64.with_options(mips::R6)),
                ("mips16", mips::MIPS32.with_options(mips::MIPS16)),
                ("mips16e2", mips::MIPS32E2),
                ("mips16e2-mt", mips::MIPS32E2_MT),
                ("micromips32", mips::MIPS32.with_options(mips::MICROMIPS)),
                (
                    "micromips32-fp64",
                    mips::MIPS32.with_options(mips::MICROMIPS | mips::FP64),
                ),
                (
                    "micromips32-ps",
                    mips::MIPS32.with_options(mips::MICROMIPS | mips::FP64 | mips::PAIRED_SINGLE),
                ),
                ("micromips64", mips::MIPS64.with_options(mips::MICROMIPS)),
                (
                    "micromips32r6",
                    mips::MIPS32.with_options(mips::MICROMIPS | mips::R6),
                ),
                (
                    "micromips64r6",
                    mips::MIPS64.with_options(mips::MICROMIPS | mips::R6),
                ),
            ];
            MIPS
        }
        #[cfg(feature = "power")]
        Target::Power => {
            const POWER: &[(&str, Profile)] = &[
                ("ppc32", power::PPC32),
                ("ppc64", power::PPC64),
                ("ppc32-vmx", power::PPC32.with_options(power::VMX)),
                ("ppc64-vsx", power::PPC64.with_options(power::VSX)),
                ("power8", power::PPC64.with_options(power::POWER8)),
                ("power9", power::PPC64.with_options(power::POWER9)),
                ("power10", power::PPC64.with_options(power::POWER10)),
                ("vle", power::PPC32.with_options(power::VLE)),
                ("ppc64-vmx128", power::XENON),
            ];
            POWER
        }
        #[cfg(feature = "evm")]
        Target::Evm => {
            use crate::evm::Fork::*;
            const EVM: &[(&str, Profile)] = &[
                ("frontier", Frontier.profile()),
                ("homestead", Homestead.profile()),
                ("byzantium", Byzantium.profile()),
                ("constantinople", Constantinople.profile()),
                ("istanbul", Istanbul.profile()),
                ("london", London.profile()),
                ("paris", Paris.profile()),
                ("shanghai", Shanghai.profile()),
                ("cancun", Cancun.profile()),
                ("prague", Prague.profile()),
                ("osaka", Osaka.profile()),
            ];
            EVM
        }
        #[cfg(feature = "lua")]
        Target::Lua => {
            use crate::lua::Dialect::*;
            const LUA: &[(&str, Profile)] = &[
                ("lua51", Lua51.profile()),
                ("lua52", Lua52.profile()),
                ("lua53", Lua53.profile()),
                ("lua54", Lua54.profile()),
                ("luajit21", Jit21.profile()),
                ("luajit21-bitops", Jit21BitOps.profile()),
            ];
            LUA
        }
        #[cfg(feature = "cpython")]
        Target::CPython => &[
            ("cpython311", cpython::PY311),
            ("cpython312", cpython::PY312),
            ("cpython311-adaptive", cpython::PY311_ADAPTIVE),
            ("cpython312-adaptive", cpython::PY312_ADAPTIVE),
            ("cpython312-monitored", cpython::PY312_MONITORED),
        ],
        #[cfg(feature = "wasm")]
        Target::Wasm => {
            const WASM: &[(&str, Profile)] = &[
                ("mvp", wasm::MVP),
                ("core", wasm::DEFAULT),
                ("wasm-threads", wasm::DEFAULT.with_options(wasm::THREADS)),
                (
                    "wasm-exceptions",
                    wasm::DEFAULT.with_options(wasm::EXCEPTIONS),
                ),
                (
                    "wasm-tail-call",
                    wasm::DEFAULT.with_options(wasm::TAIL_CALL),
                ),
                (
                    "multi-memory",
                    wasm::DEFAULT.with_options(wasm::MULTI_MEMORY),
                ),
                (
                    "memory64",
                    wasm::DEFAULT.with_options(wasm::MEMORY64 | wasm::MULTI_MEMORY),
                ),
                (
                    "relaxed-simd",
                    wasm::DEFAULT.with_options(wasm::RELAXED_SIMD),
                ),
                (
                    "wasm-function-references",
                    wasm::DEFAULT.with_options(wasm::FUNCTION_REFERENCES),
                ),
                (
                    "wasm-extended-const",
                    wasm::DEFAULT.with_options(wasm::EXTENDED_CONST),
                ),
                (
                    "wasm-gc",
                    wasm::DEFAULT.with_options(wasm::FUNCTION_REFERENCES | wasm::GC),
                ),
            ];
            WASM
        }
        #[cfg(feature = "cil")]
        Target::Cil => {
            const CIL: &[(&str, Profile)] = &[
                ("ecma335", cil::DEFAULT),
                ("mono612", cil::MONO_612),
                ("mono900", cil::MONO),
                (
                    "dotnet-static-virtual",
                    cil::DEFAULT.with_options(cil::STATIC_VIRTUAL),
                ),
                ("mono-runtime-b9bafb9d", cil::MONO_RUNTIME),
                ("mono-2002-07", cil::MONO_JUL_2002),
                ("mono-2004-03", cil::MONO_MAR_2004),
                ("mono-2004-05", cil::MONO_MAY_2004),
                ("mono-2018-06", cil::MONO_JUN_2018),
                ("mono-2018-09", cil::MONO_SEP_2018),
            ];
            CIL
        }
        #[cfg(feature = "riscv")]
        Target::Riscv => {
            const RISCV: &[(&str, Profile)] = &[
                ("rv32i", riscv::RV32I),
                ("rv32gc", riscv::RV32),
                ("rv64i", riscv::RV64I),
                ("rv64gc", riscv::RV64),
            ];
            RISCV
        }
        _ => &[],
    }
}

/// Individual option bits known to a target. The mode still controls allowed
/// combinations, for example SVE2 builds on SVE.
pub fn profile_options(target: Target) -> &'static [(&'static str, u64)] {
    match target {
        #[cfg(feature = "x86")]
        Target::X86 => &[
            ("apx", x86::APX),
            ("bmi1", x86::BMI1),
            ("lzcnt", x86::LZCNT),
            ("popcnt", x86::POPCNT),
            ("avx", x86::AVX),
            ("avx2", x86::AVX2),
            ("avx512f", x86::AVX512F),
            ("avx512vl", x86::AVX512VL),
            ("avx512bw", x86::AVX512BW),
            ("avx512dq", x86::AVX512DQ),
            ("no-x87", x86::NO_X87),
            ("no-sse3", x86::NO_SSE3),
            ("no-cmov", x86::NO_CMOV),
            ("ssse3", x86::SSSE3),
            ("sse4.1", x86::SSE41),
            ("sse4.2", x86::SSE42),
            ("fma", x86::FMA),
            ("f16c", x86::F16C),
            ("avx512cd", x86::AVX512CD),
            ("avx512vnni", x86::AVX512VNNI),
            ("avx512bitalg", x86::AVX512BITALG),
            ("avx512vpopcntdq", x86::AVX512VPOPCNTDQ),
            ("avx512vbmi", x86::AVX512VBMI),
            ("avx512vbmi2", x86::AVX512VBMI2),
            ("avx512ifma", x86::AVX512IFMA),
            ("avx512bf16", x86::AVX512BF16),
            ("pclmulqdq", x86::PCLMULQDQ),
            ("vpclmulqdq", x86::VPCLMULQDQ),
            ("aes", x86::AES),
            ("sha", x86::SHA),
            ("gfni", x86::GFNI),
            ("avx512fp16", x86::AVX512FP16),
            ("bmi2", x86::BMI2),
            ("fma4", x86::FMA4),
            ("xop", x86::XOP),
            ("hreset", x86::HRESET),
            ("sm3", x86::SM3),
            ("mmx", x86::MMX),
            ("vaes", x86::VAES),
            ("avx512er", x86::AVX512ER),
            ("avx512vp2intersect", x86::AVX512VP2INTERSECT),
            ("avx5124vnniw", x86::AVX5124VNNIW),
            ("avx5124fmaps", x86::AVX5124FMAPS),
            ("avx512pf", x86::AVX512PF),
            ("no-nci-ndd-nf", x86::NO_NCI_NDD_NF),
            ("adx", x86::ADX),
            ("movbe", x86::MOVBE),
            ("movrs", x86::MOVRS),
            ("movdiri", x86::MOVDIRI),
            ("movdir64b", x86::MOVDIR64B),
            ("enqcmd", x86::ENQCMD),
            ("invpcid", x86::INVPCID),
            ("vmx", x86::VMX),
            ("cet-ss", x86::CET_SS),
            ("cmpccxadd", x86::CMPCCXADD),
            ("strict-encoding", x86::STRICT_ENCODING),
            ("amd-prefetch", x86::AMD_PREFETCH),
            ("amd-branches", x86::AMD_BRANCHES),
            ("cx8", x86::CX8),
            ("prefetchw", x86::PREFETCHW),
            ("prefetchwt1", x86::PREFETCHWT1),
            ("prefetchi", x86::PREFETCHI),
            ("cldemote", x86::CLDEMOTE),
            ("cx16", x86::CX16),
        ],
        #[cfg(feature = "arm")]
        Target::Arm => &[
            ("big-endian", arm::BIG_ENDIAN),
            ("m-profile", arm::M_PROFILE),
            ("mve", arm::MVE),
            ("dsp", arm::DSP),
            ("m-fp", arm::M_FP),
            ("m-fp64", arm::M_FP64),
            ("sve", arm::SVE),
            ("sve2", arm::SVE2),
            ("sme", arm::SME),
            ("sme2", arm::SME2),
            ("sme-i16i64", arm::SME_I16I64),
            ("sme-f64f64", arm::SME_F64F64),
            ("sme-b16b16", arm::SME_B16B16),
            ("sve-b16b16", arm::SVE_B16B16),
            ("sve-bfscale", arm::SVE_BFSCALE),
            ("sme-f16f16", arm::SME_F16F16),
            ("cssc", arm::CSSC),
            ("fprcvt", arm::FPRCVT),
            ("lut", arm::LUT),
            ("faminmax", arm::FAMINMAX),
            ("fp8", arm::FP8),
            ("fp8dot2", arm::FP8DOT2),
            ("fp8dot4", arm::FP8DOT4),
            ("fp8fma", arm::FP8FMA),
            ("f8f16mm", arm::F8F16MM),
            ("f8f32mm", arm::F8F32MM),
            ("hbc", arm::HBC),
            ("cmpbr", arm::CMPBR),
            ("mte", arm::MTE),
            ("mte2", arm::MTE2),
            ("cpa", arm::CPA),
            ("pauth", arm::PAUTH),
            ("pauth-lr", arm::PAUTH_LR),
            ("flagm", arm::FLAGM),
            ("flagm2", arm::FLAGM2),
            ("f32mm", arm::F32MM),
            ("f64mm", arm::F64MM),
            ("no-fp", arm::NO_FP),
            ("no-asimd", arm::NO_ASIMD),
            ("fp16", arm::FP16),
            ("aes", arm::AES),
            ("pmull", arm::PMULL),
            ("sha1", arm::SHA1),
            ("sha256", arm::SHA256),
            ("sha512", arm::SHA512),
            ("sha3", arm::SHA3),
            ("sm3", arm::SM3),
            ("sm4", arm::SM4),
            ("rdm", arm::RDM),
            ("dotprod", arm::DOTPROD),
            ("bf16", arm::BF16),
            ("i8mm", arm::I8MM),
            ("fcma", arm::FCMA),
            ("fhm", arm::FHM),
            ("jscvt", arm::JSCVT),
            ("frintts", arm::FRINTTS),
            ("crc32", arm::CRC32),
            ("apple-m1-sys", arm::APPLE_M1_SYS),
            ("apple-amx", arm::APPLE_AMX),
            ("lse", arm::LSE),
            ("lor", arm::LOR),
            ("lrcpc", arm::LRCPC),
            ("lrcpc2", arm::LRCPC2),
            ("lse128", arm::LSE128),
        ],
        #[cfg(feature = "mips")]
        Target::Mips => &[
            ("big-endian", mips::BIG_ENDIAN),
            ("r6", mips::R6),
            ("mips16", mips::MIPS16),
            ("mips16e2", mips::MIPS16E2),
            ("mips16e2-mt", mips::MIPS16E2_MT),
            ("micromips", mips::MICROMIPS),
            ("fp64", mips::FP64),
            ("fp32", mips::FP32),
            ("no-fpu", mips::NO_FPU),
            ("ufr", mips::UFR),
            ("fre", mips::FRE),
            ("paired-single", mips::PAIRED_SINGLE),
            ("eva", mips::EVA),
            ("xnp", mips::XNP),
            ("cop2", mips::COP2),
            ("llb", mips::LLB),
            ("xpa", mips::XPA),
            ("tlbinv", mips::TLBINV),
        ],
        #[cfg(feature = "power")]
        Target::Power => &[
            ("little-endian", power::LITTLE_ENDIAN),
            ("vmx", power::VMX),
            ("vsx", power::VSX),
            ("power8", power::POWER8),
            ("power9", power::POWER9),
            ("power10", power::POWER10),
            ("vle", power::VLE),
            ("vmx128", power::VMX128),
        ],
        #[cfg(feature = "lua")]
        Target::Lua => &[
            ("big-endian", lua::BIG_ENDIAN),
            ("raw-words", lua::RAW_WORDS),
        ],
        #[cfg(feature = "cpython")]
        Target::CPython => &[
            ("adaptive", cpython::ADAPTIVE),
            ("monitoring", cpython::MONITORING),
        ],
        #[cfg(feature = "wasm")]
        Target::Wasm => &[
            ("memory64", wasm::MEMORY64),
            ("multi-memory", wasm::MULTI_MEMORY),
            ("relaxed-simd", wasm::RELAXED_SIMD),
            ("threads", wasm::THREADS),
            ("exceptions", wasm::EXCEPTIONS),
            ("tail-call", wasm::TAIL_CALL),
            ("function-references", wasm::FUNCTION_REFERENCES),
            ("extended-const", wasm::EXTENDED_CONST),
            ("gc", wasm::GC),
        ],
        #[cfg(feature = "cil")]
        Target::Cil => &[
            ("raw-prefixes", cil::RAW_PREFIXES),
            ("static-virtual", cil::STATIC_VIRTUAL),
        ],
        #[cfg(feature = "riscv")]
        Target::Riscv => &[
            ("strict", riscv::opt::STRICT),
            ("no-aliases", riscv::opt::NO_ALIASES),
        ],
        _ => &[],
    }
}

/// The built-in preset of `target` called `name`, as listed by [`presets`].
///
/// # Errors
///
/// Returns [`Error::Unsupported`] when the target has no presets, for example
/// because its feature is not enabled, and [`Error::Profile`] for an unknown
/// name.
pub fn named_profile(target: Target, name: &str) -> Result<Profile> {
    if presets(target).is_empty() {
        return Err(Error::Unsupported);
    }
    presets(target)
        .iter()
        .find(|p| p.0 == name)
        .map(|p| p.1)
        .ok_or(Error::Profile)
}
