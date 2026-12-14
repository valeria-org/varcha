//! Decoder and instruction-info checks shared by the external map sweeps.
use iced::{
    CpuidFeature as Cpu, Decoder, DecoderOptions, Instruction as Ref, InstructionInfoFactory,
    OpAccess, OpKind, RflagsBits as Flags,
};
use std::{collections::BTreeSet, fs, path::Path};
use varcha::{Instruction, Operand, Profile, Target, x86};

/// Legacy MMX and mixed MMX/XMM forms on 0F share keys with XMM forms.
pub const MMX0F: u32 = 0x200;

fn features(d: &Ref, mmx_0f: bool) -> u64 {
    // The 0F3A KSHIFT forms also require AVX512F in Varcha profiles.
    let mut bits = if d.encoding() == iced::EncodingKind::EVEX
        || d.op0_register().base() == iced::Register::K0
            && d.op_count() == 3
            && d.op_kind(2) == OpKind::Immediate8
    {
        x86::AVX512F
    } else if mmx_0f || d.op0_register().base() == iced::Register::MM0 {
        x86::MMX
    } else {
        0
    };
    for &feature in d.cpuid_features() {
        bits |= match feature {
            Cpu::MMX => x86::MMX,
            Cpu::SSE | Cpu::SSE2 if mmx_0f => 0, // baseline extensions
            Cpu::SSSE3 => x86::SSSE3,
            Cpu::SSE4_1 => x86::SSE41,
            Cpu::SSE4_2 => x86::SSE42,
            Cpu::AVX => x86::AVX,
            Cpu::AVX2 => x86::AVX2,
            Cpu::FMA => x86::FMA | x86::AVX,
            Cpu::F16C => x86::F16C | x86::AVX,
            Cpu::AVX512F => x86::AVX512F,
            Cpu::AVX512VL => x86::AVX512VL,
            Cpu::AVX512BW => x86::AVX512BW,
            Cpu::AVX512DQ => x86::AVX512DQ,
            Cpu::AVX512CD => x86::AVX512CD,
            Cpu::AVX512_VNNI => x86::AVX512VNNI,
            Cpu::AVX512_BITALG => x86::AVX512BITALG,
            Cpu::AVX512_VPOPCNTDQ => x86::AVX512VPOPCNTDQ,
            Cpu::AVX512_VBMI => x86::AVX512VBMI,
            Cpu::AVX512_VBMI2 => x86::AVX512VBMI2,
            Cpu::AVX512_IFMA => x86::AVX512IFMA,
            Cpu::AVX512_BF16 => x86::AVX512BF16,
            Cpu::AVX512_FP16 => x86::AVX512FP16,
            Cpu::VAES if d.encoding() == iced::EncodingKind::VEX => x86::VAES | x86::AVX,
            Cpu::VAES => x86::VAES,
            Cpu::AVX_VNNI
            | Cpu::AVX_VNNI_INT8
            | Cpu::AVX_VNNI_INT16
            | Cpu::AVX_IFMA
            | Cpu::AVX_NE_CONVERT => x86::AVX,
            Cpu::SM4 | Cpu::SHA512 => 0,
            Cpu::RAO_INT | Cpu::KL | Cpu::AESKLE | Cpu::WIDE_KL => 0,
            Cpu::AVX512ER => x86::AVX512ER,
            Cpu::AVX512_VP2INTERSECT => x86::AVX512VP2INTERSECT,
            Cpu::AVX512_4VNNIW => x86::AVX5124VNNIW,
            Cpu::AVX512_4FMAPS => x86::AVX5124FMAPS,
            Cpu::AVX512PF => x86::AVX512PF,
            Cpu::AES => x86::AES,
            Cpu::PCLMULQDQ => x86::PCLMULQDQ,
            // Intel requires AVX in addition to the extension for VEX.256.
            Cpu::VPCLMULQDQ
                if d.encoding() == iced::EncodingKind::VEX
                    && d.op0_register().base() == iced::Register::YMM0 =>
            {
                x86::VPCLMULQDQ | x86::AVX
            }
            Cpu::VPCLMULQDQ => x86::VPCLMULQDQ,
            Cpu::SHA => x86::SHA,
            Cpu::GFNI => x86::GFNI,
            Cpu::FMA4 => x86::FMA4 | x86::AVX,
            Cpu::XOP => x86::XOP | x86::AVX,
            Cpu::SM3 => x86::SM3,
            Cpu::HRESET => x86::HRESET,
            Cpu::BMI1 => x86::BMI1,
            Cpu::BMI2 => x86::BMI2,
            Cpu::ADX => x86::ADX,
            Cpu::CET_SS => x86::CET_SS,
            Cpu::CMPCCXADD => x86::CMPCCXADD,
            Cpu::ENQCMD => x86::ENQCMD,
            Cpu::VMX | Cpu::INVEPT | Cpu::INVVPID => x86::VMX,
            Cpu::INVPCID => x86::INVPCID,
            Cpu::MOVBE => x86::MOVBE,
            Cpu::MOVDIR64B => x86::MOVDIR64B,
            Cpu::MOVDIRI => x86::MOVDIRI,
            _ => panic!("unmapped feature {feature:?}"),
        }
    }
    bits
}

fn flags(bits: u32) -> u32 {
    let mut result = 0;
    for (external, local) in [
        (Flags::CF, x86::CF),
        (Flags::PF, x86::PF),
        (Flags::AF, x86::AF),
        (Flags::ZF, x86::ZF),
        (Flags::SF, x86::SF),
        (Flags::OF, x86::OF),
    ] {
        if bits & external != 0 {
            result |= local
        }
    }
    result
}

fn register(id: u16, expected: iced::Register) {
    if expected == iced::Register::None {
        assert_eq!(id, 0);
        return;
    }
    let reg = x86::Register::from_id(id).unwrap();
    // iced numbers AH..BH between BL and SPL. Varcha represents the
    // high byte separately and numbers SPL..DIL like their parent GPRs.
    let number = expected.number();
    if expected.size() == 1 && number >= 4 {
        assert_eq!(reg.high_byte(), number < 8);
        assert_eq!(usize::from(reg.index()), number - 4);
    } else {
        assert!(!reg.high_byte());
        assert_eq!(usize::from(reg.index()), number);
    }
    assert_eq!(reg.is_opmask(), expected.base() == iced::Register::K0);
    assert_eq!(reg.is_mm(), expected.base() == iced::Register::MM0);
    if !reg.is_opmask() {
        assert_eq!(usize::from(reg.bits()), expected.size() * 8)
    }
}

fn operands(i: &Instruction<'_>, d: &Ref) {
    assert_eq!(i.operands().len(), d.op_count() as usize);
    for n in 0..d.op_count() {
        match i.operands[n as usize] {
            Operand::Imm(value) => {
                assert_eq!(d.op_kind(n), OpKind::Immediate8);
                assert_eq!(value, u64::from(d.immediate8()));
            }
            Operand::Reg(id) => {
                assert_eq!(d.op_kind(n), OpKind::Register);
                register(id, d.op_register(n));
            }
            Operand::Mem(m) if i.mnemonic == "maskmovq" => {
                let expected = match d.op_kind(n) {
                    OpKind::MemorySegDI => iced::Register::DI,
                    OpKind::MemorySegEDI => iced::Register::EDI,
                    OpKind::MemorySegRDI => iced::Register::RDI,
                    _ => panic!("unexpected MASKMOVQ memory kind"),
                };
                register(m.base, expected);
                assert_eq!(
                    (m.width, m.index, m.scale, m.displacement, m.target),
                    (64, 0, 1, 0, None)
                );
                let seg = match d.segment_prefix() {
                    iced::Register::ES => 0x26,
                    iced::Register::CS => 0x2e,
                    iced::Register::SS => 0x36,
                    iced::Register::DS => 0x3e,
                    iced::Register::FS => 0x64,
                    iced::Register::GS => 0x65,
                    iced::Register::None => 0,
                    _ => unreachable!(),
                };
                assert_eq!((i.modifiers & x86::SEGMENT_MASK) >> 8, seg);
            }
            Operand::Mem(m) => {
                assert_eq!(d.op_kind(n), OpKind::Memory);
                assert_eq!(usize::from(m.width), d.memory_size().size() * 8);
                if d.is_ip_rel_memory_operand() {
                    assert_eq!(m.target, Some(d.ip_rel_memory_address()));
                } else {
                    register(m.base, d.memory_base());
                    register(m.index, d.memory_index());
                    if m.index != 0 {
                        assert_eq!(u32::from(m.scale), d.memory_index_scale())
                    }
                    let bits = x86::address_bits(i.profile, i.modifiers);
                    let mask = u64::MAX >> (64 - bits);
                    assert_eq!(
                        (m.displacement as u64) & mask,
                        d.memory_displacement64() & mask
                    );
                }
            }
            _ => panic!("unexpected operand {i:?}"),
        }
    }
    if let Some(options) = x86::evex_options(i) {
        let mask = if d.has_op_mask() {
            d.op_mask().number()
        } else {
            0
        };
        assert_eq!(mask, usize::from(options.mask));
        assert_eq!(options.zeroing, d.zeroing_masking());
        assert_eq!(options.broadcast, d.is_broadcast());
        let rounding = if d.suppress_all_exceptions() {
            5
        } else {
            d.rounding_control() as u8
        };
        // Intel specifies ignored RC for exact integer-to-f64 conversions.
        // Keep checking the source width, destination and all decorators.
        let ignored = rounding != 0
            && match i.mnemonic {
                "vcvtdq2pd" | "vcvtudq2pd" => true,
                "vcvtsi2sd" | "vcvtusi2sd" => d.op2_register().size() == 4,
                _ => false,
            };
        assert_eq!(
            options.rounding.map_or(0, |r| r as u8),
            if ignored { 0 } else { rounding },
            "{i:?}"
        );
    }
}

fn effects(i: &Instruction<'_>, d: &Ref, factory: &mut InstructionInfoFactory) {
    let info = factory.info(d);
    let mut reads = 0;
    let mut writes = 0;
    for n in 0..d.op_count() {
        match info.op_access(n) {
            OpAccess::None if i.mnemonic == "hreset" => {}
            OpAccess::NoMemAccess if i.mnemonic.contains("pf") => {}
            OpAccess::None if matches!(n, 1 | 2) && i.operands[1] == i.operands[2] => {}
            OpAccess::Read | OpAccess::CondRead => reads |= 1 << n,
            OpAccess::Write | OpAccess::CondWrite => writes |= 1 << n,
            OpAccess::ReadWrite | OpAccess::ReadCondWrite => {
                reads |= 1 << n;
                writes |= 1 << n
            }
            OpAccess::None
                if n == 1
                    && d.op0_register().base() == iced::Register::MM0
                    && d.op0_register() == d.op1_register() => {}
            _ => panic!("unexpected access {i:?}"),
        }
    }
    let e = i.effects;
    assert_eq!((e.reads, e.writes), (reads, writes), "{i:?}");
    assert_eq!(
        (e.read, e.written, e.set, e.cleared, e.undefined),
        (
            flags(d.rflags_read()),
            flags(d.rflags_written()),
            flags(d.rflags_set()),
            flags(d.rflags_cleared()),
            flags(d.rflags_undefined())
        ),
        "{i:?}"
    );
}

fn rebuild(i: &Instruction<'_>) {
    let args = i.operands();
    let exact = x86::exact(i, args).unwrap();
    let detached = x86::from_code(i.profile, i.code, i.modifiers, args).unwrap();
    for candidate in [*i, exact, detached] {
        assert_eq!(candidate.effects, i.effects);
        let mut out = [0; 15];
        let n = x86::encode(&candidate, 0, &mut out).unwrap();
        let (back, _) = x86::decode_fields(i.profile, &out[..n], 0, true).unwrap();
        assert_eq!(back.bytes.len(), n);
        let mut expected = i.operands;
        if n != i.bytes.len() {
            // Removing redundant prefixes moves the next IP. The same
            // absolute memory target must survive canonical re-encoding.
            for operand in &mut expected {
                if let Operand::Mem(memory) = operand
                    && let Some(target) = memory.target
                {
                    memory.displacement = target.wrapping_sub(n as u64) as i32 as i64;
                }
            }
        }
        assert_eq!(
            (back.code, back.operands, back.modifiers, back.effects),
            (i.code, expected, i.modifiers, i.effects),
            "{i:?}"
        );
    }
}

fn profile(i: &Instruction<'_>, d: &Ref, map: u32) {
    let required = features(d, map == MMX0F);
    let ext = d.cpuid_features().iter().fold(0, |mask, feature| {
        mask | match feature {
            Cpu::AVX_VNNI => x86::AVX_VNNI,
            Cpu::AVX_VNNI_INT8 => x86::AVX_VNNI_INT8,
            Cpu::AVX_VNNI_INT16 => x86::AVX_VNNI_INT16,
            Cpu::AVX_NE_CONVERT => x86::AVX_NE_CONVERT,
            Cpu::AVX_IFMA => x86::AVX_IFMA,
            Cpu::SM4 => x86::SM4,
            Cpu::SHA512 => x86::SHA512,
            Cpu::RAO_INT => x86::RAO_INT,
            Cpu::KL => x86::KL,
            Cpu::AESKLE => x86::KL | x86::AESKLE,
            Cpu::WIDE_KL => x86::WIDE_KL,
            _ => 0,
        }
    });
    let mut left = ext;
    while left != 0 {
        let bit = 1 << left.trailing_zeros();
        left ^= bit;
        let p = i.profile.with_extensions(x86::ALL_EXTENSIONS & !bit);
        let (j, _) = x86::decode_fields(p, i.bytes, 0, true).unwrap();
        assert_eq!(j.code, i.code);
        assert!(!j.available, "{i:?}");
        assert_eq!(x86::encode(&j, 0, &mut []), Err(varcha::Error::Profile));
    }
    let available = |bits| {
        let p = i.profile.with_options(bits).with_extensions(ext);
        let (j, _) = x86::decode_fields(p, i.bytes, 0, true).unwrap();
        assert_eq!(j.code, i.code);
        if !j.available {
            assert_eq!(x86::encode(&j, 0, &mut []), Err(varcha::Error::Profile));
        }
        j.available
    };
    assert!(available(required), "{i:?}");
    let mut remaining = required;
    while remaining != 0 {
        let bit = 1 << remaining.trailing_zeros();
        assert!(!available(required ^ bit), "{i:?}");
        remaining ^= bit;
    }
}

#[derive(Default)]
pub struct Census {
    pub candidates: usize,
    pub accepted: usize,
    pub forms: BTreeSet<u32>,
    /// The fork predates MOVRS. Check it separately.
    pub movrs: usize,
}

pub struct Comparison {
    map: u32,
    /// The VEX.0F mask forms share an ID range with scalar 0F38.
    pub only_masks: bool,
    factory: InstructionInfoFactory,
    pub supported: BTreeSet<iced::Code>,
    /// Valid only with APX. Excluded from the non-APX overlap.
    pub apx_egpr: usize,
}

impl Comparison {
    pub fn new(map: u32) -> Self {
        Self {
            map,
            only_masks: false,
            factory: InstructionInfoFactory::new(),
            supported: BTreeSet::new(),
            apx_egpr: 0,
        }
    }
    pub fn case(&mut self, census: &mut Census, mode: u32, bytes: &[u8], fixture: bool) {
        census.candidates += 1;
        let p = Profile::new(Target::X86, mode)
            .with_options(x86::ALL_FEATURES & !x86::APX | x86::STRICT_ENCODING)
            .with_extensions(x86::ALL_EXTENSIONS);
        let d = Decoder::new(mode, bytes, DecoderOptions::NONE).decode();
        let result = x86::decode_fields(p, bytes, 0, true);
        let Some((i, _)) = result.ok().filter(|(i, _)| {
            if self.map == MMX0F {
                return !x86::is_simd0f(i) && i.code>>30==0 && i.code&0x3ff >= MMX0F
                    && (i.code>>14)&15==8 && (i.code>>10)&15<7;
            }
            i.code >> 30 == self.map >> 30
                // VEX AMX and EVEX FP16 share the upper two ID bits.
                // check_amx owns the AMX overlap with the pinned fork.
                && !x86::is_amx(i)
                // The pinned fork predates the F8 MSR register encodings.
                // Their independent vectors live in the MSR and XED suites.
                && x86::msr_op(i).is_none()
                // AVX10 has independent LLVM fixtures. The pinned fork
                // knows the VEX SM4 encodings only.
                && x86::avx10_version(i).is_none()
                // ACE and AMX-AVX512 reuse previously unassigned map entries.
                // Keep their external checks in the XED and GNU fixture suites.
                && x86::ace_op(i).is_none()
                // XOP maps 8 through A share the high bits with 0F3A.
                // check_xop compares those forms against their own oracle.
                && !x86::is_xop(i)
                && (self.map != 0 || x86::evex_options(i).is_some())
                && (self.map >> 30 != 1
                    || self.only_masks == matches!(i.code & 0x3ff, 0x141..=0x14b | 0x190..=0x193 | 0x198 | 0x199))
                // Include legacy and scalar VEX while excluding the separate
                // APX encoding IDs sharing the same normalized keys.
                && (self.map >> 30 != 1 || i.code & 0x200 != 0 || i.modifiers & x86::EVEX == 0)
        }) else {
            // The broad reference set includes unrelated maps and unsupported instructions.
            if (self.map >> 30 >= 2 || self.map == 0 || d.encoding() == iced::EncodingKind::EVEX)
                && !fixture
            {
                // Every valid 0F3A or standard EVEX form must have a decoder.
                assert!(
                    d.is_invalid(),
                    "unexpected rejection {mode} {bytes:02x?} {:?}",
                    d.code()
                );
            }
            assert!(
                !self.supported.contains(&d.code()),
                "missing {:?} {mode} {bytes:02x?}",
                d.code()
            );
            return;
        };
        if i.mnemonic == "movrs" {
            assert!(!fixture && mode == 64 && d.is_invalid());
            assert!(i.available);
            rebuild(&i);
            census.movrs += 1;
            return;
        }
        if !i.available {
            // Intel APX rev. 7, Table 3.3 extends EVEX.R4 to a GPR
            // destination. The pinned fork rejects those high registers.
            assert!(d.is_invalid() && !fixture && mode == 64, "{bytes:02x?}");
            assert!(matches!(bytes,[0x62,p0,..] if p0&0x10==0), "{bytes:02x?} {i:?}");
            let Operand::Reg(id) = i.operands[0] else {
                panic!("{i:?}")
            };
            let dst = x86::Register::from_id(id).unwrap();
            assert!(dst.index() >= 16 && matches!(dst.bits(), 32 | 64));
            assert_eq!(x86::encode(&i, 0, &mut []), Err(varcha::Error::Profile));
            let (enabled, _) =
                x86::decode_fields(p.with_options(x86::ALL_FEATURES), bytes, 0, true).unwrap();
            assert!(enabled.available);
            assert_eq!(
                (enabled.code, enabled.operands, enabled.effects),
                (i.code, i.operands, i.effects)
            );
            rebuild(&enabled);
            self.apx_egpr += 1;
            return;
        }
        assert!(!d.is_invalid(), "invalid reference {mode} {bytes:02x?}");
        assert_eq!(i.bytes.len(), d.len(), "{mode} {bytes:02x?}");
        let name = match d.mnemonic() {
            iced::Mnemonic::Cmpnbxadd => "cmpaexadd",
            iced::Mnemonic::Cmpnbexadd => "cmpaxadd",
            iced::Mnemonic::Cmpzxadd => "cmpexadd",
            iced::Mnemonic::Cmpnzxadd => "cmpnexadd",
            iced::Mnemonic::Cmpnlxadd => "cmpgexadd",
            iced::Mnemonic::Cmpnlexadd => "cmpgxadd",
            other => &format!("{other:?}"),
        };
        assert!(
            i.mnemonic.eq_ignore_ascii_case(name),
            "{mode} {bytes:02x?} {i:?}"
        );
        assert!(i.available);
        operands(&i, &d);
        effects(&i, &d, &mut self.factory);
        rebuild(&i);
        if fixture {
            assert_eq!(i.bytes, bytes);
            profile(&i, &d, self.map);
            self.supported.insert(d.code());
        } else {
            assert!(
                self.supported.contains(&d.code()),
                "new form {:?}",
                d.code()
            );
        }
        census.forms.insert(i.code);
        census.accepted += 1;
    }
}

pub fn fixtures(check: &mut Comparison, info: bool) -> Census {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../iced/src/UnitTests/Intel");
    let mut census = Census::default();
    let names: BTreeSet<_> = check
        .supported
        .iter()
        .map(|name| format!("{name:?}"))
        .collect();
    for mode in [16, 32, 64] {
        let file = if info {
            root.join(format!("InstructionInfo/InstructionInfoTest_{mode}.txt"))
        } else {
            root.join(format!("Decoder/DecoderTest{mode}.txt"))
        };
        let text = fs::read_to_string(&file).unwrap_or_else(|e| panic!("{} {e}", file.display()));
        for row in text
            .lines()
            .map(str::trim)
            .filter(|s| !s.starts_with('#') && !s.is_empty())
        {
            let Some((hex, rest)) = row.split_once(',') else {
                continue;
            };
            let mut invalid = false;
            if !info {
                // Skip cases with nondefault settings. Invalid examples name
                // the affected form in a separate code field.
                if rest.contains("decopt=") {
                    continue;
                }
                let mut code = rest.split(',').next().unwrap().trim();
                if code == "INVALID" {
                    invalid = true;
                    code = rest
                        .split_whitespace()
                        .find_map(|s| s.strip_prefix("code="))
                        .unwrap_or("");
                }
                if !names.contains(code) {
                    continue;
                }
            }
            let hex = hex.replace(' ', "");
            if hex.len() % 2 != 0 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let raw: Vec<u8> = hex
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
                .collect();
            let count = census.accepted;
            // These rows request the KNC-specific MVEX dialect. With APX
            // enabled their old reserved U=0 bit may instead extend a GPR
            // index. Keep the fixture input census but exclude the dialect.
            if info && rest.contains("decopt=KNC") {
                census.candidates += 1;
                continue;
            }
            check.case(&mut census, mode, &raw, info);
            if !info {
                assert_eq!(census.accepted > count, !invalid, "{mode} {row}");
            }
        }
    }
    census
}
