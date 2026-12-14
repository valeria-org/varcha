//! Optional comparison against the local iced fork. See backends/x86/SIMD0F.md.
//! All instructions are data. The harness never executes the sampled bytes.
use iced::{
    CpuidFeature as Cpu, Decoder, Encoder, InstructionInfoFactory, OpAccess, OpKind, Register as R,
};
use std::collections::{BTreeMap, BTreeSet};
use varcha::{Error, Operand, Profile, x86::*};

fn reg(r: R) -> u16 {
    match r {
        R::None | R::EIP | R::RIP => 0,
        _ if r.is_gpr() => Register::gpr(r.number() as u8, r.size() as u16 * 8)
            .unwrap()
            .id(),
        _ if r.is_xmm() => Register::xmm(r.number() as u8).unwrap().id(),
        _ if r.is_ymm() => Register::ymm(r.number() as u8).unwrap().id(),
        _ => panic!("{r:?}"),
    }
}
fn in_scope(d: &iced::Instruction) -> bool {
    matches!(
        d.encoding(),
        iced::EncodingKind::Legacy | iced::EncodingKind::VEX
    ) && d.cpuid_features().iter().any(|id| {
        matches!(
            id,
            Cpu::AVX | Cpu::AVX2 | Cpu::SSE | Cpu::SSE2 | Cpu::SSE3 | Cpu::SSE4A
        )
    })
}

// Independently remove the feature advertised by iced and keep the same
// parse. SSE and SSE2 are included in Varcha's architectural baseline.
fn availability(d: &iced::Instruction, i: &varcha::Instruction<'_>) {
    let p = i.profile;
    let missing = match d.cpuid_features() {
        [Cpu::AVX] => p.with_options(p.options & !(AVX | AVX2)),
        [Cpu::AVX2] => p.with_options(p.options & !AVX2),
        [Cpu::SSE3] => p.with_options(p.options | NO_SSE3),
        [Cpu::SSE4A] => p.with_extensions(p.extensions & !SSE4A),
        [Cpu::SSE | Cpu::SSE2] => {
            let baseline = p.with_options(STRICT_ENCODING | NO_SSE3).with_extensions(0);
            assert!(
                decode_fields(baseline, i.bytes, 0, true)
                    .unwrap()
                    .0
                    .available
            );
            return;
        }
        feature => panic!("{:?} CPU {feature:?}", d.code()),
    };
    let (suppressed, _) = decode_fields(missing, i.bytes, 0, true).unwrap();
    assert!(!suppressed.available, "{i:?}");
    assert_eq!(suppressed.code, i.code);
    assert_eq!(suppressed.operands(), i.operands());
    assert_eq!(suppressed.effects, i.effects);
    assert_eq!(encode(&suppressed, 0, &mut []), Err(Error::Profile));
}

#[derive(Default)]
struct Sweep {
    tested: usize,
    accepted: usize,
    invalid: usize,
    neighboring: usize,
    unrelated: usize,
    names: BTreeMap<u32, (iced::Code, String)>,
    distinct: BTreeSet<iced::Code>,
    insertq_access: usize,
}
impl Sweep {
    fn case(&mut self, p: Profile, raw: &[u8], info: &mut InstructionInfoFactory) {
        self.tested += 1;
        let mut dec = Decoder::new(p.mode, raw, 0);
        let reference = dec.decode();
        let result = decode_fields(p, raw, 0, true);
        let Ok((i, fields)) = result else {
            if reference.is_invalid() {
                self.invalid += 1;
                return;
            }
            assert!(
                !in_scope(&reference),
                "{} {raw:02x?} iced {:?}, Varcha rejected",
                p.mode,
                reference.code()
            );
            self.unrelated += 1;
            return;
        };
        if !is_simd0f(&i) {
            assert!(
                !reference.is_invalid(),
                "neighbor {} {raw:02x?} {i:?}",
                p.mode
            );
            self.neighboring += 1;
            return;
        }
        assert!(
            !reference.is_invalid() && i.available,
            "{} {raw:02x?} {i:?}",
            p.mode
        );
        self.accepted += 1;
        if self.distinct.insert(reference.code()) {
            availability(&reference, &i);
        }
        assert_eq!(i.bytes.len(), reference.len(), "{raw:02x?}");
        assert_eq!(
            i.operands().len(),
            reference.op_count() as usize,
            "{raw:02x?}"
        );
        let (code, name) = self.names.entry(i.code).or_insert_with(|| {
            (
                reference.code(),
                format!("{:?}", reference.mnemonic()).to_ascii_lowercase(),
            )
        });
        assert_eq!(*code, reference.code(), "{raw:02x?}");
        assert_eq!(i.mnemonic, name, "{raw:02x?}");
        let detail = info.info(&reference);
        let (mut reads, mut writes) = (0u8, 0u8);
        for (k, arg) in i.operands().iter().enumerate() {
            let k = k as u32;
            match detail.op_access(k) {
                OpAccess::Read | OpAccess::CondRead => reads |= 1 << k,
                OpAccess::Write | OpAccess::CondWrite => writes |= 1 << k,
                OpAccess::ReadWrite | OpAccess::ReadCondWrite => {
                    reads |= 1 << k;
                    writes |= 1 << k;
                }
                OpAccess::None => {}
                x => panic!("{raw:02x?} unexpected {x:?}"),
            }
            match arg {
                Operand::Reg(id) => {
                    assert_eq!(reference.op_kind(k), OpKind::Register);
                    assert_eq!(
                        *id,
                        reg(reference.op_register(k)),
                        "mode{} {raw:02x?}",
                        p.mode
                    );
                }
                Operand::Mem(m) if reference.op_kind(k) == OpKind::Memory => {
                    assert_eq!(
                        m.width,
                        reference.memory_size().size() as u16 * 8,
                        "{raw:02x?}"
                    );
                    assert_eq!(m.base, reg(reference.memory_base()), "{raw:02x?}");
                    assert_eq!(m.index, reg(reference.memory_index()), "{raw:02x?}");
                    if m.index != 0 {
                        assert_eq!(m.scale, reference.memory_index_scale() as u8);
                    }
                    if reference.is_ip_rel_memory_operand() {
                        assert_eq!(
                            m.target,
                            Some(reference.ip_rel_memory_address()),
                            "{raw:02x?}"
                        );
                    } else {
                        let mask = u64::MAX >> (64 - address_bits(i.profile, i.modifiers));
                        assert_eq!(
                            m.displacement as u64 & mask,
                            reference.memory_displacement64() & mask,
                            "{raw:02x?}"
                        );
                    }
                }
                Operand::Mem(m) => {
                    assert_eq!(i.mnemonic.trim_start_matches('v'), "maskmovdqu");
                    assert_eq!(m.width, 128);
                    let bits = match reference.op_kind(k) {
                        OpKind::MemorySegDI => 16,
                        OpKind::MemorySegEDI => 32,
                        OpKind::MemorySegRDI => 64,
                        kind => panic!("{kind:?} {raw:02x?}"),
                    };
                    assert_eq!(bits, address_bits(i.profile, i.modifiers));
                    assert_eq!(
                        m.base,
                        Register::gpr(7, address_bits(i.profile, i.modifiers) as u16)
                            .unwrap()
                            .id()
                    );
                }
                Operand::Imm(v) => assert_eq!(*v, reference.immediate(k), "{raw:02x?}"),
                _ => panic!("{i:?}"),
            }
        }
        if reference.code() == iced::Code::Insertq_xmm_xmm_imm8_imm8 {
            // AMD APM volume 4, INSERTQ. Inserting a partial field reads
            // the prior destination. Record the fork's write-only exception.
            assert_eq!((reads, writes), (14, 1));
            self.insertq_access += 1;
            reads |= 1;
        }
        assert_eq!(
            (reads, writes),
            (i.effects.reads, i.effects.writes),
            "{raw:02x?}"
        );
        let e = i.effects;
        assert_eq!(e.read | e.written | e.set | e.cleared | e.undefined, 0);
        assert_eq!(reference.rflags_read() | reference.rflags_modified(), 0);
        let off = dec.get_constant_offsets(&reference);
        let span = |s: Option<Span>| {
            s.map(|s| (s.offset as usize, s.len as usize))
                .unwrap_or_default()
        };
        assert_eq!(
            span(fields.displacement),
            (off.displacement_offset(), off.displacement_size()),
            "{raw:02x?}"
        );
        assert_eq!(
            span(fields.immediate),
            (off.immediate_offset(), off.immediate_size()),
            "{raw:02x?}"
        );
        assert_eq!(
            span(fields.immediate2),
            (off.immediate_offset2(), off.immediate_size2()),
            "{raw:02x?}"
        );
        let mut dst = [0u8; 15];
        let (n, canonical_fields) =
            encode_fields(&i, 0, &mut dst).unwrap_or_else(|e| panic!("{e:?} {raw:02x?}"));
        let summary = decode_summary(p, raw, 0, 7, true).unwrap();
        assert_eq!(
            summary,
            varcha::Summary::from_instruction(&i, 7),
            "{raw:02x?}"
        );
        let rebuilt = exact(&i, i.operands()).unwrap_or_else(|e| panic!("{e:?} {raw:02x?}"));
        let mut out = [0u8; 15];
        assert_eq!(
            encode_fields(&rebuilt, 0, &mut out),
            Ok((n, canonical_fields)),
            "{raw:02x?}"
        );
        assert_eq!(out[..n], dst[..n], "{raw:02x?}");
        let (j, observed) = decode_fields(p, &dst[..n], 0, true).unwrap();
        assert_eq!(canonical_fields, observed, "{raw:02x?}");
        assert_eq!(i.operands().len(), j.operands().len());
        for (a, b) in i.operands().iter().zip(j.operands()) {
            match (a, b) {
                (Operand::Mem(m), Operand::Mem(n)) if m.target.is_some() => {
                    assert_eq!((m.target, m.width), (n.target, n.width))
                }
                _ => assert_eq!(a, b, "{raw:02x?}"),
            }
        }
        assert_eq!(i.modifiers, j.modifiers, "{raw:02x?}");
        assert_eq!(i.code, j.code, "{raw:02x?}");
        assert_eq!(i.effects, j.effects, "{raw:02x?}");
        let mut enc = Encoder::new(p.mode);
        enc.encode(&reference, 0).unwrap();
        let canonical = enc.take_buffer();
        assert_eq!(canonical, dst[..n], "{} {raw:02x?}", p.mode);
    }
}
fn main() {
    for mode in [16, 32, 64] {
        let p = Profile { mode, ..DEFAULT }
            .with_options(ALL_FEATURES | STRICT_ENCODING)
            .with_extensions(ALL_EXTENSIONS);
        let mut s = Sweep::default();
        let mut info = InstructionInfoFactory::new();
        // A defined partial-field INSERTQ control, separate from the fixed
        // suffix used for structural tests (which can encode an undefined field).
        let mut control = Sweep::default();
        control.case(p, &[0xf2, 0x0f, 0x78, 0xd3, 16, 32], &mut info);
        assert_eq!(control.insertq_access, 1);
        for op in [
            0x12, 0x13, 0x16, 0x17, 0x2a, 0x2b, 0x2c, 0x2d, 0x50, 0x63, 0x6e, 0x71, 0x72, 0x73,
            0x78, 0x79, 0x7c, 0x7d, 0x7e, 0xae, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xd0, 0xd6, 0xd7,
            0xe7, 0xf0, 0xf7,
        ] {
            for mr in 0..=255 {
                let mut raw = [
                    0, 0, 0, 0x0f, op, mr, 0x8c, 0xf5, 0x82, 0x44, 0x41, 0x22, 0x31, 0x42, 0x03,
                ];
                for pref in [
                    [0x66, 0xf2],
                    [0x66, 0xf3],
                    [0xf2, 0x66],
                    [0xf3, 0x66],
                    [0xf2, 0xf3],
                    [0xf3, 0xf2],
                    [0x64, 0x67],
                    [0x67, 0x66],
                ] {
                    raw[1..3].copy_from_slice(&pref);
                    s.case(p, &raw[1..], &mut info);
                }
                for pref in [0, 0x66, 0xf2, 0xf3] {
                    for rex in [0, 0x41, 0x4f, 0x44, 0x48] {
                        if mode != 64 && rex != 0 {
                            continue;
                        }
                        let mut n = 3;
                        if rex != 0 {
                            n -= 1;
                            raw[n] = rex;
                        }
                        if pref != 0 {
                            n -= 1;
                            raw[n] = pref;
                        }
                        s.case(p, &raw[n..], &mut info);
                        raw[n - 1] = 0x67;
                        s.case(p, &raw[n - 1..], &mut info)
                    }
                }
                for w in [0, 128] {
                    for l_pp in 0..8 {
                        for v in [0, 8, 56, 120] {
                            for rxb in [0xe1, 0xc1, 0x21, 0x01] {
                                if mode != 64 && rxb < 0xc0 {
                                    continue;
                                }
                                raw[1..4].copy_from_slice(&[0xc4, rxb, w | l_pp | v]);
                                s.case(p, &raw[1..], &mut info);
                                raw[0] = 0x67;
                                s.case(p, &raw, &mut info);
                            }
                        }
                    }
                }
            }
        }
        println!(
            "{mode} bit, {} tested, {} accepted, {} IDs, {} iced codes, {} jointly rejected, {} neighboring, {} unrelated",
            s.tested,
            s.accepted,
            s.names.len(),
            s.distinct.len(),
            s.invalid,
            s.neighboring,
            s.unrelated
        );
        let expected = if mode == 64 {
            (4444160, 820640, 208, 3579544)
        } else {
            (2158592, 388384, 178, 1758072)
        };
        assert_eq!((s.tested, s.accepted, s.names.len(), s.invalid), expected);
        assert_eq!(s.distinct.len(), s.names.len());
        assert_eq!(
            s.tested,
            s.accepted + s.invalid + s.neighboring + s.unrelated
        );
        let extra = if mode == 64 {
            (43976, 0, 832)
        } else {
            (12136, 0, 320)
        };
        assert_eq!((s.neighboring, s.unrelated, s.insertq_access), extra);
        println!(
            "{} immediate INSERTQ destination access differences",
            s.insertq_access
        );
    }
}
