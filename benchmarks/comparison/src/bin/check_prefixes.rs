//! Positive decoder comparison for redundant, effective and mandatory
//! prefixes. No input is executed. See PREFIXES.md for profile differences.
use iced::{Code, Decoder, DecoderOptions, OpKind, Register as R};
use varcha::{Operand, Profile, x86::*};

#[derive(Debug, Default, PartialEq, Eq)]
struct Stats {
    buffers: usize,
    positive: usize,
    branches: usize,
    memory: usize,
    stack_names: usize,
    vendor_names: usize,
    prefetch: usize,
    rst2: usize,
}

fn register(r: R) -> u16 {
    match r {
        R::None | R::EIP | R::RIP => 0,
        _ if r.is_gpr() => Register::gpr(r.number() as u8, r.size() as u16 * 8)
            .unwrap()
            .id(),
        _ if r.is_xmm() => Register::xmm(r.number() as u8).unwrap().id(),
        _ if r.is_ymm() => Register::ymm(r.number() as u8).unwrap().id(),
        _ if r.is_zmm() => Register::zmm(r.number() as u8).unwrap().id(),
        _ => panic!("unexpected address register {r:?}"),
    }
}

fn check(stats: &mut Stats, data: &[u8], reader: &CompactDecoder, options: u32) {
    let p = reader.profile();
    let ip = match p.mode {
        16 => 0xfffe,
        32 => 0xffff_fffe,
        _ => u64::MAX - 1,
    };
    let mut ice = Decoder::with_ip(p.mode, data, ip, options);
    let o = ice.decode();
    stats.buffers += 1;
    if o.is_invalid() {
        return;
    }
    stats.positive += 1;
    let bytes = &data[..o.len()];
    let v = reader
        .decode(data, ip, true)
        .unwrap_or_else(|e| panic!("{} {bytes:02x?} {:?} {e:?}", p.mode, o.code()));
    assert_eq!(v.bytes(), bytes, "{} {:?}", p.mode, o.code());
    let c = ice.get_constant_offsets(&o);
    let span = |offset, len| {
        if len != 0 {
            Some(Span {
                offset: offset as u8,
                len: len as u8,
            })
        } else {
            None
        }
    };
    let vf = v.fields();
    let control = [
        span(c.displacement_offset(), c.displacement_size()),
        span(c.immediate_offset(), c.immediate_size()),
        span(c.immediate_offset2(), c.immediate_size2()),
    ];
    assert_eq!(
        [vf.displacement, vf.immediate, vf.immediate2],
        control,
        "{bytes:02x?}"
    );
    let i = v.expand();
    assert_eq!(i.available, v.is_available());
    if matches!(
        o.op0_kind(),
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
    ) {
        stats.branches += 1;
        assert_eq!(
            i.operands[0],
            Operand::Target(o.near_branch_target()),
            "{bytes:02x?}"
        );
    }
    if o.op_kinds().any(|k| k == OpKind::Memory) {
        stats.memory += 1;
        let m = i
            .operands()
            .iter()
            .find_map(|x| match x {
                Operand::Mem(m) => Some(m),
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing memory for {bytes:02x?}"));
        let n = address_bits(p, i.modifiers);
        assert_eq!(
            (m.base, m.index),
            (register(o.memory_base()), register(o.memory_index())),
            "{bytes:02x?}"
        );
        if m.index != 0 {
            assert_eq!(u32::from(m.scale), o.memory_index_scale(), "{bytes:02x?}");
        }
        let mask = u64::MAX >> (64 - n);
        assert_eq!(
            m.target.unwrap_or(m.displacement as u64) & mask,
            o.memory_displacement64() & mask,
            "{bytes:02x?}"
        );
    }
    // The pinned iced fork treats these slots as reserved. Check both the
    // normal profile's interpretation and the reserved-NOP override.
    if o.mnemonic() == iced::Mnemonic::Reservednop && i.mnemonic != "reservednop" {
        match (o.code(), i.mnemonic) {
            (
                Code::Reservednop_rm16_r16_0F0D | Code::Reservednop_rm32_r32_0F0D,
                "prefetch" | "prefetchw" | "prefetchwt1",
            ) => {
                assert!(!i.available);
                assert_eq!(hint_status(&i), Some(HintStatus::InvalidOperand));
                stats.prefetch += 1;
            }
            (Code::Reservednop_rm16_r16_0F18 | Code::Reservednop_rm32_r32_0F18, "prefetchrst2") => {
                assert!(i.available);
                stats.rst2 += 1;
            }
            _ => panic!("{bytes:02x?} {:?}", o.code()),
        }
        let forced = p.with_extensions_hi(p.extensions_hi | FORCE_RESERVED_NOP);
        let (nop, fields) = decode_fields(forced, bytes, ip, true).unwrap();
        assert_eq!(
            (nop.mnemonic, nop.bytes, fields),
            ("reservednop", bytes, vf)
        );
        assert_eq!(hint_status(&nop), Some(HintStatus::Reserved));
        return;
    }
    assert!(i.available, "{} {bytes:02x?} {:?}", p.mode, o.code());
    let name = match o.code() {
        Code::Pushfd | Code::Pushfq | Code::Popfd | Code::Popfq => {
            stats.stack_names += 1;
            let name = if matches!(o.code(), Code::Pushfd | Code::Pushfq) {
                "pushf"
            } else {
                "popf"
            };
            assert_eq!(
                width(&i),
                if matches!(o.code(), Code::Pushfd | Code::Popfd) {
                    32
                } else {
                    64
                }
            );
            assert_eq!(i.mnemonic, name);
            return;
        }
        Code::Via_undoc_F30FA6F8_16 | Code::Via_undoc_F30FA6F8_32 | Code::Via_undoc_F30FA6F8_64 => {
            "xmodexp"
        }
        Code::Via_undoc_F30FA6F0_16 | Code::Via_undoc_F30FA6F0_32 | Code::Via_undoc_F30FA6F0_64 => {
            "montmul2"
        }
        Code::Xstore_alt_16 | Code::Xstore_alt_32 | Code::Xstore_alt_64 => "xrng2",
        Code::Ccs_hash_16 | Code::Ccs_hash_32 | Code::Ccs_hash_64 => "sm3",
        Code::Ccs_encrypt_16 | Code::Ccs_encrypt_32 | Code::Ccs_encrypt_64 => "sm4",
        Code::Xsha512_alt_16 | Code::Xsha512_alt_32 | Code::Xsha512_alt_64 => "xsha384",
        _ => {
            assert!(
                format!("{:?}", o.mnemonic()).eq_ignore_ascii_case(i.mnemonic),
                "{bytes:02x?} {:?} {}",
                o.code(),
                i.mnemonic
            );
            return;
        }
    };
    assert_eq!(i.mnemonic, name);
    stats.vendor_names += 1;
}

fn main() {
    let mut stats = Stats::default();
    for mode in [16, 32, 64] {
        let p = Profile { mode, ..DEFAULT };
        for amd in [false, true] {
            let profile = if amd {
                p.with_options(p.options | AMD_BRANCHES)
                    .with_extensions(p.extensions | SHORT_UD0 | ALT_MOV_CR8)
            } else {
                p
            };
            let reader = CompactDecoder::new(profile).unwrap();
            let options = if amd {
                DecoderOptions::AMD
            } else {
                DecoderOptions::NONE
            };
            for prefix in [
                &[][..],
                &[0x66],
                &[0x67],
                &[0x26],
                &[0x2e],
                &[0xf0],
                &[0xf2],
                &[0xf3],
                &[0x66, 0x67],
                &[0x66, 0xf2],
                &[0xf2, 0x66],
                &[0xf3, 0x66],
                &[0x66, 0xf3],
                &[0x67, 0xf3],
                &[0x66, 0x67, 0xf0],
                &[0xf2, 0xf0],
                &[0xf0, 0xf3],
                &[0xf2, 0xf3],
                &[0xf3, 0xf2],
            ] {
                for map in [&[][..], &[0x0f], &[0x0f, 0x38], &[0x0f, 0x3a]] {
                    let mut buf = [
                        0x25, 0x7f, 0x80, 0x05, 0xfe, 0x3f, 0x48, 0x25, 0xff, 0xee, 0xdd, 0xcc,
                        0x80, 0x7f, 0xfe,
                    ];
                    let n = prefix.len() + map.len();
                    buf[..prefix.len()].copy_from_slice(prefix);
                    buf[prefix.len()..n].copy_from_slice(map);
                    for op in 0..=u8::MAX {
                        buf[n] = op;
                        for mr in (0..=u8::MAX).step_by(if amd { 8 } else { 1 }) {
                            buf[n + 1] = mr;
                            check(&mut stats, &buf, &reader, options);
                        }
                    }
                }
            }
        }
        println!("through mode {mode} {stats:?}");
    }
    assert_eq!(
        stats,
        Stats {
            buffers: 16_809_984,
            positive: 5_661_086,
            branches: 525_016,
            memory: 2_260_995,
            stack_names: 14_670,
            vendor_names: 834,
            prefetch: 3_264,
            rst2: 1_215,
        }
    );
}
