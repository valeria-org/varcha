//! AVX10.3 CVT_BF16 and VPINTERLEAVE. See ACE v2 §§3 and 5.
#[cfg(all(feature = "encode", feature = "format"))]
mod avx3_gnu;
use varcha_core::{Error, Instruction, Operand, Profile, Summary, Target};
use varcha_x86::*;

fn profile(mode: u32) -> Profile {
    Profile::new(Target::X86, mode)
        .with_options(STRICT_ENCODING)
        .with_extensions_hi(AVX10 | AVX10_3)
}

fn verify(i: &Instruction<'_>) {
    assert!(i.available);
    assert_eq!(avx10_version(i), Some(3));
    let options = evex_options(i).unwrap();
    let merge = options.mask != 0 && !options.zeroing;
    let triple = i.mnemonic.starts_with("vpinterleave")
        || i.mnemonic.starts_with("vcvtbias")
        || i.mnemonic.starts_with("vcvt2");
    let reads = (if triple { 6 } else { 2 }) | u8::from(merge);
    assert_eq!(
        (i.effects.reads, i.effects.writes),
        (reads, 1),
        "{}",
        i.mnemonic
    );
    assert_eq!(
        i.effects.written | i.effects.read | i.effects.cleared | i.effects.undefined,
        0
    );
    assert_eq!(
        decode_summary(i.profile, i.bytes, i.ip, 0, true),
        Ok(Summary::from_instruction(i, 0))
    );
    #[cfg(feature = "encode")]
    {
        let ops = i.operands();
        let made = match (AvxConvert::of(i), AvxInterleave::of(i)) {
            (Some(k), None) => k.build(i.profile, width(i), ops, options),
            (None, Some(k)) => k.build(i.profile, width(i), ops, options),
            _ => panic!("{}", i.mnemonic),
        }
        .unwrap();
        assert_eq!(
            (made.code, made.modifiers, made.effects),
            (i.code, i.modifiers, i.effects)
        );
        let mut out = [0; 15];
        let n = encode(&made, i.ip, &mut out).unwrap();
        assert_eq!(&out[..n], i.bytes);
    }
}

#[cfg(all(feature = "encode", feature = "format"))]
#[test]
#[ignore = "set VARCHA_BINUTILS_I386 to gas/testsuite/gas/i386"]
fn binutils_i386_files_avx10_3() {
    avx3_gnu::check("cvt-bf16", 264, 108, verify);
    // Only the two high-half variants are present in this GNU revision.
    avx3_gnu::check("vpinterleave", 30, 12, verify);
}

#[test]
fn conversions_and_all_four_interleaves() {
    // Encodings and operand widths from ACE v2. Each row has a register
    // and a memory form for each of the three lengths.
    let rows = [
        (0xf2, 0xef, 0x74, "vcvt2bf162bf8"),
        (0xf5, 0xef, 0x74, "vcvt2bf162bf8s"),
        (0xf5, 0xef, 0x18, "vcvt2bf162hf8"),
        (0xf5, 0xef, 0x1b, "vcvt2bf162hf8s"),
        (0xf5, 0xef, 0x16, "vcvt2bf162uf8"),
        (0xf5, 0xef, 0x17, "vcvt2bf162uf8s"),
        (0xf2, 0xec, 0x74, "vcvtbiasbf162bf8"),
        (0xf5, 0xec, 0x74, "vcvtbiasbf162bf8s"),
        (0xf5, 0xec, 0x18, "vcvtbiasbf162hf8"),
        (0xf5, 0xec, 0x1b, "vcvtbiasbf162hf8s"),
        (0xf2, 0xfe, 0x74, "vcvtbf162bf8"),
        (0xf5, 0xfe, 0x74, "vcvtbf162bf8s"),
        (0xf5, 0xfe, 0x18, "vcvtbf162hf8"),
        (0xf5, 0xfe, 0x1b, "vcvtbf162hf8s"),
        (0xf5, 0xfe, 0x16, "vcvtbf162uf8"),
        (0xf5, 0xfe, 0x17, "vcvtbf162uf8s"),
        (0xf5, 0xff, 0x1f, "vcvtbf82bf16"),
        (0xf5, 0x7f, 0x1f, "vcvthf82bf16"),
        (0xf6, 0x6d, 0x60, "vpinterleavelb"),
        (0xf6, 0x6d, 0x61, "vpinterleavelw"),
        (0xf6, 0x6d, 0x68, "vpinterleavehb"),
        (0xf6, 0x6d, 0x69, "vpinterleavehw"),
    ];
    for mode in [16, 32, 64] {
        let mut shapes = std::collections::BTreeSet::new();
        let p = profile(mode);
        for (map, p1, op, name) in rows {
            let widen = name.ends_with("2bf16");
            let narrow = name.starts_with("vcvtbf162") || name.starts_with("vcvtbias");
            let interleave = name.starts_with("vpinterleave");
            for ll in 0..3 {
                let bits = 128u16 << ll;
                let dst = if narrow { (bits / 2).max(128) } else { bits };
                let source = if widen { bits / 2 } else { bits };
                let mut raw = [0x62, map, p1, 0x0b | (ll << 5), op, 0xcb];
                let (i, _) = decode_fields(p, &raw, 0, true).unwrap();
                verify(&i);
                assert_eq!((i.mnemonic, width(&i)), (name, bits));
                assert_eq!(AvxInterleave::of(&i).is_some(), interleave);
                assert_eq!(AvxConvert::of(&i).is_some(), !interleave);
                let reg = |idx, width| {
                    match width {
                        128 => Register::xmm(idx),
                        256 => Register::ymm(idx),
                        512 => Register::zmm(idx),
                        _ => panic!(),
                    }
                    .unwrap()
                    .operand()
                };
                let args = i.operands();
                assert_eq!(args[0], reg(1, dst));
                if args.len() == 3 {
                    assert_eq!(args[1], reg(2, bits));
                }
                assert_eq!(args.last(), Some(&reg(3, source.max(128))));
                shapes.insert((i.code, false));
                for hi in [AVX10, AVX10_3, AVX10 | AVX10_2 | AVX10_1_AUX | AVX10_2_AUX] {
                    let q = p.with_extensions_hi(hi);
                    let (disabled, _) = decode_fields(q, &raw, 0, true).unwrap();
                    assert_eq!(disabled.code, i.code);
                    assert!(!disabled.available);
                    #[cfg(feature = "encode")]
                    assert_eq!(encode(&disabled, 0, &mut [0; 15]), Err(Error::Profile));
                }
                raw[3] |= 0x10;
                assert!(decode_fields(p, &raw, 0, true).is_err());
                let mut mem = [0x62, map, p1, 0x8b | (ll << 5), op, 0x4b, 0x80];
                let (i, _) = decode_fields(p, &mem, 0, true).unwrap();
                verify(&i);
                shapes.insert((i.code, true));
                let Some(Operand::Mem(m)) = i.operands().last() else {
                    panic!()
                };
                assert_eq!(
                    (m.width, m.displacement),
                    (source, -128 * i64::from(source / 8))
                );
                mem[3] |= 0x10;
                if interleave || widen {
                    assert!(decode_fields(p, &mem, 0, true).is_err());
                } else {
                    let (i, _) = decode_fields(p, &mem, 0, true).unwrap();
                    verify(&i);
                    let Some(Operand::Mem(m)) = i.operands().last() else {
                        panic!()
                    };
                    assert_eq!((m.width, m.displacement), (16, -256));
                }
            }
        }
        assert_eq!(shapes.len(), 132);
    }
}

#[test]
fn same_slots_as_half_conversions_use_w_to_select_the_revision() {
    for (p0, op) in [(0xf2, 0x74), (0xf5, 0x74), (0xf5, 0x18), (0xf5, 0x1b)] {
        for p1 in [0x6c, 0x7e, 0x6f] {
            let half = [0x62, p0, p1, 0x48, op, 0xc1];
            let bf = [0x62, p0, p1 | 0x80, 0x48, op, 0xc1];
            let p = DEFAULT.with_extensions_hi(AVX10_1_AUX);
            let (h, _) = decode_fields(p, &half, 0, true).unwrap();
            let (b, _) = decode_fields(p, &bf, 0, true).unwrap();
            assert!(h.available);
            assert!(!b.available);
            assert_eq!(avx10_version(&h), Some(2));
            assert_eq!(avx10_version(&b), Some(3));
            assert_ne!(h.code, b.code);
            assert_ne!(AvxConvert::of(&h), AvxConvert::of(&b));
            assert_eq!(h.mnemonic.replace("ph2", "bf162"), b.mnemonic);
            let (enabled, _) = decode_fields(profile(64), &bf, 0, true).unwrap();
            verify(&enabled);
        }
    }
}

#[test]
fn field_validation_and_partial_streams() {
    let p = profile(64);
    for raw in [
        [0x62, 0xf6, 0x6d, 0x68, 0x60, 0xc1], // interleave LL=3
        [0x62, 0xf6, 0xed, 0x08, 0x60, 0xc1], // interleave W1
        [0x62, 0xf6, 0x6d, 0x88, 0x69, 0xc1], // zeroing without mask
        [0x62, 0xf5, 0xef, 0x08, 0x1f, 0xc1], // unused vvvv
        [0x62, 0xf5, 0xfe, 0x00, 0x16, 0xc1], // unused V'
        [0x62, 0xf5, 0xff, 0x18, 0x1f, 0x01], // FP8 widening cannot broadcast
        [0x62, 0xf5, 0xee, 0x08, 0x17, 0xc1], // UF8 has no vvvv with F3
        [0x62, 0xf5, 0xec, 0x08, 0x16, 0xc1], // no biased UF8
        [0x62, 0xf2, 0xfe, 0x58, 0x74, 0xc1], // register with b set
    ] {
        assert!(decode_fields(p, &raw, 0, true).is_err(), "{raw:02x?}");
        assert!(decode_summary(p, &raw, 0, 0, true).is_err());
    }
    for raw in [
        [0x62, 0xf6, 0x6d, 0x48, 0x60, 0x4b, 0x7f],
        [0x62, 0xf5, 0xff, 0x48, 0x1f, 0x4b, 0x7f],
        [0x62, 0xf2, 0xec, 0x48, 0x74, 0x4b, 0x7f],
    ] {
        for n in 0..raw.len() {
            assert!(matches!(
                decode_fields(p, &raw[..n], 0, true),
                Err(Error::Truncated)
            ));
            assert!(matches!(
                decode_summary(p, &raw[..n], 0, 0, false),
                Err(Error::NeedMore(_))
            ));
        }
    }
}

#[cfg(feature = "encode")]
#[test]
fn editing_rechecks_widths_masks_and_profile() {
    let p = profile(64);
    let dst = Register::zmm(20).unwrap().operand();
    let left = Register::zmm(27).unwrap().operand();
    let right = Register::zmm(31).unwrap().operand();
    let narrow = Register::ymm(31).unwrap().operand();
    let interleave = AvxInterleave::LowWords;
    let opts = EvexOptions {
        mask: 5,
        zeroing: true,
        ..Default::default()
    };
    let i = interleave.build(p, 512, &[dst, left, right], opts).unwrap();
    assert!(exact(&i, &[dst, left, narrow]).is_err());
    assert!(
        interleave
            .build(
                p,
                512,
                &[dst, left, right],
                EvexOptions {
                    rounding: Some(Rounding::Sae),
                    ..opts
                }
            )
            .is_err()
    );
    let mem = Operand::Mem(Register::RAX.memory(32, 16));
    let full = Operand::Mem(Register::RAX.memory(64, 512));
    assert!(
        interleave
            .build(
                p,
                512,
                &[dst, left, mem],
                EvexOptions {
                    broadcast: true,
                    ..opts
                }
            )
            .is_err()
    );
    let edited = exact(&i, &[dst, left, full]).unwrap();
    let mut out = [0; 15];
    let n = encode(&edited, 0, &mut out).unwrap();
    assert_eq!(out[n - 1], 1);
    let (fresh, _) = decode_fields(p, &out[..n], 0, true).unwrap();
    verify(&fresh);
    assert_eq!(fresh.operands(), edited.operands());
    let op = AvxConvert::Cvtbf162uf8s;
    assert!(op.build(p, 512, &[dst, left], opts).is_err());
    let made = op
        .build(
            p,
            512,
            &[narrow, mem],
            EvexOptions {
                broadcast: true,
                ..opts
            },
        )
        .unwrap();
    assert!(exact(&made, &[narrow, full]).is_err());
    let mut unavailable = made;
    unavailable.profile = DEFAULT.with_extensions_hi(AVX10 | AVX10_2 | AVX10_2_AUX);
    assert_eq!(encode(&unavailable, 0, &mut out), Err(Error::Profile));
    let n = encode(&made, 0, &mut out).unwrap();
    assert_eq!(out[n - 1], 16);
    let (fresh, _) = decode_fields(p, &out[..n], 0, true).unwrap();
    verify(&fresh);
    assert_eq!(fresh.operands(), made.operands());
}
