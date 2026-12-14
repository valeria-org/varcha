//! LLVM MC 21.1 examples and independent invalid/edited records.
use varcha_core::{Error, Operand, Profile, Target};
use varcha_x86::*;

fn bytes(s: &str) -> Vec<u8> {
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn profiles_access_and_field_spans() {
    for (hex, name, features, reads, writes) in [
        ("62c27fc79a767f", "v4fmaddps", AVX5124FMAPS, 7, 1),
        ("62c27f87ab767f", "v4fnmaddss", AVX5124FMAPS, 7, 1),
        ("62c23f47524e7f", "vp4dpwssd", AVX5124VNNIW, 7, 1),
        ("62a27d1cc8f0", "vexp2ps", AVX512ER, 3, 1),
        ("62225513cbcb", "vrcp28ss", AVX512ER, 7, 1),
        ("62b20f4068f5", "vp2intersectd", AVX512VP2INTERSECT, 6, 1),
        ("62427d439074a57f", "vpgatherdd", 0, 3, 1),
        ("62427d42a174a580", "vpscatterqd", 0, 2, 1),
        ("62d27d45c654e67f", "vgatherpf1dps", AVX512PF, 0, 0),
        ("6292fd44c66c7e80", "vscatterpf0dpd", AVX512PF, 0, 0),
        ("62d14dd4724e7fff", "vprold", 0, 6, 1),
        ("62b10c12c2dd11", "vcmpps", 0, 14, 1),
        ("6281cd42c6dc17", "vshufpd", 0, 15, 1),
        ("62c1b6507bff", "vcvtusi2ss", 0, 6, 1),
        ("62824d40dcdc", "vaesenc", VAES, 6, 1),
        ("62824d22cfdc", "vgf2p8mulb", GFNI | AVX512VL, 7, 1),
        ("62b1454073fe0d", "vpslldq", AVX512BW, 6, 1),
        ("62c11d00c4de03", "vpinsrw", AVX512BW, 14, 1),
        ("62317d08c5f303", "vpextrw", AVX512BW, 6, 1),
        ("62f16c0b57ca", "vxorps", AVX512VL | AVX512DQ, 1, 1),
        ("62f16c8b57ca", "vxorps", AVX512VL | AVX512DQ, 0, 1),
    ] {
        let raw = bytes(hex);
        let features = features | AVX512F;
        let p = DEFAULT.with_options(features).with_extensions_hi(0);
        let (i, f) = decode_fields(p, &raw, 0, true).unwrap();
        assert_eq!(i.mnemonic, name);
        assert!(i.available);
        assert_eq!(i.bytes, raw);
        assert_eq!(
            (i.effects.reads, i.effects.writes),
            (reads, writes),
            "{name}"
        );
        assert_eq!(f.modrm, Some(5));
        assert_eq!(
            f.sib.is_some(),
            name.contains("gather") || name.contains("scatter")
        );
        if matches!(i.operands().last(), Some(Operand::Imm(_))) {
            assert_eq!(
                f.immediate,
                Some(Span {
                    offset: raw.len() as u8 - 1,
                    len: 1
                })
            );
        }
        for n in 0..raw.len() {
            assert!(
                matches!(
                    decode_fields(p, &raw[..n], 0, false),
                    Err(Error::NeedMore(_))
                ),
                "{name} {n}"
            );
            assert_eq!(
                decode_fields(p, &raw[..n], 0, true).unwrap_err(),
                Error::Truncated
            );
        }
        let mut mask = features;
        while let Some(bit) = mask.checked_ilog2() {
            let (j, _) =
                decode_fields(p.with_options(features & !(1 << bit)), &raw, 0, true).unwrap();
            assert_eq!(j.code, i.code);
            assert!(!j.available, "{name} {bit}");
            #[cfg(feature = "encode")]
            assert_eq!(encode(&j, 0, &mut []), Err(Error::Profile));
            mask ^= 1 << bit;
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0xdd; 15];
            let j = from_code(p, i.code, i.modifiers, i.operands()).unwrap();
            assert_eq!(
                encode(&j, 0, &mut out[..raw.len() - 1]),
                Err(Error::Capacity(raw.len()))
            );
            assert_eq!(out, [0xdd; 15]);
            assert_eq!(encode_fields(&j, 0, &mut out), Ok((raw.len(), f)));
            assert_eq!(&out[..raw.len()], raw);
        }
    }
}

#[test]
fn reserved_fields_and_vsib() {
    for hex in [
        "62f27d49900480",       // alias with destination
        "62f27d49910480",       // same index number, different vector width
        "62f27d48900488",       // mask required
        "62f27dc9900488",       // no zeroing for gather
        "62f27d59900488",       // no broadcast
        "62f27549900488",       // reserved low V bits
        "62f27d499001",         // no SIB
        "62f27d49a2c0",         // scatter requires memory
        "62f27d49c60d00000000", // cannot prefetch relative to RIP
        "62f27d29c60c88",       // prefetch requires 512 bits
        "62f27d49c61c88",       // reserved prefetch group
        "62c27fc79af6",         // 4FMAPS must use memory
        "62b20f4168f5",         // no writemask for VP2INTERSECT
        "62824d41dcdc",         // no writemask for VAES
        "62f17c2812d3",         // VMOVHLPS requires VL=128
        "62b10c92c2dd11",       // comparison cannot zero
        "62b1454173fe0d",       // byte shift cannot use mask
        "62f17d08c51003",       // VPEXTRW register-only source
    ] {
        assert!(
            decode_fields(
                DEFAULT.with_options(DEFAULT.options | varcha_x86::STRICT_ENCODING),
                &bytes(hex),
                0,
                true
            )
            .is_err(),
            "{hex}"
        );
    }
    let raw = bytes("6762f27d099054a101");
    let p = Profile::new(Target::X86, 16).with_options(ALL_FEATURES);
    assert!(
        decode_fields(
            p.with_options(p.options | varcha_x86::STRICT_ENCODING),
            &raw[1..],
            0,
            true
        )
        .is_err()
    );
    assert!(!decode_fields(p, &raw[1..], 0, true).unwrap().0.available);
    let (i, _) = decode_fields(p, &raw, 0, true).unwrap();
    let Operand::Mem(m) = i.operands[1] else {
        panic!()
    };
    assert_eq!(
        (m.base, m.index, m.scale, m.displacement),
        (Register::ECX.id(), Register::xmm(4).unwrap().id(), 4, 4)
    );
    #[cfg(feature = "encode")]
    {
        let j = Evex38::PGATHERDD
            .build(p, 128, i.operands(), evex_options(&i).unwrap())
            .unwrap();
        assert_eq!(j.modifiers, i.modifiers);
        assert_eq!(encode(&j, 0, &mut []), Err(Error::Capacity(9)));
    }
}

#[test]
fn ignored_rounding_for_exact_integer_to_f64() {
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode).with_options(ALL_FEATURES);
        for (opcode, src, bits) in [
            (0x2a, 0x4f, 128),
            (0x7b, 0x4f, 128),
            (0x7a, 0x7e, 512),
            (0xe6, 0x7e, 512),
        ] {
            for ll in 0..4 {
                let raw = [0x62, 0xf1, src, 0x18 | ll << 5, opcode, 0xd3];
                let (i, _) = decode_fields(p, &raw, 0, true).unwrap();
                assert_eq!(i.bytes, raw);
                assert_eq!(width(&i), bits);
                assert_eq!(evex_options(&i).unwrap().rounding, None);
                #[cfg(feature = "encode")]
                {
                    let mut out = [0; 6];
                    assert_eq!(encode(&i, 0, &mut out), Ok(6));
                    assert_eq!(out[3], if bits == 128 { 8 } else { 0x48 });
                    let mut edited = i;
                    edited.modifiers |= 1 << 21;
                    assert!(encode(&edited, 0, &mut []).is_err());
                }
            }
        }
    }
}

#[cfg(feature = "encode")]
#[test]
fn typed_selection_and_edits() {
    for (hex, op) in [
        ("62d14dd4724e7fff", Evex0f::PROLD),
        ("62b10c12c2dd11", Evex0f::CMPPS),
        ("6281cd42c6dc17", Evex0f::SHUFPD),
        ("62c1b6507bff", Evex0f::CVTUSI2SS),
        ("62b1454073fe0d", Evex0f::PSLLDQ),
        ("62c11d00c4de03", Evex0f::PINSRW),
        ("62317d08c5f303", Evex0f::PEXTRW),
    ] {
        let raw = bytes(hex);
        let (i, _) = decode_fields(DEFAULT, &raw, 0, true).unwrap();
        let mut j = op
            .build(DEFAULT, width(&i), i.operands(), evex_options(&i).unwrap())
            .unwrap();
        assert_eq!(
            (i.code, i.modifiers, i.effects),
            (j.code, j.modifiers, j.effects)
        );
        let last = i.operands().len() - 1;
        if matches!(i.operands[last], Operand::Imm(_)) {
            j.operands[last] = Operand::Imm(256);
            assert_eq!(encode(&j, 0, &mut []), Err(Error::Range));
        }
    }
    for (hex, op) in [
        ("62427d439074a57f", Evex38::PGATHERDD),
        ("62427d42a174a580", Evex38::PSCATTERQD),
        ("62d27d45c654e67f", Evex38::GATHERPF1DPS),
        ("6292fd44c66c7e80", Evex38::SCATTERPF0DPD),
        ("62f27d49a20488", Evex38::SCATTERDPS),
        ("62f27d49c60c88", Evex38::GATHERPF0DPS),
    ] {
        let raw = bytes(hex);
        let (i, _) = decode_fields(DEFAULT, &raw, 0, true).unwrap();
        let mut j = op
            .build(DEFAULT, width(&i), i.operands(), evex_options(&i).unwrap())
            .unwrap();
        assert_eq!(
            (i.code, i.modifiers, i.effects),
            (j.code, j.modifiers, j.effects)
        );
        let idx = usize::from(matches!(i.operands[0], Operand::Reg(_)));
        let Operand::Mem(m) = i.operands[idx] else {
            panic!()
        };
        for bad in [
            varcha_core::Memory {
                width: m.width,
                target: Some(0x1000),
                ..Default::default()
            },
            varcha_core::Memory {
                width: m.width,
                index: Register::RCX.id(),
                ..Default::default()
            },
            varcha_core::Memory {
                width: m.width,
                ..Default::default()
            },
        ] {
            j.operands[idx] = Operand::Mem(bad);
            assert!(
                op.build(DEFAULT, width(&i), j.operands(), evex_options(&i).unwrap())
                    .is_err()
            );
            assert!(exact(&i, j.operands()).is_err());
            assert!(from_code(DEFAULT, i.code, i.modifiers, j.operands()).is_err());
            assert_eq!(encode(&j, 0, &mut []), Err(Error::Operand));
            let mut out = [0xdd; 15];
            assert_eq!(encode(&j, 0, &mut out), Err(Error::Operand));
            assert_eq!(out, [0xdd; 15]);
        }
    }
}
