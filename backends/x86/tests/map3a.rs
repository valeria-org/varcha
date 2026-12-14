//! Independent LLVM MC 21.1 vectors and hand-picked reserved combinations.
use varcha_core::Error;
#[cfg(feature = "encode")]
use varcha_core::Operand;
use varcha_x86::*;

fn bytes(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn profiles_streams_fields_access_and_reconstruction() {
    for (hex, name, features, reads, writes) in [
        ("0f3a0fcd07", "palignr", SSSE3 | MMX, 7, 1),
        ("66450f3adfe1a3", "aeskeygenassist", AES, 6, 1),
        ("450f3accd105", "sha1rnds4", SHA, 7, 1),
        ("66450f3a44d101", "pclmulqdq", PCLMULQDQ, 7, 1),
        ("f30f3af0c001", "hreset", HRESET, 0, 0),
        ("c443fbf0ea05", "rorx", BMI2, 6, 1),
        ("c4437960e885", "vpcmpestrm", AVX, 7, 0),
        ("c4e37932fa23", "kshiftlb", AVX512F | AVX512DQ, 6, 1),
        ("c4e3f931e863", "kshiftrq", AVX512F | AVX512BW, 6, 1),
        ("c4e349deef0b", "vsm3rnds2", SM3 | AVX, 15, 1),
        ("c4c35d485dfe13", "vpermil2ps", XOP | AVX, 30, 1),
        ("c4c3dd485dfe13", "vpermil2ps", XOP | AVX, 30, 1),
        ("c443114ac490", "vblendvps", AVX, 14, 1),
        ("c443216a5508c0", "vfmaddss", FMA4 | AVX, 14, 1),
        ("c443a16a5508c0", "vfmaddss", FMA4 | AVX, 14, 1),
        (
            "62c365b371758005",
            "vpshldd",
            AVX512F | AVX512VL | AVX512VBMI2,
            14,
            1,
        ),
        ("6223e5c725f996", "vpternlogq", AVX512F, 15, 1),
        ("6283054044ec11", "vpclmulqdq", AVX512F | VPCLMULQDQ, 14, 1),
        ("6253dd52ce6580a5", "vgf2p8affineqb", AVX512F | GFNI, 15, 1),
        (
            "62d37c0c6655800b",
            "vfpclassph",
            AVX512F | AVX512FP16 | AVX512VL,
            6,
            1,
        ),
        ("62935616c2db9b", "vcmpsh", AVX512F | AVX512FP16, 14, 1),
        ("62a37d1c1de638", "vcvtps2ph", AVX512F, 7, 1),
        ("62837d4f39f803", "vextracti32x4", AVX512F, 7, 1),
        ("62c37d08156a8043", "vpextrw", AVX512F | AVX512BW, 6, 1),
        ("62a3fd4f01ca07", "vpermpd", AVX512F, 7, 1),
    ] {
        let raw = bytes(hex);
        let p = DEFAULT.with_options(features).with_extensions_hi(0);
        let (i, fields) = decode_fields(p, &raw, 0, true).unwrap_or_else(|e| panic!("{hex} {e:?}"));
        assert_eq!(i.mnemonic, name);
        assert!(i.available);
        assert_eq!(i.bytes, raw);
        assert_eq!(i.code >> 30, 2);
        assert_eq!(fields.modrm, Some(fields.opcode.offset + 1));
        assert_eq!(
            fields.immediate,
            Some(Span {
                offset: raw.len() as u8 - 1,
                len: 1
            })
        );
        assert_eq!(
            (i.effects.reads, i.effects.writes),
            (reads, writes),
            "{name}"
        );
        let flags = if writes == 0 && name == "vpcmpestrm" {
            (CF | OF | SF | ZF, AF | PF)
        } else {
            (0, 0)
        };
        assert_eq!((i.effects.written, i.effects.cleared), flags);
        for n in 0..raw.len() {
            assert!(
                matches!(
                    decode_fields(p, &raw[..n], 0, false),
                    Err(Error::NeedMore(_))
                ),
                "{hex} {n}"
            );
            assert_eq!(
                decode_fields(p, &raw[..n], 0, true).unwrap_err(),
                Error::Truncated
            );
        }
        let mut required = features;
        while let Some(bit) = required.checked_ilog2() {
            let disabled = p.with_options(features & !(1 << bit));
            let (j, _) = decode_fields(disabled, &raw, 0, true).unwrap();
            assert_eq!(i.code, j.code);
            assert!(!j.available, "{name}");
            #[cfg(feature = "encode")]
            assert_eq!(encode(&j, 0, &mut []), Err(Error::Profile));
            required ^= 1 << bit;
        }
        #[cfg(feature = "encode")]
        for candidate in [
            i,
            exact(&i, i.operands()).unwrap(),
            from_code(p, i.code, i.modifiers, i.operands()).unwrap(),
        ] {
            let mut out = [0xdd; 15];
            let n = raw.len();
            assert_eq!(
                encode(&candidate, 0, &mut out[..n - 1]),
                Err(Error::Capacity(n))
            );
            assert_eq!(out, [0xdd; 15]);
            assert_eq!(encode_fields(&candidate, 0, &mut out[..n]), Ok((n, fields)));
            assert_eq!(out[..n], raw);
        }
    }
}

#[test]
fn carryless_multiply_profiles_follow_the_encoding() {
    // Intel's VEX.128 operation uses the original PCLMULQDQ bit, while
    // VEX.256 requires VPCLMULQDQ in addition to AVX. EVEX uses AVX-512.
    for (hex, bits, required) in [
        ("c4e37944c111", 128, PCLMULQDQ | AVX),
        ("c4e37d44c111", 256, VPCLMULQDQ | AVX),
        ("62f37d0844c111", 128, VPCLMULQDQ | AVX512F | AVX512VL),
        ("62f37d2844c111", 256, VPCLMULQDQ | AVX512F | AVX512VL),
        ("62f37d4844c111", 512, VPCLMULQDQ | AVX512F),
    ] {
        for mode in [16, 32, 64] {
            for rm in [0xc1, 0x01] {
                let mut raw = bytes(hex);
                let field = raw.len() - 2;
                raw[field] = rm;
                let mut p = DEFAULT.with_options(required).with_extensions_hi(0);
                p.mode = mode;
                let (i, _) = decode_fields(p, &raw, 0, true).unwrap();
                assert!(i.available);
                assert_eq!(width(&i), bits);
                let features = if raw[0] == 0xc4 {
                    required & !AVX | AVX2
                } else {
                    required
                };
                assert!(
                    decode_fields(p.with_options(features), &raw, 0, true)
                        .unwrap()
                        .0
                        .available
                );
                let mut mask = required;
                while let Some(bit) = mask.checked_ilog2() {
                    let disabled = p.with_options(required & !(1 << bit));
                    let (j, _) = decode_fields(disabled, &raw, 0, true).unwrap();
                    assert_eq!(j.code, i.code);
                    assert!(!j.available, "{hex} {mode} {bit}");
                    #[cfg(feature = "encode")]
                    {
                        assert_eq!(encode(&j, 0, &mut []), Err(Error::Profile));
                        let prefix =
                            evex_options(&i).map_or(VectorEncoding::Vex, VectorEncoding::Evex);
                        assert_eq!(
                            Simd3a::Pclmulqdq
                                .build(disabled, prefix, bits, i.operands())
                                .unwrap_err(),
                            Error::Profile
                        );
                    }
                    mask ^= 1 << bit;
                }
            }
        }
    }
}

#[test]
fn byte_fields_and_mode_restrictions() {
    for hex in [
        "f30f3af0c101", // HRESET has a fixed ModRM
        "f30f3af00001",
        "c4e379323a23",     // KSHIFT must have an opmask register source
        "c4e37d32fa23",     // L=1
        "c4e36932fa23",     // reserved vvvv
        "6283054144ec11",   // VPCLMULQDQ has no mask
        "62d37c8c6655800b", // mask destination cannot be zeroed
        "62c37d09156a8043", // VPEXTRW has no mask
        "62c37d28156a8043", // reserved length
        "62c365b371f580",   // register source cannot broadcast or suppress exceptions
        "62c37dcd396a8003", // zeroing on a memory destination
        "6253ddd2cee580a5", // register GFNI does not accept SAE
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
    for mode in [16, 32, 64] {
        let mut profile = DEFAULT;
        profile.mode = mode;
        let (i, _) = decode_fields(profile, &[0xc4, 0xe3, 0xfb, 0xf0, 0xea, 5], 0, true).unwrap();
        assert_eq!(width(&i), if mode == 64 { 64 } else { 32 });
        let (i, _) =
            decode_fields(profile, &[0xc4, 0xe3, 0x71, 0x4a, 0xc4, 0x9f], 0, true).unwrap();
        assert_eq!(
            i.operands[3],
            Register::xmm(if mode == 64 { 9 } else { 1 })
                .unwrap()
                .operand()
        );
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 15];
            assert_eq!(encode(&i, 0, &mut out), Ok(6));
            assert_eq!(out[5], if mode == 64 { 0x90 } else { 0x10 });
        }
    }
}
#[cfg(feature = "encode")]
#[test]
fn controls_after_rip_operands_are_included_in_target_and_edit_checks() {
    for (hex, index, last, new_value, encoded) in [
        ("c463e1490d200000008c", 3, 4, 0xf, 0x8f),
        ("626365d7253d2000000096", 2, 3, 0xff, 0xff),
    ] {
        let raw = bytes(hex);
        let (mut i, fields) = decode_fields(DEFAULT, &raw, 0x1000, true).unwrap();
        let Operand::Mem(m) = i.operands[index] else {
            panic!()
        };
        assert_eq!(m.target, Some(0x1020 + raw.len() as u64));
        i.operands[last] = Operand::Imm(new_value);
        let mut out = [0; 15];
        let (n, f) = encode_fields(&i, 0x1020, &mut out).unwrap();
        assert_eq!(f, fields);
        assert_eq!(out[n - 1], encoded);
        assert_eq!(&out[n - 5..n - 1], &[0; 4]);
        let (back, _) = decode_fields(DEFAULT, &out[..n], 0x1020, true).unwrap();
        let Operand::Mem(back_mem) = back.operands[index] else {
            panic!()
        };
        assert_eq!(m.target, back_mem.target);
        let original = out;
        i.operands[last] = Operand::Imm(new_value + 1);
        assert_eq!(encode(&i, 0, &mut out), Err(Error::Range));
        assert_eq!(out, original);
        i.operands[last] = Operand::Imm(new_value);
        assert_eq!(encode(&i, 1 << 40, &mut []), Err(Error::Range));
    }
}
#[cfg(feature = "encode")]
#[test]
fn typed_selection_uses_the_requested_encoding_and_memory_source() {
    use Simd3a::*;
    use VectorEncoding::*;
    for (hex, op) in [
        ("0f3a0fcd07", Palignr),
        ("c443fbf0ea05", Rorx),
        ("f30f3af0c001", Hreset),
        ("c4e37932fa23", Kshiftl),
        ("c4e3f931e863", Kshiftr),
        ("62c365b371758005", Pshldd),
        ("c4c35d485dfe13", Permil2ps),
        ("c4c3dd485dfe13", Permil2ps),
        ("c443216a5508c0", Fma4(FmaOp::Add, FloatShape::Ss)),
        ("c443a16a5508c0", Fma4(FmaOp::Add, FloatShape::Ss)),
        ("62935616c2db9b", Cmpsh),
        ("62a37d1c1de638", Cvtps2ph),
        ("62837d4f39f803", Extracti32x4),
        ("66480f3a61cd12", Pcmpestri64),
    ] {
        let raw = bytes(hex);
        let (i, _) = decode_fields(DEFAULT, &raw, 0, true).unwrap();
        let encoding = match raw[0] {
            0xc4 => Vex,
            0x62 => Evex(evex_options(&i).unwrap()),
            _ => Legacy,
        };
        let j = op
            .build(DEFAULT, encoding, width(&i), i.operands())
            .unwrap();
        assert_eq!(
            (j.code, j.modifiers, j.effects),
            (i.code, i.modifiers, i.effects)
        );
    }
    let xmm = Register::xmm(0).unwrap().operand();
    let mm = Register::mm(0).unwrap().operand();
    let k = Register::opmask(0).unwrap().operand();
    let e = Evex(EvexOptions::default());
    let imm = Operand::Imm(3);
    assert!(Kshiftl.build(DEFAULT, Vex, 16, &[k, mm, imm]).is_err());
    assert!(Rorx.build(DEFAULT, Vex, 64, &[mm, mm, imm]).is_err());
    assert!(Palignr.build(DEFAULT, Legacy, 64, &[mm, k, imm]).is_err());
    assert!(
        Round(FloatShape::Ps)
            .build(DEFAULT, e, 128, &[xmm, xmm, imm])
            .is_err()
    );
    assert!(
        Rndscale(FloatShape::Ps)
            .build(DEFAULT, Vex, 128, &[xmm, xmm, imm])
            .is_err()
    );
    assert!(
        Mpsadbw
            .build(
                DEFAULT.with_extensions_hi(AVX10),
                e,
                128,
                &[xmm, xmm, xmm, imm]
            )
            .is_err()
    );
    assert!(
        Mpsadbw
            .build(DEFAULT, e, 128, &[xmm, xmm, xmm, imm])
            .is_ok()
    );
    assert!(
        Fma4(FmaOp::AddSub, FloatShape::Ss)
            .build(DEFAULT, Vex, 128, &[xmm; 4])
            .is_err()
    );
    assert!(
        Permil2pd
            .build(DEFAULT, Vex, 128, &[xmm, xmm, xmm, xmm, Operand::Imm(16)])
            .is_err()
    );
    assert!(Register::mm(8).is_err());
}

#[cfg(feature = "format")]
#[test]
fn intel_and_att_control_placement() {
    use varcha_core::Syntax;
    for (hex, intel, gas) in [
        (
            "62935616c2db9b",
            "vcmpsh k3{k6}, xmm21, xmm27, {sae}, 0x9b",
            "vcmpsh $0x9b, {sae}, %xmm27, %xmm21, %k3{%k6}",
        ),
        (
            "62d37c0c6655800b",
            "vfpclassph k2{k4}, xmmword ptr [r13 - 0x800], 0xb",
            "vfpclassphx $0xb, -0x800(%r13), %k2{%k4}",
        ),
        (
            "0f3a0fcd07",
            "palignr mm1, mm5, 7",
            "palignr $7, %mm5, %mm1",
        ),
    ] {
        let raw = bytes(hex);
        let (i, _) = decode_fields(DEFAULT, &raw, 0, true).unwrap();
        for (syntax, expected) in [(Syntax::Intel, intel), (Syntax::Gas, gas)] {
            let mut s = String::new();
            format(&i, syntax, &mut s).unwrap();
            assert_eq!(s, expected);
        }
    }
}
