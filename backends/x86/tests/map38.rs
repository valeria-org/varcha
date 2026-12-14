//! LLVM MC 21.1 examples, independent of the optional external corpus.
use varcha_core::{Error, Operand};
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
fn vectors_access_profiles_and_reconstruction() {
    for (hex, name, features, reads, writes) in [
        ("66450f3800c2", "pshufb", SSSE3, 3, 1),
        ("66440f38325310", "pmovzxbq", SSE41, 2, 1),
        ("66410f381765e0", "ptest", SSE41, 3, 0),
        ("c4c27d0ee5", "vtestps", AVX, 3, 0),
        ("c4627d25ec", "vpmovsxdq", AVX2, 2, 1),
        ("c4627d13ec", "vcvtph2ps", AVX | F16C, 2, 1),
        ("62c27e4d344e7f", "vpmovqw", AVX512F, 2, 1),
        ("62227eca11cb", "vpmovusdb", AVX512F, 2, 1),
        ("6222354200f0", "vpshufb", AVX512F | AVX512BW, 7, 1),
        ("62c2fd4f8b4d7f", "vpcompressq", AVX512F, 2, 1),
        ("62c27dca625a80", "vpexpandb", AVX512F | AVX512VBMI2, 2, 1),
        (
            "62c2cdd3834d02",
            "vpmultishiftqb",
            AVX512F | AVX512VBMI,
            6,
            1,
        ),
        ("62a2654365cc", "vblendmps", AVX512F, 6, 1),
        ("62d26657276504", "vptestnmd", AVX512F, 6, 1),
        (
            "6262fe2828f7",
            "vpmovm2w",
            AVX512F | AVX512VL | AVX512BW,
            2,
            1,
        ),
        ("6292fe4839f7", "vpmovq2m", AVX512F | AVX512DQ, 2, 1),
        ("62c2fd4b7cdd", "vpbroadcastq", AVX512F, 3, 1),
        ("62822db1b8df", "vfmadd231ps", AVX512F, 7, 1),
        ("c44201ad752a", "vfnmadd213ss", AVX | FMA, 7, 1),
        ("62c2d5d6965580", "vfmaddsub132pd", AVX512F, 7, 1),
        ("6282e51243f6", "vgetexpsd", AVX512F, 7, 1),
        ("62821ec252ed", "vdpbf16ps", AVX512F | AVX512BF16, 7, 1),
        ("62827e4a72ef", "vcvtneps2bf16", AVX512F | AVX512BF16, 3, 1),
        ("62829d42b4ed", "vpmadd52luq", AVX512F | AVX512IFMA, 7, 1),
        (
            "62a27d2dc4ef",
            "vpconflictd",
            AVX512F | AVX512VL | AVX512CD,
            3,
            1,
        ),
        ("6282d54372cf", "vpshrdvw", AVX512F | AVX512VBMI2, 7, 1),
        (
            "62b275248fd5",
            "vpshufbitqmb",
            AVX512F | AVX512VL | AVX512BITALG,
            6,
            1,
        ),
        (
            "62e2fd5a550d20000000",
            "vpopcntq",
            AVX512F | AVX512VPOPCNTDQ,
            3,
            1,
        ),
        ("62c225034d5506", "vrcp14ss", AVX512F, 7, 1),
        ("c4e2052f1b", "vmaskmovpd", AVX, 6, 1),
        ("c4e2791813", "vbroadcastss", AVX, 2, 1),
        ("c4e27918d6", "vbroadcastss", AVX2, 2, 1),
        ("62f24d4850d3", "vpdpbusd", AVX512F | AVX512VNNI, 7, 1),
        ("660f3837c2", "pcmpgtq", SSE42, 3, 1),
    ] {
        let raw = bytes(hex);
        let profile = DEFAULT.with_options(features).with_extensions_hi(0);
        let (i, fields) =
            decode_fields(profile, &raw, 0, true).unwrap_or_else(|e| panic!("{hex}: {e:?}"));
        assert_eq!(i.mnemonic, name);
        assert!(i.available);
        assert_eq!(i.bytes, raw);
        assert_ne!(i.code & (1 << 30), 0);
        assert_eq!(fields.modrm, Some(fields.opcode.offset + 1));
        assert_eq!(
            (i.effects.reads, i.effects.writes),
            (reads, writes),
            "{name}"
        );
        let e = if writes == 0 {
            (ZF | CF, SF | PF | AF | OF)
        } else {
            (0, 0)
        };
        assert_eq!((i.effects.written, i.effects.cleared), e, "{name}");
        for n in 0..raw.len() {
            assert!(
                matches!(
                    decode_fields(profile, &raw[..n], 0, false),
                    Err(Error::NeedMore(_))
                ),
                "{hex} {n}"
            );
            assert_eq!(
                decode_fields(profile, &raw[..n], 0, true).unwrap_err(),
                Error::Truncated
            );
        }
        let mut required = features;
        while let Some(bit) = required.checked_ilog2() {
            let disabled = profile.with_options(features & !(1 << bit));
            let (j, _) = decode_fields(disabled, &raw, 0, true).unwrap();
            assert!(!j.available, "{name}");
            assert_eq!(i.code, j.code);
            #[cfg(feature = "encode")]
            assert_eq!(encode(&j, 0, &mut []), Err(Error::Profile));
            required ^= 1 << bit;
        }
        #[cfg(feature = "encode")]
        for candidate in [
            i,
            exact(&i, i.operands()).unwrap(),
            from_code(profile, i.code, i.modifiers, i.operands()).unwrap(),
        ] {
            let mut out = [0xaa; 15];
            assert_eq!(candidate.effects, i.effects);
            assert_eq!(
                encode(&candidate, 0, &mut out[..2]),
                Err(Error::Capacity(raw.len()))
            );
            assert_eq!(out, [0xaa; 15]);
            let n = encode(&candidate, 0, &mut out).unwrap();
            assert_eq!(out[..n], raw, "{name}");
        }
    }
}

#[test]
fn vex3_vvvv_source_and_reserved_fields_in_legacy_modes() {
    let raw = [0xc4, 0xe2, 0x21, 0x00, 0xd3];
    let canonical = [0xc4, 0xe2, 0x61, 0x00, 0xd3];
    for mode in [16, 32, 64] {
        let p =
            varcha_core::Profile::new(varcha_core::Target::X86, mode).with_options(ALL_FEATURES);
        let (i, _) = decode_fields(p, &raw, 0, true).unwrap();
        assert_eq!(i.mnemonic, "vpshufb");
        assert_eq!(i.bytes, raw);
        let xmm = |n| Register::xmm(n).unwrap().operand();
        assert_eq!(
            i.operands(),
            &[xmm(2), xmm(if mode == 64 { 11 } else { 3 }), xmm(3)]
        );
        let (other, _) = decode_fields(p, &canonical, 0, true).unwrap();
        assert_eq!(i.code, other.code);
        assert_eq!(i.operands() == other.operands(), mode != 64);
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 5];
            assert_eq!(encode(&i, 0, &mut out), Ok(5));
            assert_eq!(out, if mode == 64 { raw } else { canonical });
        }
        let reserved = [0xc4, 0xe2, 0x39, 0x1c, 0xd3];
        assert_eq!(
            decode_fields(p, &reserved, 0, true).unwrap_err(),
            Error::Invalid
        );
        if mode != 64 {
            let (lds, _) = decode_fields(p, &[0xc5, 0x21, 0x58, 0xd3], 0, true).unwrap();
            assert_eq!(lds.mnemonic, "lds");
            assert_eq!(lds.bytes.len(), 2);
        }
    }
}

#[test]
fn invalid_encodings_and_map_identity() {
    for s in [
        "62f27d0900c2ff", // the following byte is a separate instruction
        "62f27d498b00",   // a legal masked store
    ] {
        let data = bytes(s);
        let (i, _) = decode_fields(DEFAULT, &data, 0, true).unwrap();
        assert_eq!(i.bytes.len(), 6);
    }
    for s in [
        "62f27d8800c2", // zeroing without a mask
        "62f27dc98b00", // zeroing a memory destination
        "62f27d598b00", // compress does not broadcast
        "62f27d598bc2", // compress does not allow rounding
        "62f27ec927c2", // mask destination with zeroing
        "62f27e4928c2", // mask source with a writemask
        "62f27e482802", // mask source must be a register
        "62f27d487c00", // GPR source must be a register
        "62f27d582d00", // broadcast on a scalar
        "62f275481cc2", // reserved vvvv for a unary operation
        "660f382ac2",   // MOVNTDQA is memory-only
        "c4e2792cc2",   // masked load must access memory
    ] {
        assert_eq!(
            decode_fields(
                DEFAULT.with_options(DEFAULT.options | varcha_x86::STRICT_ENCODING),
                &bytes(s),
                0,
                true
            )
            .unwrap_err(),
            Error::Invalid,
            "{s}"
        );
    }
    let old = decode_fields(DEFAULT, &[0x62, 0xf1, 0x7d, 0x48, 0x6f, 0xc0], 0, true)
        .unwrap()
        .0;
    assert_eq!(old.code & (1 << 30), 0);
    let dot = decode_fields(DEFAULT, &[0x62, 0xf2, 0x4d, 0x48, 0x50, 0xd3], 0, true)
        .unwrap()
        .0;
    assert_eq!(dot.mnemonic, "vpdpbusd");
    assert_eq!(dot.effects.reads, 7);
    let Operand::Reg(id) = dot.operands[2] else {
        panic!()
    };
    assert_eq!(Register::from_id(id), Register::zmm(3));
}

#[cfg(feature = "encode")]
mod assembly {
    use super::*;
    use varcha_core::Instruction;

    #[test]
    fn canonical_headers_and_unique_form_keys() {
        let mut keys = std::collections::BTreeMap::new();
        let mut check_mode = |p, raw: &[u8]| {
            let Ok((i, _)) = decode_fields(p, raw, 0, true) else {
                return;
            };
            assert_ne!(i.code & (1 << 30), 0);
            assert!(!i.mnemonic.is_empty());
            assert_eq!(i.bytes, raw);
            if !i.available {
                assert!(
                    i.mnemonic == "movbe" || i.modifiers & INVALID_ENCODING != 0,
                    "{raw:02x?}"
                );
                let d = diagnostics(&i, None).unwrap();
                assert!(d.invalid_operand || i.modifiers & HINT_F3 != 0);
                assert_eq!(d.fault, Some(Exception::InvalidOpcode));
                assert_eq!(encode(&i, 0, &mut []), Err(varcha_core::Error::Profile));
                assert_eq!(
                    decode_fields(p.with_options(p.options | STRICT_ENCODING), raw, 0, true),
                    Err(varcha_core::Error::Invalid)
                );
                return;
            }
            let shape = (i.mnemonic, width(&i), i.operands().len());
            if let Some(previous) = keys.insert(i.code, shape) {
                assert_eq!(previous, shape);
            }
            let mut out = [0; 15];
            let n = encode(&i, 0, &mut out).unwrap_or_else(|e| panic!("{raw:02x?} {e:?}"));
            let (j, _) = decode_fields(p, &out[..n], 0, true).unwrap();
            assert_eq!(j.code, i.code, "{raw:02x?}");
            assert_eq!(j.modifiers, i.modifiers, "{raw:02x?}");
            assert_eq!(j.operands(), i.operands(), "{raw:02x?}");
            assert_eq!(j.effects, i.effects, "{raw:02x?}");
        };
        // Include mode-dependent INV*, MOVDIR64B and ENQCMD(S), plus
        // optional operand-size prefixes and W on legacy scalar forms.
        for mode in [16, 32, 64] {
            let p = varcha_core::Profile::new(varcha_core::Target::X86, mode)
                .with_options(ALL_FEATURES)
                .with_extensions(ALL_EXTENSIONS);
            for byte in [
                0x80, 0x81, 0x82, 0x8a, 0x8b, 0xf0, 0xf1, 0xf5, 0xf6, 0xf8, 0xf9, 0xfc,
            ] {
                for prefix in [&[][..], &[0x66], &[0xf2], &[0xf3], &[0x66, 0xf2]] {
                    check_mode(p, &[prefix, &[0x0f, 0x38, byte, 0x13]].concat());
                    if mode == 64 {
                        check_mode(p, &[prefix, &[0x48, 0x0f, 0x38, byte, 0x13]].concat());
                    }
                }
            }
        }
        let mut check = |raw: &[u8]| check_mode(DEFAULT, raw);
        for opcode in [0xd8, 0xdc, 0xdd, 0xde, 0xdf, 0xfa, 0xfb] {
            for mr in [0, 8, 16, 24, 0xd3] {
                check(&[0xf3, 0x0f, 0x38, opcode, mr]);
            }
        }
        for op in 0x90..=0x93 {
            for w in [0, 0x80] {
                for l in [0, 4] {
                    check(&[0xc4, 0xe2, 0x49 | w | l, op, 0x14, 0x24]);
                }
            }
        }
        for opcode in 0..=255 {
            for mr in [0x13, 0xd3] {
                check(&[0x0f, 0x38, opcode, mr]);
                check(&[0x66, 0x0f, 0x38, opcode, mr]);
                for pp in 0..4 {
                    for w in [0, 0x80] {
                        for src in [0x78, 0x48] {
                            let p = w | src | pp;
                            for l in [0, 4] {
                                check(&[0xc4, 0xe2, p | l, opcode, mr]);
                            }
                            for ll in [0, 0x20, 0x40, 0x60] {
                                for decorators in [0, 3, 0x83, 0x10, 0x93] {
                                    check(&[0x62, 0xf2, p | 4, ll | 8 | decorators, opcode, mr]);
                                }
                            }
                        }
                    }
                }
            }
        }
        for opcode in [0x90, 0x91, 0x92, 0x93, 0xa0, 0xa1, 0xa2, 0xa3, 0xc6, 0xc7] {
            for w in [0, 0x80] {
                for ll in [0, 0x20, 0x40] {
                    for group in [1, 2, 5, 6] {
                        check(&[
                            0x62,
                            0xf2,
                            0x7d | w,
                            ll | 11,
                            opcode,
                            (group << 3) | 4,
                            0xa1,
                        ]);
                    }
                }
            }
        }
        // The promoted BMI forms also have an NF field and three
        // distinct F3 subgroups. The SIMD sweep samples only /2.
        for opcode in [0xf2, 0xf3, 0xf5, 0xf7] {
            for w in [0, 0x80] {
                for mr in [0xcb, 0xdb] {
                    check(&[0xc4, 0xe2, 0x78 | w, opcode, mr]);
                }
                for d in [8, 12] {
                    for mr in [0xcb, 0xd3, 0xdb] {
                        check(&[0x62, 0xf2, 0x7c | w, d, opcode, mr]);
                    }
                }
            }
        }
        // The register sweep uses an odd r/m. TOP1PD needs an even pair.
        check(&[0x62, 0x92, 0x9f, 0x40, 0x48, 0xf2]);
        // The general sweep uses /2 and a non-SIB address. Add the AMX
        // fixed/group encodings and mandatory-SIB load and store forms.
        for pp in 0..4 {
            for mr in [0x00, 0xc0, 0xd0] {
                check(&[0xc4, 0xe2, 0x78 | pp, 0x49, mr]);
            }
            for opcode in [0x4a, 0x4b, 0x6e, 0x6f] {
                check(&[0xc4, 0xe2, 0x78 | pp, opcode, 0x14, 0x20]);
            }
        }
        let tile = keys.keys().filter(|&&key| key >> 30 == 3).count();
        assert_eq!(tile, 30);
        let scalar = keys
            .keys()
            .filter(|&&key| key >> 30 != 3 && key & 0x200 == 0);
        let promoted = scalar.clone().filter(|&&key| key & (1 << 21) != 0).count();
        assert_eq!(promoted, 68);
        assert_eq!(scalar.count() - promoted, 24 + 32 + 48); // BMI, CMPccXADD, legacy
        // AVX10 adds three lengths each for two SM4, twelve integer
        // dot products, VDPPHPS, four FP8/FP16 conversions, VPMOVSSDB
        // and three FP8/BF16 conversions. ACE adds eight row or
        // column operations, five v1 and three optional FP outer products.
        assert_eq!(
            keys.len() - promoted - tile,
            1266 + 3 * (2 + 12 + 1 + 4 + 1 + 3) + 13 + 3
        );
        println!(
            "{} distinct 0F38 encoding forms, including {promoted} APX forms",
            keys.len()
        );
    }

    fn check(i: Instruction<'_>, hex: &str) {
        let mut out = [0; 15];
        let n = encode(&i, 0, &mut out).unwrap();
        assert_eq!(out[..n], bytes(hex));
    }

    #[test]
    fn typed_fma_order_scalar_rules_and_rounding() {
        let opts = EvexOptions {
            mask: 1,
            zeroing: true,
            rounding: Some(Rounding::Down),
            ..Default::default()
        };
        let z = |n| Register::zmm(n).unwrap();
        let x = |n| Register::xmm(n).unwrap();
        let fma = Fma {
            op: FmaOp::Add,
            order: FmaOrder::Order231,
            shape: FloatShape::Ps,
        };
        let i = fma
            .build(DEFAULT, z(19), z(26), z(31).into(), Some(opts))
            .unwrap();
        check(i, "62822db1b8df");
        assert_eq!(evex_options(&i), Some(opts));
        #[cfg(feature = "format")]
        {
            let mut text = String::new();
            format(&i, varcha_core::Syntax::Intel, &mut text).unwrap();
            assert_eq!(text, "vfmadd231ps zmm19{k1}{z}, zmm26, zmm31, {rd-sae}");
        }
        let scalar = Fma {
            op: FmaOp::NegAdd,
            order: FmaOrder::Order213,
            shape: FloatShape::Ss,
        };
        check(
            scalar
                .build(
                    DEFAULT,
                    x(14),
                    x(15),
                    Operand::Mem(Register::gpr(13, 64).unwrap().memory(42, 32)),
                    None,
                )
                .unwrap(),
            "c44201ad752a",
        );
        assert!(
            scalar
                .build(DEFAULT, z(19), z(26), z(31).into(), Some(opts))
                .is_err()
        );
        assert!(
            fma.build(DEFAULT, x(1), x(2), x(3).into(), Some(opts))
                .is_err()
        );
        let mut unique = std::collections::BTreeSet::new();
        for order in [FmaOrder::Order132, FmaOrder::Order213, FmaOrder::Order231] {
            for op in [
                FmaOp::Add,
                FmaOp::Sub,
                FmaOp::NegAdd,
                FmaOp::NegSub,
                FmaOp::AddSub,
                FmaOp::SubAdd,
            ] {
                for shape in [
                    FloatShape::Ps,
                    FloatShape::Pd,
                    FloatShape::Ss,
                    FloatShape::Sd,
                ] {
                    let variant = Fma { order, op, shape };
                    for ev in [None, Some(EvexOptions::default())] {
                        let result = variant.build(DEFAULT, x(3), x(2), x(1).into(), ev);
                        if matches!(op, FmaOp::AddSub | FmaOp::SubAdd)
                            && matches!(shape, FloatShape::Ss | FloatShape::Sd)
                        {
                            assert!(result.is_err());
                        } else {
                            let i = result.unwrap();
                            assert!(unique.insert(i.code));
                            assert_eq!(i.effects.reads, 7);
                        }
                    }
                }
            }
        }
        assert_eq!(unique.len(), 120);
    }

    #[test]
    fn typed_widths_edits_writemasks_and_colliding_opcodes() {
        use Simd38::*;
        use VectorEncoding::*;
        let ev = Evex(EvexOptions {
            mask: 5,
            ..Default::default()
        });
        let z = Register::zmm(17).unwrap().operand();
        let x = Register::xmm(10).unwrap().operand();
        let m = Register::gpr(14, 64).unwrap().memory(2032, 128);
        let narrow = Pmov(WidthPair::WordQword)
            .build(DEFAULT, ev, 512, &[Operand::Mem(m), z])
            .unwrap();
        check(narrow, "62c27e4d344e7f");
        let sse = Pmovzx(WidthPair::ByteQword)
            .build(
                DEFAULT,
                Legacy,
                128,
                &[x, Operand::Mem(Register::RBX.memory(16, 16))],
            )
            .unwrap();
        check(sse, "66440f38325310");
        let mut edit = narrow;
        edit.operands[0] = Operand::Mem(Register::RAX.memory(2033, 128));
        let mut out = [0; 15];
        let n = encode(&edit, 0, &mut out).unwrap();
        let (decoded, fields) = decode_fields(DEFAULT, &out[..n], 0, true).unwrap();
        assert_eq!(fields.displacement.unwrap().len, 4);
        assert_eq!(decoded.operands(), edit.operands());
        edit.operands[0] = Operand::Mem(Register::RAX.memory(2032, 512));
        assert_eq!(encode(&edit, 0, &mut out), Err(Error::Operand));
        assert!(Prorvd.build(DEFAULT, Legacy, 128, &[x, x]).is_err());
        assert!(Pmullq.build(DEFAULT, Vex, 128, &[x, x, x]).is_err());
        assert!(Maskmovpd.build(DEFAULT, ev, 128, &[x, x, x]).is_err());
        assert!(
            Pbroadcastq
                .build(
                    DEFAULT.with_options(ALL_FEATURES & !APX),
                    ev,
                    512,
                    &[z, Register::gpr(16, 64).unwrap().into()]
                )
                .is_err()
        );
        let source = Register::opmask(7).unwrap().operand();
        let dest = Register::ymm(30).unwrap().operand();
        assert!(Pmovm2w.build(DEFAULT, ev, 256, &[dest, source]).is_err());
        check(
            Pmovm2w
                .build(DEFAULT, Evex(EvexOptions::default()), 256, &[dest, source])
                .unwrap(),
            "6262fe2828f7",
        );
    }

    #[test]
    fn compact_memory_tuple_boundaries_and_pc_relative_edit() {
        let profile = DEFAULT;
        let m = Register::gpr(13, 64).unwrap();
        let enc = VectorEncoding::Evex(EvexOptions {
            mask: 7,
            ..Default::default()
        });
        for (disp, span) in [(-1032, 4), (-1024, 1), (1016, 1), (1017, 4), (1024, 4)] {
            let i = Simd38::Pcompressq
                .build(
                    profile,
                    enc,
                    512,
                    &[
                        Operand::Mem(m.memory(disp, 512)),
                        Register::zmm(17).unwrap().into(),
                    ],
                )
                .unwrap();
            let mut out = [0; 15];
            let n = encode(&i, 0, &mut out).unwrap();
            let (j, fields) = decode_fields(profile, &out[..n], 0, true).unwrap();
            assert_eq!(j.operands(), i.operands());
            assert_eq!(fields.displacement.unwrap().len, span);
            if disp == 1016 {
                check(i, "62c2fd4f8b4d7f");
            }
        }
        let raw = bytes("62e2fd5a550d20000000");
        let (i, _) = decode_fields(profile, &raw, 0x1000, true).unwrap();
        let mut out = [0; 15];
        let n = encode(&i, 0x2000, &mut out).unwrap();
        let (j, _) = decode_fields(profile, &out[..n], 0x2000, true).unwrap();
        let Operand::Mem(mem) = j.operands[1] else {
            panic!()
        };
        assert_eq!(mem.target, Some(0x102a));
        assert_eq!(mem.width, 64);
        assert_eq!(mem.displacement, -4064);
        assert_eq!(encode(&i, 0x1_0000_0000, &mut []), Err(Error::Range));
    }
}
