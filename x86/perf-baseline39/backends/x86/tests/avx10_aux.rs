//! ACE v1 §6.2 encodings and optional LLVM X86 MC fixtures.
use varcha_core::{Error, Instruction, Operand, Profile, Target};
use varcha_x86::*;

fn profile(mode: u32) -> Profile {
    Profile::new(Target::X86, mode)
        .with_options(STRICT_ENCODING)
        .with_extensions_hi(AVX10_2_AUX)
}

fn check<'a>(p: Profile, raw: &'a [u8]) -> Instruction<'a> {
    let (i, fields) =
        decode_fields(p, raw, 0x1000, true).unwrap_or_else(|e| panic!("{raw:02x?} {e:?}"));
    let kind = Avx10Aux::of(&i).unwrap();
    assert_eq!(Avx10Aux::named(i.mnemonic), Some(kind));
    assert_eq!(i.mnemonic, kind.mnemonic());
    assert_eq!(avx10_version(&i), Some(3));
    let unified = p.with_extensions_hi(AVX10 | AVX10_3);
    assert!(decode_fields(unified, raw, 0, true).unwrap().0.available);
    assert!(i.available);
    assert_eq!(i.bytes, raw);
    assert_eq!(fields.modrm, Some(5));
    assert_eq!(fields.immediate.is_some(), kind == Avx10Aux::Unpackb);
    assert_eq!(i.effects.writes, 1);
    let merge = raw[3] & 7 != 0 && raw[3] & 128 == 0 && matches!(i.operands[0], Operand::Reg(_));
    let sources = if i.mnemonic.starts_with("vcvtbias") || kind == Avx10Aux::Unpackb {
        6
    } else {
        2
    };
    assert_eq!(i.effects.reads, sources | u8::from(merge));
    let summary = decode_summary(p, raw, i.ip, 0, true).unwrap();
    assert_eq!((summary.code, summary.available), (i.code, true));
    #[cfg(feature = "encode")]
    {
        let options = evex_options(&i).unwrap();
        let mut out = [0; 15];
        for rebuilt in [
            kind.build(p, width(&i), i.operands(), options),
            exact(&i, i.operands()),
            from_code(p, i.code, i.modifiers, i.operands()),
        ] {
            let r = rebuilt.unwrap_or_else(|e| panic!("{raw:02x?} {e:?}"));
            assert_eq!(
                (r.code, r.effects, r.modifiers),
                (i.code, i.effects, i.modifiers)
            );
            let (n, encoded) = encode_fields(&r, i.ip, &mut out).unwrap();
            assert_eq!(&out[..n], raw);
            assert_eq!(encoded, fields);
        }
    }
    i
}

#[cfg(all(feature = "encode", feature = "format"))]
#[test]
#[ignore = "set VARCHA_LLVM_X86 to llvm/test/MC/X86"]
fn llvm_x86_files_avx10_aux() {
    // Normalize only numeric spelling, spaces and index*scale order.
    fn normalize(s: &str) -> String {
        let mut line = s
            .replace(' ', "")
            .replace("8*r14", "r14*8")
            .replace("8*esi", "esi*8");
        for displacement in [268435456, 8128, 4064, 2032, 512] {
            line = line.replace(&format!("0x{displacement:x}"), &displacement.to_string());
        }
        line
    }
    let dir = std::path::PathBuf::from(std::env::var_os("VARCHA_LLVM_X86").unwrap());
    for mode in [32, 64] {
        let source =
            std::fs::read_to_string(dir.join(format!("avx10_v2_aux-intel-{mode}.s"))).unwrap();
        let mut names = std::collections::BTreeSet::new();
        let mut count = 0;
        let mut expected = None;
        for line in source.lines().filter_map(|s| s.strip_prefix("// CHECK: ")) {
            let Some(bytes) = line.strip_prefix("encoding: [") else {
                assert!(expected.replace(line).is_none());
                continue;
            };
            let raw = bytes
                .strip_suffix(']')
                .unwrap()
                .split(',')
                .map(|s| u8::from_str_radix(s.trim().strip_prefix("0x").unwrap(), 16).unwrap())
                .collect::<Vec<_>>();
            let i = check(profile(mode), &raw);
            let mut rendered = String::new();
            format(&i, varcha_core::Syntax::Intel, &mut rendered).unwrap();
            assert_eq!(
                normalize(&rendered),
                normalize(expected.take().unwrap()),
                "{mode} {raw:02x?}"
            );
            names.insert(i.mnemonic);
            count += 1;
        }
        assert!(expected.is_none());
        assert_eq!((count, names.len()), (196, 21));
    }
}

#[test]
fn independent_feature_and_rejection() {
    let raw = [0x62, 0xf5, 0x7e, 0x48, 0x39, 0xc1];
    let i = check(profile(64), &raw);
    assert_eq!(i.mnemonic, "vcvtps2bf8");
    for p in [
        DEFAULT.with_extensions_hi(AVX10 | AVX10_2),
        profile(64).with_extensions_hi(0),
    ] {
        let (disabled, _) = decode_fields(p, &raw, 0, true).unwrap();
        assert_eq!(Avx10Aux::of(&disabled), Some(Avx10Aux::Cvtps2bf8));
        assert!(!disabled.available);
        assert_eq!(
            decode_summary(p, &raw, 0, 0, true).unwrap().available,
            disabled.available
        );
        #[cfg(feature = "encode")]
        {
            assert_eq!(encode(&disabled, 0, &mut [0; 15]), Err(Error::Profile));
            assert!(matches!(
                Avx10Aux::Cvtps2bf8.build(p, 512, i.operands(), EvexOptions::default()),
                Err(Error::Profile)
            ));
        }
    }
    // Same physical opcode, separate VEX and EVEX assignments.
    let (vex, _) = decode_fields(DEFAULT, &[0xc4, 0xe2, 0x79, 0x41, 0xc1], 0, true).unwrap();
    assert_eq!((vex.mnemonic, Avx10Aux::of(&vex)), ("vphminposuw", None));
}

#[test]
fn ace_v1_shapes_and_displacements() {
    // Physical P0, P1, opcode, divisor of VL in an unbroadcast memory
    // operand (zero for register-only), and Intel mnemonic. The layout
    // follows the reference pages 28–30 independently of the builder.
    let rows = [
        (0xf5, 0x7e, 0x39, 1, "vcvtps2bf8"),
        (0xf5, 0x7e, 0x3b, 1, "vcvtps2bf8s"),
        (0xf5, 0x7e, 0x38, 1, "vcvtps2hf8"),
        (0xf5, 0x7e, 0x3a, 1, "vcvtps2hf8s"),
        (0xf5, 0x7d, 0x38, 1, "vcvtrops2hf8"),
        (0xf5, 0x7d, 0x3a, 1, "vcvtrops2hf8s"),
        (0xf5, 0x6c, 0x39, 1, "vcvtbiasps2bf8"),
        (0xf5, 0x6c, 0x3b, 1, "vcvtbiasps2bf8s"),
        (0xf5, 0x6c, 0x38, 1, "vcvtbiasps2hf8"),
        (0xf5, 0x6c, 0x3a, 1, "vcvtbiasps2hf8s"),
        (0xf5, 0xfc, 0x36, 4, "vcvtbf82ps"),
        (0xf5, 0x7c, 0x36, 4, "vcvthf82ps"),
        (0xf5, 0xfe, 0x3d, 2, "vcvtbf82bf4s"),
        (0xf5, 0x7e, 0x3d, 2, "vcvthf82bf4s"),
        (0xf5, 0x7c, 0x37, 2, "vcvtbf42hf8"),
        (0xf5, 0xfe, 0x3e, 0, "vcvtbf82bf6s"),
        (0xf5, 0x7e, 0x3c, 0, "vcvthf82hf6s"),
        (0xf5, 0xfd, 0x37, 0, "vcvtbf62hf8"),
        (0xf5, 0x7d, 0x37, 0, "vcvthf62hf8"),
        (0xf3, 0x7c, 0x3d, 1, "vunpackb"),
        (0xf2, 0x7e, 0x41, 4, "vpmovssdb"),
    ];
    for mode in [16, 32, 64] {
        let p = profile(mode);
        let mut count = 0;
        for (p0, p1, op, div, name) in rows {
            for ll in 0..3 {
                let bits = 128u16 << ll;
                let prefix = [0x62, p0, p1, 0x08 | ll << 5, op];
                let mut reg = prefix.to_vec();
                reg.push(0xcb);
                if p0 == 0xf3 {
                    reg.push(0xd7);
                }
                let i = check(p, &reg);
                assert_eq!((i.mnemonic, width(&i)), (name, bits));
                count += 1;
                reg[3] |= 7;
                if p0 == 0xf5 && op >= 0x3c {
                    assert!(decode_fields(p, &reg, 0, true).is_err());
                } else {
                    check(p, &reg);
                    reg[3] |= 0x80;
                    check(p, &reg);
                }
                let mut mem = prefix.to_vec();
                mem.extend_from_slice(&[0x4b, 0x80]);
                if p0 == 0xf3 {
                    mem.push(0xd7);
                }
                if div == 0 {
                    assert!(matches!(
                        decode_fields(p, &mem, 0, true),
                        Err(Error::Invalid)
                    ));
                    continue;
                }
                count += 1;
                let store = name.ends_with("bf4s") || name == "vpmovssdb";
                let idx = if store {
                    0
                } else if name.starts_with("vcvtbias") {
                    2
                } else {
                    1
                };
                for disp in [-128i8, 127] {
                    mem[6] = disp as u8;
                    let i = check(p, &mem);
                    let Operand::Mem(m) = i.operands[idx] else {
                        panic!("{name}")
                    };
                    assert_eq!(
                        (m.width, m.displacement),
                        (bits / div, i64::from(disp) * i64::from(bits / div / 8))
                    );
                }
                mem[3] |= 0x10;
                if (0x38..=0x3b).contains(&op) {
                    let i = check(p, &mem);
                    let Operand::Mem(m) = i.operands[idx] else {
                        panic!("{name}")
                    };
                    assert_eq!((m.width, m.displacement), (32, 508));
                } else {
                    assert!(decode_fields(p, &mem, 0, true).is_err());
                }
            }
        }
        assert_eq!(count, 114);
    }
}

#[test]
fn reserved_fields_and_truncation() {
    let p = profile(64);
    for raw in [
        [0x62, 0xf5, 0x7e, 0x68, 0x39, 0xc1], // reserved LL
        [0x62, 0xf5, 0x7e, 0x18, 0x39, 0xc1], // register with b set
        [0x62, 0xf5, 0x7e, 0x88, 0x39, 0xc1], // z without aaa
        [0x62, 0xf5, 0x76, 0x08, 0x39, 0xc1], // reserved vvvv
        [0x62, 0xf5, 0x7e, 0x00, 0x39, 0xc1], // reserved V'
        [0x62, 0xf5, 0x7a, 0x08, 0x39, 0xc1], // reserved U
        [0x62, 0xf5, 0xfe, 0x08, 0x39, 0xc1], // reserved W
        [0x62, 0xf5, 0x7d, 0x08, 0x39, 0xc1], // no round-to-odd BF8
        [0x62, 0xf2, 0x7e, 0x89, 0x41, 0x0b], // zeroing memory destination
    ] {
        assert!(decode_fields(p, &raw, 0, true).is_err(), "{raw:02x?}");
        assert!(decode_summary(p, &raw, 0, 0, true).is_err());
    }
    let raw = [0x62, 0xf2, 0x7e, 0x89, 0x41, 0x0b];
    let (bad, _) = decode_fields(DEFAULT, &raw, 0, true).unwrap();
    assert!(!bad.available);
    assert_ne!(bad.modifiers & INVALID_ENCODING, 0);
    #[cfg(feature = "encode")]
    assert!(encode(&bad, 0, &mut [0; 15]).is_err());
    let raw = [0x62, 0xf3, 0x7c, 0x48, 0x3d, 0x4b, 0x80, 0x01];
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
    // ACE §9.9 specifies behavior even for reserved imm8 values.
    for imm in 0..=255 {
        check(p, &[0x62, 0xf3, 0x7c, 0x48, 0x3d, 0xc1, imm]);
    }
}

#[test]
fn xed_half_memory_case_and_edits() {
    // Intel XED 65b44ab, tests/tests-avx512/test-00031.
    let i = check(profile(64), &[0x62, 0xf5, 0x7c, 0x08, 0x37, 0x44, 0x37, 1]);
    assert_eq!(Avx10Aux::of(&i), Some(Avx10Aux::Cvtbf42hf8));
    let Operand::Mem(m) = i.operands[1] else {
        panic!()
    };
    assert_eq!(
        (m.base, m.index, m.scale, m.displacement, m.width),
        (Register::RDI.id(), Register::RSI.id(), 1, 8, 64)
    );

    #[cfg(feature = "encode")]
    {
        let mut bad = m;
        bad.width = 128;
        assert!(exact(&i, &[i.operands[0], Operand::Mem(bad)]).is_err());
        let mut out = [0; 15];
        for (disp, len) in [(-1024, 1), (1016, 1), (1024, 4), (1, 4)] {
            let mut edited = m;
            edited.displacement = disp;
            let made = exact(
                &i,
                &[Register::xmm(30).unwrap().operand(), Operand::Mem(edited)],
            )
            .unwrap();
            let (n, f) = encode_fields(&made, 0, &mut out).unwrap();
            assert_eq!(f.displacement.unwrap().len, len);
            let d = check(i.profile, &out[..n]);
            assert_eq!(d.operands(), made.operands());
        }
    }
}

#[cfg(feature = "encode")]
#[test]
fn typed_options_and_relocation() {
    let dst = Register::xmm(22).unwrap().operand();
    let bias = Register::zmm(30).unwrap().operand();
    let src = Register::zmm(17).unwrap().operand();
    let p = profile(64);
    let kind = Avx10Aux::named("VCVTBIASPS2HF8").unwrap();
    let opts = EvexOptions {
        mask: 5,
        zeroing: true,
        ..Default::default()
    };
    let args = [dst, bias, src];
    let made = kind.build(p, 512, &args, opts).unwrap();
    let mut out = [0; 15];
    let n = encode(&made, 0, &mut out).unwrap();
    let i = check(p, &out[..n]);
    assert_eq!(i.operands(), args);
    assert_eq!(evex_options(&i), Some(opts));
    for (bits, bad) in [
        (0, opts),
        (128, opts),
        (1024, opts),
        (
            512,
            EvexOptions {
                rounding: Some(Rounding::Sae),
                ..opts
            },
        ),
        (
            512,
            EvexOptions {
                broadcast: true,
                ..opts
            },
        ),
    ] {
        assert!(kind.build(p, bits, &args, bad).is_err());
    }
    assert!(kind.build(profile(32), 512, &args, opts).is_err());
    assert!(kind.build(p, 512, &args[..2], opts).is_err());
    let store = Operand::Mem(Register::RAX.memory(16, 128));
    let k = Avx10Aux::Pmovssdb;
    assert!(k.build(p, 512, &[store, src], opts).is_err());
    let made = k
        .build(
            p,
            512,
            &[store, src],
            EvexOptions {
                zeroing: false,
                ..opts
            },
        )
        .unwrap();
    let n = encode(&made, 0, &mut out).unwrap();
    let i = check(p, &out[..n]);
    assert_eq!(i.operands(), [store, src]);
    assert_eq!(i.effects.reads, 2);

    let raw = [0x62, 0xf3, 0x7c, 0x48, 0x3d, 0x05, 0x20, 0, 0, 0, 0x38];
    let i = check(p, &raw);
    let Operand::Mem(m) = i.operands[1] else {
        panic!()
    };
    assert_eq!(m.target, Some(0x102b));
    let (n, fields) = encode_fields(&i, 0x2000, &mut out).unwrap();
    assert_eq!(fields.immediate, Some(Span { offset: 10, len: 1 }));
    let (moved, _) = decode_fields(p, &out[..n], 0x2000, true).unwrap();
    assert!(
        matches!(moved.operands[1],Operand::Mem(mem) if mem.target==m.target && mem.displacement == -0xfe0)
    );
    assert!(matches!(
        exact(&i, &[i.operands[0], i.operands[1], Operand::Imm(256)]),
        Err(Error::Range)
    ));
    let edited = exact(&i, &[i.operands[0], i.operands[1], Operand::Imm(255)]).unwrap();
    let n = encode(&edited, 0x1000, &mut out).unwrap();
    assert_eq!(out[n - 1], 255);
}
