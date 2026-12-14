//! Intel SDM Vol. 2 KADD through KXOR. Verify the raw VEX fields separately
//! from assembly selection. The optional second reference is LLVM MC.
#[cfg(feature = "encode")]
use varcha_core::Operand;
use varcha_core::{Effects, Error, Profile, Target};
use varcha_x86::*;

fn k(n: u8) -> Register {
    Register::opmask(n).unwrap()
}

#[test]
fn mask_shapes_features_and_flags() {
    // Opcode, first mnemonic without suffix, number of registers, word CPUID.
    for (op, stem, count, word) in [
        (0x41, "kand", 3, AVX512F),
        (0x42, "kandn", 3, AVX512F),
        (0x44, "knot", 2, AVX512F),
        (0x45, "kor", 3, AVX512F),
        (0x46, "kxnor", 3, AVX512F),
        (0x47, "kxor", 3, AVX512F),
        (0x4a, "kadd", 3, AVX512DQ),
        (0x4b, "kunpck", 3, AVX512BW),
        (0x98, "kortest", 2, AVX512F),
        (0x99, "ktest", 2, AVX512DQ),
    ] {
        for (wp, suffix, bits, feature) in [
            (0x01, "b", 8, AVX512DQ),
            (0x00, "w", 16, word),
            (0x81, "d", 32, AVX512BW),
            (0x80, "q", 64, AVX512BW),
        ] {
            let (suffix, bits, feature) = if op == 0x4b {
                match wp {
                    0x01 => ("bw", 16, AVX512F),
                    0x00 => ("wd", 32, AVX512BW),
                    0x80 => ("dq", 64, AVX512BW),
                    _ => continue,
                }
            } else {
                (suffix, bits, feature)
            };
            let payload = wp | if count == 3 { 0x4c } else { 0x78 };
            let b = [0xc4, 0xe1, payload, op, 0xd3];
            for mode in [16, 32, 64] {
                let p = Profile::new(Target::X86, mode).with_options(feature);
                let (i, f) = decode_fields(p, &b, 0, true).unwrap();
                assert_eq!(f.prefixes.len, 3);
                assert_eq!(f.modrm, Some(4));
                assert_eq!(i.mnemonic, format!("{stem}{suffix}"));
                assert_eq!(width(&i), bits);
                assert!(i.available);
                let operands = [k(2).operand(), k(6).operand(), k(3).operand()];
                if count == 3 {
                    assert_eq!(i.operands(), operands);
                } else {
                    assert_eq!(i.operands(), [operands[0], operands[2]]);
                }
                let expected = if matches!(op, 0x98 | 0x99) {
                    Effects {
                        reads: 3,
                        writes: 0,
                        written: CF | ZF,
                        cleared: AF | OF | PF | SF,
                        ..Effects::default()
                    }
                } else {
                    Effects {
                        reads: if count == 3 { 6 } else { 2 },
                        writes: 1,
                        ..Effects::default()
                    }
                };
                assert_eq!(i.effects, expected);
                assert_eq!(analyze(&i, None), expected);
                let (missing, _) =
                    decode_fields(p.with_options(ALL_FEATURES & !feature), &b, 0, true).unwrap();
                assert!(!missing.available);
                for n in 0..b.len() {
                    assert_eq!(decode_fields(p, &b[..n], 0, true), Err(Error::Truncated));
                }
                for bad in [
                    [0xc4, 0xe1, payload ^ 4, op, 0xd3], // wrong L
                    [0xc4, 0xe1, payload | 2, op, 0xd3], // F2 or F3
                    [0xc4, 0xe1, payload, op, 0x13],     // memory
                ] {
                    assert_eq!(
                        decode_fields(p, &bad, 0, true),
                        Err(Error::Invalid),
                        "{bad:02x?}"
                    );
                }
                #[cfg(feature = "encode")]
                {
                    assert_eq!(encode(&missing, 0, &mut []), Err(Error::Profile));
                    let canonical = if wp & 0x80 == 0 {
                        vec![0xc5, payload | 0x80, op, 0xd3]
                    } else {
                        b.to_vec()
                    };
                    assert_eq!(encoded(&i), canonical);
                    let j = from_code(p, i.code, 0, i.operands()).unwrap();
                    assert_eq!(encoded(&j), canonical);
                    assert_eq!(j.effects, expected);
                    assert!(from_code(p, i.code | (1 << 21), EVEX, i.operands()).is_err());
                }
            }
        }
    }
}

#[test]
fn reserved_and_unused_fields() {
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode).with_options(ALL_FEATURES);
        for b in [
            [0xc4, 0xe1, 0xfd, 0x4b, 0xd3], // W1.66 KUNPCK is reserved
            [0xc4, 0xe1, 0x38, 0x44, 0xd3], // unused vvvv needs four ones
            [0xc4, 0xe1, 0x70, 0x99, 0xd3],
            [0xc4, 0xe1, 0x38, 0x98, 0xd3],
        ] {
            assert_eq!(decode_fields(p, &b, 0, true), Err(Error::Invalid));
        }
        let b = [0xc4, 0xe1, 0x0c, 0x41, 0xd3]; // vvvv = 14
        let result = decode_fields(p, &b, 0, true);
        if mode == 64 {
            assert_eq!(result, Err(Error::Invalid));
            assert_eq!(
                decode_fields(p, &[0xc5, 0x4c, 0x41, 0xd3], 0, true),
                Err(Error::Invalid)
            ); // R names k10
        } else {
            // VEX3 source uses only three bits outside 64-bit mode.
            let (i, _) = result.unwrap();
            assert_eq!(i.operands[1], k(6).operand());
            #[cfg(feature = "encode")]
            assert_eq!(encoded(&i), [0xc5, 0xcc, 0x41, 0xd3]);
        }
    }
    let raw = [0xf0, 0xc5, 0xf8, 0x99, 0xd3];
    let (i, _) = decode_fields(DEFAULT, &raw, 0, true).unwrap();
    assert_eq!(i.modifiers, LOCK | INVALID_LOCK);
    assert!(!i.available);
    assert_eq!(
        decode_fields(
            DEFAULT.with_options(ALL_FEATURES | STRICT_ENCODING),
            &raw,
            0,
            true
        ),
        Err(Error::Invalid)
    );
}

#[cfg(feature = "encode")]
fn encoded(i: &varcha_core::Instruction<'_>) -> Vec<u8> {
    let mut out = [0; 15];
    let n = encode(i, 0, &mut out).unwrap();
    assert_eq!(encode(i, 0, &mut []), Err(Error::Capacity(n)));
    out[..n].to_vec()
}

#[cfg(feature = "encode")]
#[test]
fn checked_mask_construction_and_edits() {
    let i = MaskOp::AndNot
        .build(DEFAULT, 16, k(2), k(6), Some(k(3)))
        .unwrap();
    assert_eq!(encoded(&i), [0xc5, 0xcc, 0x42, 0xd3]);
    let j = exact(&i, &[k(7).operand(), k(1).operand(), k(0).operand()]).unwrap();
    assert_eq!(encoded(&j), [0xc5, 0xf4, 0x42, 0xf8]);
    for n in 0..3 {
        for wrong in [
            Register::EAX.operand(),
            Register::xmm(1).unwrap().operand(),
            Operand::Mem(Register::RAX.memory(0, 16)),
        ] {
            let mut args = i.operands;
            args[n] = wrong;
            assert!(exact(&i, &args[..3]).is_err());
        }
    }
    assert!(
        MaskOp::Unpack
            .build(DEFAULT, 8, k(1), k(2), Some(k(3)))
            .is_err()
    );
    assert!(
        MaskOp::Not
            .build(DEFAULT, 64, k(1), k(2), Some(k(3)))
            .is_err()
    );
    assert!(MaskOp::Or.build(DEFAULT, 32, k(1), k(2), None).is_err());
    assert!(
        MaskOp::And
            .build(DEFAULT, 9, k(1), k(2), Some(k(3)))
            .is_err()
    );
    let t = MaskOp::Test.build(DEFAULT, 8, k(2), k(2), None).unwrap();
    assert_eq!((t.effects.reads, t.effects.writes), (3, 0));
    assert_eq!(encoded(&t), [0xc5, 0xf9, 0x99, 0xd2]);
}

#[cfg(all(feature = "asm", feature = "format"))]
mod llvm;

#[cfg(all(feature = "asm", feature = "format"))]
#[test]
#[ignore = "Requires llvm-mc on PATH"]
fn llvm_masks() {
    use varcha_core::Syntax;
    let mut cases = Vec::new();
    for mode in [16, 32, 64] {
        for stem in [
            "kand", "kandn", "knot", "kor", "kxnor", "kxor", "kadd", "kunpck", "kortest", "ktest",
        ] {
            let suffixes: &[&str] = if stem == "kunpck" {
                &["bw", "wd", "dq"]
            } else {
                &["b", "w", "d", "q"]
            };
            for suffix in suffixes {
                for dst in 0..8 {
                    let a = (dst + 3) & 7;
                    let b = 7 - dst;
                    let line = if matches!(stem, "knot" | "ktest" | "kortest") {
                        format!("{stem}{suffix} k{dst},k{a}")
                    } else {
                        format!("{stem}{suffix} k{dst},k{a},k{b}")
                    };
                    cases.push((mode, format!(".code{mode}\n{line}")));
                }
            }
        }
    }
    let source: Vec<_> = cases.iter().map(|(_, text)| text.clone()).collect();
    let expected = llvm::assemble(&source, Syntax::Intel);
    assert_eq!(expected.len(), 936);
    for syntax in [Syntax::Intel, Syntax::Gas] {
        let mut lines = Vec::new();
        let mut forms = std::collections::BTreeSet::new();
        for ((mode, src), raw) in cases.iter().zip(&expected) {
            let p = Profile::new(Target::X86, *mode).with_options(ALL_FEATURES & !APX);
            let (i, _) =
                decode_fields(p, raw, 0, true).unwrap_or_else(|e| panic!("{src} {raw:02x?} {e:?}"));
            assert!(i.available);
            let op = Mnemonic::named(i.mnemonic).unwrap();
            let built = select(p, op, i.operands(), Modifiers::NONE).unwrap();
            assert_eq!(built.code, i.code, "{src}");
            assert_eq!(built.effects, i.effects);
            assert_eq!(&encoded(&built), raw, "{src}");
            forms.insert(i.code);
            let mut line = format!(".code{mode}\n");
            format(&i, syntax, &mut line).unwrap();
            lines.push(line);
        }
        let rebuilt = llvm::assemble(&lines, syntax);
        for (n, result) in rebuilt.iter().enumerate() {
            assert_eq!(
                result, &expected[n],
                "{} printed as {}",
                source[n], lines[n]
            );
        }
        assert_eq!(forms.len(), 39);
        println!(
            "{} cases and {} forms matched LLVM MC in {syntax:?}",
            source.len(),
            forms.len()
        );
    }
}
