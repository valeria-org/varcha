//! Scalar VEX.LZ and double shifts. Concrete encodings use Intel's
//! instruction definitions. The optional assembler check is independent.
use varcha_core::*;
use varcha_x86::*;

fn read(p: Profile, bytes: &[u8]) -> Instruction<'_> {
    let (i, _) = decode_fields(p, bytes, 0, true).unwrap_or_else(|e| panic!("{bytes:02x?}: {e:?}"));
    assert_eq!(i.bytes, bytes);
    i
}

#[cfg(feature = "encode")]
fn bytes(i: &Instruction<'_>) -> Vec<u8> {
    let mut dst = [0; 15];
    let len = encode(i, 0, &mut dst).unwrap();
    assert_eq!(encode(i, 0, &mut []), Err(Error::Capacity(len)));
    dst[..len].to_vec()
}

#[test]
fn scalar_vex_requires_its_own_feature_and_lz() {
    for (p1, op, mr, name, feature) in [
        (0x48, 0xf2, 0xd3, "andn", BMI1),
        (0x48, 0xf3, 0xcb, "blsr", BMI1),
        (0x48, 0xf3, 0xd3, "blsmsk", BMI1),
        (0x48, 0xf3, 0xdb, "blsi", BMI1),
        (0x48, 0xf5, 0xd3, "bzhi", BMI2),
        (0x4a, 0xf5, 0xd3, "pext", BMI2),
        (0x4b, 0xf5, 0xd3, "pdep", BMI2),
        (0x4b, 0xf6, 0xd3, "mulx", BMI2),
        (0x48, 0xf7, 0xd3, "bextr", BMI1),
        (0x49, 0xf7, 0xd3, "shlx", BMI2),
        (0x4a, 0xf7, 0xd3, "sarx", BMI2),
        (0x4b, 0xf7, 0xd3, "shrx", BMI2),
    ] {
        for mode in [16, 32, 64] {
            let p = Profile::new(Target::X86, mode).with_options(feature);
            for w in [0, 0x80] {
                let b = [0xc4, 0xe2, p1 | w, op, mr];
                let i = read(p, &b);
                assert!(i.available);
                assert_eq!(i.mnemonic, name);
                assert_eq!(i.modifiers, 0);
                assert_eq!(width(&i), if mode == 64 && w != 0 { 64 } else { 32 });
                assert!(!read(p.with_options(ALL_FEATURES & !feature), &b).available);
                for n in 0..b.len() {
                    assert_eq!(decode_fields(p, &b[..n], 0, true), Err(Error::Truncated));
                }
                let mut invalid = b;
                invalid[2] |= 4;
                assert_eq!(decode_fields(p, &invalid, 0, true), Err(Error::Invalid));
                #[cfg(feature = "encode")]
                {
                    let mut canonical = b;
                    if mode != 64 {
                        canonical[2] &= 0x7f;
                    }
                    assert_eq!(bytes(&i), canonical);
                    let built = from_code(p, i.code, 0, i.operands()).unwrap();
                    assert_eq!(bytes(&built), canonical);
                }
            }
        }
    }
    for (p1, op, mr) in [
        (0x49, 0xf2, 0xd3),
        (0x48, 0xf3, 0xe3),
        (0x49, 0xf5, 0xd3),
        (0x48, 0xf6, 0xd3),
    ] {
        assert_eq!(
            decode_fields(DEFAULT, &[0xc4, 0xe2, p1, op, mr], 0, true),
            Err(Error::Invalid)
        );
    }
}

#[test]
fn double_shift_counts_effects_and_field_spans() {
    for (op, name) in [(0xa4, "shld"), (0xac, "shrd")] {
        for width_bits in [16, 32, 64] {
            let prefix: &[u8] = match width_bits {
                16 => &[0x66],
                32 => &[],
                _ => &[0x48],
            };
            let b = [prefix, &[0x0f, op + 1, 0xc3]].concat();
            let i = read(DEFAULT, &b);
            assert_eq!(i.mnemonic, name);
            assert_eq!(i.operands()[2], Register::CL.operand());
            assert_eq!((i.effects.reads, i.effects.writes), (7, 1));
            assert_eq!(flags(&i, None).may_preserve, STATUS);
            assert_eq!(flags(&i, Some(0)).definitely_overwritten, 0);
            assert_eq!(analyze(&i, Some(1)).undefined, AF);
            assert_eq!(analyze(&i, Some(2)).undefined, AF | OF);
            if width_bits == 16 {
                assert_eq!(analyze(&i, Some(17)).undefined, STATUS);
            }
            for count in [0, 1, 2, 16, 17, 31, 32, 63, 64, 255] {
                let b = [prefix, &[0x0f, op, 0xc3, count]].concat();
                let (j, f) = decode_fields(DEFAULT, &b, 0, true).unwrap();
                assert_eq!(width(&j), width_bits);
                assert_eq!(j.effects, analyze(&i, Some(count)));
                assert_eq!(
                    f.immediate.unwrap(),
                    Span {
                        offset: b.len() as u8 - 1,
                        len: 1
                    }
                );
                #[cfg(feature = "encode")]
                assert_eq!(bytes(&j), b);
            }
        }
    }
}

#[cfg(feature = "asm")]
#[test]
fn typed_selection_keeps_explicit_apx_distinct() {
    use Mnemonic::*;
    let r = |n| Register::gpr(n, 64).unwrap().operand();
    let args = [r(3), r(11), r(13)];
    let base = select(DEFAULT, Andn, &args, Modifiers::NONE).unwrap();
    assert_eq!(bytes(&base)[0], 0xc4);
    let promoted = select(DEFAULT, Andn, &args, Modifiers::NF).unwrap();
    assert_eq!(bytes(&promoted)[0], 0x62);
    assert_eq!(promoted.effects.undefined, 0);
    assert_ne!(base.code, promoted.code);
    let high = [r(23), r(11), r(13)];
    assert!(exact(&base, &high).is_err());
    let promoted = select(DEFAULT, Andn, &high, Modifiers::NONE).unwrap();
    assert_eq!(bytes(&promoted)[0], 0x62);
    let high = [r(23), r(11), Operand::Imm(3)];
    let legacy = select(DEFAULT, Shld, &high, Modifiers::NONE).unwrap();
    assert_eq!(bytes(&legacy)[0], 0xd5);
    assert_eq!(read(DEFAULT, &bytes(&legacy)).operands(), high);
    assert!(select(DEFAULT, Shld, &[r(1), r(2), r(3)], Modifiers::NONE).is_err());
}

#[cfg(all(feature = "asm", feature = "format"))]
mod llvm;

#[cfg(all(feature = "asm", feature = "format"))]
#[test]
#[ignore = "Requires llvm-mc on PATH"]
fn llvm_scalar_vex_and_double_shift() {
    let mut source = Vec::new();
    for (a, b, c, mem) in [
        ("r10w", "r11w", "r12w", "word ptr [r13+r14*4+32]"),
        ("r10d", "r11d", "r12d", "dword ptr [r13+r14*4+32]"),
        ("r10", "r11", "r12", "qword ptr [r13+r14*4+32]"),
    ] {
        for rm in [c, mem] {
            for op in ["shld", "shrd"] {
                for n in ["cl", "17"] {
                    source.push(format!("{op} {rm}, {b}, {n}"));
                }
            }
            if a.ends_with('w') {
                continue;
            }
            for op in ["andn", "pext", "pdep", "mulx"] {
                source.push(format!("{op} {a}, {b}, {rm}"));
            }
            for op in ["bextr", "bzhi", "shlx", "shrx", "sarx"] {
                source.push(format!("{op} {a}, {rm}, {b}"));
            }
            for op in ["blsi", "blsr", "blsmsk"] {
                source.push(format!("{op} {a}, {rm}"));
            }
            source.push(format!("rorx {a}, {rm}, 9"));
        }
    }
    assert_eq!(source.len(), 76);
    let expected = llvm::assemble(&source, Syntax::Intel);
    for syntax in [Syntax::Intel, Syntax::Gas] {
        let mut lines = Vec::new();
        for (text, b) in source.iter().zip(&expected) {
            let i = read(DEFAULT, b);
            let name = text.split_whitespace().next().unwrap();
            assert_eq!(i.mnemonic, name);
            let selected = select(
                DEFAULT,
                Mnemonic::named(name).unwrap(),
                i.operands(),
                Modifiers::NONE,
            )
            .unwrap();
            assert_eq!(selected.code, i.code, "{text}");
            assert_eq!(&bytes(&selected), b, "{text}");
            let mut s = String::new();
            format(&i, syntax, &mut s).unwrap();
            lines.push(s);
        }
        assert_eq!(llvm::assemble(&lines, syntax), expected);
    }
}
