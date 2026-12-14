use varcha_core::{Error, Operand, Profile, Target};
use varcha_x86::{DescriptorOp::*, Register as R, *};
fn profile(mode: u32) -> Profile {
    Profile::new(Target::X86, mode)
        .with_options(ALL_FEATURES)
        .with_extensions(ALL_EXTENSIONS)
        .with_extensions_1(SYSTEM_EXTENSIONS)
}

#[test]
fn size_attribute_and_transfer_width_are_independent() {
    for mode in [16, 32, 64] {
        let p = profile(mode);
        for prefix in [0, 0x66, 0x48] {
            if mode != 64 && prefix == 0x48 {
                continue;
            }
            let width = if prefix == 0x48 {
                64
            } else if (mode == 16) ^ (prefix == 0x66) {
                16
            } else {
                32
            };
            for (opcode, group) in (0..=5).map(|g| (0, g)).chain([
                (1, 0),
                (1, 1),
                (1, 2),
                (1, 3),
                (1, 4),
                (1, 6),
                (1, 7),
            ]) {
                for reg in [false, true] {
                    if reg && opcode == 1 && !matches!(group, 4 | 6) {
                        continue;
                    }
                    let bytes = [prefix, 15, opcode, group << 3 | if reg { 0xc0 } else { 0 }];
                    let raw = &bytes[usize::from(prefix == 0)..];
                    let (i, f) = decode_fields(p, raw, 0, true).unwrap();
                    let kind = descriptor_op(&i).unwrap();
                    assert_eq!(i.mnemonic, kind.mnemonic());
                    assert!(i.available);
                    assert_eq!(f.modrm, Some(raw.len() as u8 - 1));
                    let ring0 = matches!(kind, Lldt | Ltr | Lgdt | Lidt | Lmsw | Invlpg);
                    assert_eq!(
                        diagnostics(&i, Some(3)).unwrap().fault,
                        ring0.then_some(Exception::GeneralProtection)
                    );
                    assert_eq!(
                        i.effects.written,
                        if matches!(kind, Verr | Verw) { ZF } else { 0 }
                    );
                    if reg {
                        assert_eq!(i.operands[0], R::gpr(0, width).unwrap().operand());
                    } else {
                        let bits = match kind {
                            Lgdt | Lidt | Sgdt | Sidt => {
                                if mode == 64 {
                                    80
                                } else {
                                    48
                                }
                            }
                            Invlpg => 0,
                            _ => 16,
                        };
                        assert!(matches!(i.operands[0],Operand::Mem(m) if m.width==bits));
                        #[cfg(feature = "encode")]
                        {
                            let Operand::Mem(mut m) = i.operands[0] else {
                                unreachable!()
                            };
                            m.width += 8;
                            assert!(exact(&i, &[Operand::Mem(m)]).is_err());
                        }
                    }
                    #[cfg(feature = "encode")]
                    {
                        let mut out = [0; 15];
                        let n = encode(&i, 0, &mut out).unwrap();
                        let j = decode_fields(p, &out[..n], 0, true).unwrap().0;
                        assert_eq!(i.code, j.code);
                        assert_eq!(i.operands(), j.operands());
                    }
                }
            }
        }
    }
}

#[test]
fn mandatory_prefix_and_profile_are_checked_separately() {
    let lkgs = [0xf2, 15, 0, 0xf1];
    let (i, _) = decode_fields(DEFAULT, &lkgs, 0, true).unwrap();
    assert_eq!(descriptor_op(&i), Some(Lkgs));
    assert_eq!(loaded_segment(&i), Some(R::GS));
    for q in [profile(32), profile(16), DEFAULT.with_extensions_1(0)] {
        let (j, _) = decode_fields(q, &lkgs, 0, true).unwrap();
        assert!(!j.available);
        assert_eq!(diagnostics(&j, None).unwrap().invalid_mode, q.mode != 64);
    }
    let rstorssp = [0xf3, 15, 1, 0x2d, 0x12, 0, 0, 0];
    let (i, _) = decode_fields(DEFAULT, &rstorssp, 0x800, true).unwrap();
    assert_eq!(descriptor_op(&i), Some(Rstorssp));
    assert_eq!(
        (
            i.effects.reads,
            i.effects.writes,
            i.effects.written,
            i.effects.cleared
        ),
        (1, 1, CF, STATUS & !CF)
    );
    assert!(
        !decode_fields(
            DEFAULT.with_options(ALL_FEATURES & !CET_SS),
            &rstorssp,
            0,
            true
        )
        .unwrap()
        .0
        .available
    );
    let (missing, _) = decode_fields(DEFAULT, &lkgs[1..], 0, true).unwrap();
    assert_eq!(descriptor_op(&missing), Some(Lkgs));
    assert!(!missing.available && missing.modifiers & INVALID_ENCODING != 0);
    assert_eq!(
        decode_fields(DEFAULT, &rstorssp[1..], 0, true),
        Err(Error::Unsupported)
    );
    for mr in [0xd5, 0xd6] {
        let raw = [15, 1, mr];
        let (j, _) = decode_fields(DEFAULT, &raw, 0, true).unwrap();
        assert_eq!(descriptor_op(&j), None);
    }
    let raw = [0xf0, 15, 1, 0];
    let (j, _) = decode_fields(DEFAULT, &raw, 0, true).unwrap();
    assert_eq!(diagnostics(&j, None).unwrap().lock, LockUse::Forbidden);
    assert!(!j.available);
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 15];
        let n = encode(&i, 0x820, &mut out).unwrap();
        let k = decode_fields(DEFAULT, &out[..n], 0x820, true).unwrap().0;
        assert!(matches!(k.operands[0],Operand::Mem(m) if m.width==64 && m.target==Some(0x81a)));
        for kind in [Invlpg, Lgdt, Lidt, Sgdt, Sidt, Rstorssp] {
            assert!(kind.build(DEFAULT, R::RAX.operand()).is_err())
        }
    }
}

#[cfg(feature = "asm")]
mod llvm;
#[cfg(feature = "asm")]
#[test]
#[ignore = "Requires llvm-mc with APX"]
fn llvm_descriptor_forms() {
    use varcha_core::Syntax;
    let mut inputs = Vec::new();
    for kind in DescriptorOp::ALL {
        let name = kind.mnemonic();
        for mem in [
            "[rax]",
            "[r11-128]",
            "[r12+r11*2+128]",
            "[r21+r27*4+42]",
            "[r13d]",
            "[r23d]",
        ] {
            inputs.push(format!("{name} {mem}"));
        }
        if matches!(kind, Sldt | Str | Smsw) {
            for reg in [
                "ax", "r9w", "r23w", "edx", "r11d", "r21d", "rcx", "r14", "r31",
            ] {
                inputs.push(format!("{name} {reg}"))
            }
        } else if kind.reads_selector() || kind == Lmsw {
            for reg in ["ax", "r11w", "r22w"] {
                inputs.push(format!("{name} {reg}"))
            }
        }
    }
    assert_eq!(inputs.len(), 135);
    let expected = llvm::assemble(&inputs, Syntax::Intel);
    for syntax in [Syntax::Intel, Syntax::Gas] {
        let mut lines = Vec::new();
        for (src, bytes) in inputs.iter().zip(&expected) {
            let (i, _) =
                decode_fields(DEFAULT, bytes, 0, true).unwrap_or_else(|e| panic!("{src} {e:?}"));
            let j = select(
                DEFAULT,
                Mnemonic::named(i.mnemonic).unwrap(),
                i.operands(),
                Modifiers::NONE,
            )
            .unwrap_or_else(|e| panic!("{src} {e:?}"));
            let mut out = [0; 15];
            let n = encode(&j, 0, &mut out).unwrap();
            assert_eq!(&out[..n], bytes, "{src}");
            let mut text = String::new();
            format(&j, syntax, &mut text).unwrap();
            lines.push(text);
        }
        for ((bytes, actual), line) in expected
            .iter()
            .zip(llvm::assemble(&lines, syntax))
            .zip(lines)
        {
            assert_eq!(bytes, &actual, "{line}");
        }
    }
}
