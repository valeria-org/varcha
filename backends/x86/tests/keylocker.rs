use varcha_core::{Error, Operand};
use varcha_x86::*;

#[test]
fn handle_sizes_implicit_access_and_overloaded_dc() {
    for (mr, kind, width) in [
        (0, KeyLockerOp::Aesencwide128kl, 384),
        (8, KeyLockerOp::Aesdecwide128kl, 384),
        (16, KeyLockerOp::Aesencwide256kl, 512),
        (24, KeyLockerOp::Aesdecwide256kl, 512),
    ] {
        let bytes = [0xf3, 0x4e, 0x0f, 0x38, 0xd8, mr];
        let (i, _) = decode_fields(DEFAULT, &bytes, 0, true).unwrap();
        assert_eq!(key_locker_op(&i), Some(kind));
        assert!(matches!(i.operands(),[Operand::Mem(m)] if m.width==width));
        let implicit = legacy38_implicit(&i).unwrap();
        assert_eq!((implicit.xmm_reads, implicit.xmm_writes), (255, 255));
        assert_eq!((i.effects.reads, i.effects.writes), (1, 0));
        assert_eq!((i.effects.written, i.effects.cleared), (ZF, STATUS & !ZF));
        for ext in [KL, AESKLE, WIDE_KL] {
            let p = DEFAULT.with_extensions(ALL_EXTENSIONS & !ext);
            let (j, _) = decode_fields(p, &bytes, 0, true).unwrap();
            assert!(!j.available);
            assert_eq!(i.code, j.code);
            #[cfg(feature = "encode")]
            assert_eq!(encode(&j, 0, &mut []), Err(Error::Profile));
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 15];
            let n = encode(&i, 0, &mut out).unwrap();
            assert_eq!(&out[..n], &[0xf3, 0xf, 0x38, 0xd8, mr]);
            let Operand::Mem(mut wrong) = i.operands[0] else {
                panic!()
            };
            wrong.width = 128;
            assert!(kind.build(DEFAULT, &[Operand::Mem(wrong)]).is_err());
        }
    }
    let p = DEFAULT.with_extensions(KL);
    let (a, _) = decode_fields(p, &[0xf3, 0xf, 0x38, 0xdc, 0xd3], 0, true).unwrap();
    let (b, _) = decode_fields(p, &[0xf3, 0xf, 0x38, 0xdc, 0x13], 0, true).unwrap();
    assert!(a.available && !b.available);
    assert_ne!(a.code, b.code);
    assert_eq!(a.mnemonic, "loadiwkey");
    assert_eq!(b.mnemonic, "aesenc128kl");
    assert_eq!(
        legacy38_implicit(&a),
        Some(Legacy38Implicit {
            reads_eax: true,
            xmm_reads: 1,
            xmm_writes: 0
        })
    );
    assert_eq!(legacy38_implicit(&b), None);
    assert_eq!(
        diagnostics(&a, Some(3)).unwrap().fault,
        Some(Exception::GeneralProtection)
    );
    assert_eq!(diagnostics(&a, Some(0)).unwrap().fault, None);
    for (op, read, write) in [(0xfa, 1, 0x77), (0xfb, 3, 0x7f)] {
        let bytes = [0xf3, 0xf, 0x38, op, 0xd3];
        let (i, _) = decode_fields(DEFAULT, &bytes, 0, true).unwrap();
        assert_eq!(
            legacy38_implicit(&i),
            Some(Legacy38Implicit {
                reads_eax: false,
                xmm_reads: read,
                xmm_writes: write
            })
        );
        assert_eq!(
            (i.effects.reads, i.effects.writes, i.effects.cleared),
            (2, 1, STATUS)
        );
    }
    let (sha, _) = decode_fields(DEFAULT, &[0xf, 0x38, 0xcb, 0xd3], 0, true).unwrap();
    assert_eq!(legacy38_implicit(&sha).unwrap().xmm_reads, 1);
}

#[test]
fn rao_int_width_promotion_and_feature_gating() {
    for (pp, name) in ["aadd", "aand", "axor", "aor"].into_iter().enumerate() {
        let raw = [0x62, 0xec, 0x78 | pp as u8, 8, 0xfc, 0x6c, 0xd8, 0x80];
        let (i, f) = decode_fields(DEFAULT, &raw, 0, true).unwrap();
        assert_eq!(i.mnemonic, name);
        assert!(i.available);
        assert_eq!(f.displacement.unwrap().len, 1);
        assert_eq!(
            (i.effects.reads, i.effects.writes, i.effects.written),
            (3, 1, 0)
        );
        assert_eq!(i.modifiers, EVEX);
        let [Operand::Mem(mem), Operand::Reg(src)] = i.operands() else {
            panic!()
        };
        assert_eq!(*src, Register::gpr(21, 32).unwrap().id());
        assert_eq!(mem.base, Register::gpr(16, 64).unwrap().id());
        assert_eq!(mem.index, Register::gpr(19, 64).unwrap().id());
        assert_eq!((mem.scale, mem.width, mem.displacement), (8, 32, -128));
        for p in [
            DEFAULT.with_options(ALL_FEATURES & !APX),
            DEFAULT.with_extensions(ALL_EXTENSIONS & !RAO_INT),
        ] {
            let (j, _) = decode_fields(p, &raw, 0, true).unwrap();
            assert!(!j.available);
            assert_eq!(i.code, j.code);
        }
        for d in [0x18, 0x0c, 0x09] {
            let mut invalid = raw;
            invalid[3] = d;
            assert!(decode_fields(DEFAULT, &invalid, 0, true).is_err());
        }
    }
    for raw in [
        [0xf3, 0xf, 0x38, 0xdf, 0xc0],
        [0xf3, 0xf, 0x38, 0xfa, 0x00],
        [0xf3, 0xf, 0x38, 0xd8, 0x38],
        [0xf3, 0xf, 0x38, 0xfc, 0xd3],
    ] {
        assert!(matches!(
            decode_fields(DEFAULT, &raw, 0, true),
            Err(Error::Invalid)
        ));
    }
}

#[cfg(feature = "asm")]
mod llvm;
#[cfg(feature = "asm")]
#[test]
#[ignore = "Requires llvm-mc with APX and Key Locker"]
fn llvm_conformance() {
    use varcha_core::Syntax;
    let mut lines: Vec<String> = [
        "loadiwkey xmm11,xmm13",
        "encodekey128 r11d,r13d",
        "encodekey256 r11d,r13d",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    for mem in ["[rax]", "[r13-17]", "[r12+r11*4+128]", "[eax+esi*8]"] {
        for op in ["aesenc", "aesdec"] {
            for bits in [128, 256] {
                lines.push(format!("{op}{bits}kl xmm11,{mem}"));
                lines.push(format!("{op}wide{bits}kl {mem}"));
            }
        }
        for name in ["aadd", "aand", "aor", "axor"] {
            for src in ["r13d", "r13"] {
                lines.push(format!("{name} {mem},{src}"));
                lines.push(format!("{{evex}} {name} {mem},{src}"));
            }
        }
    }
    for name in ["aadd", "aand", "aor", "axor"] {
        for src in ["r21d", "r21"] {
            lines.push(format!("{name} [r16+r19*8-128],{src}"));
        }
    }
    assert_eq!(lines.len(), 107);
    let expected = llvm::assemble(&lines, Syntax::Intel);
    for syntax in [Syntax::Intel, Syntax::Gas] {
        let mut printed = Vec::new();
        for (src, bytes) in lines.iter().zip(&expected) {
            let (i, _) =
                decode_fields(DEFAULT, bytes, 0, true).unwrap_or_else(|e| panic!("{src} {e:?}"));
            let mut out = [0; 15];
            let n = encode(&i, 0, &mut out).unwrap();
            assert_eq!(&out[..n], bytes, "{src}");
            if !src.starts_with('{') {
                let j = select(
                    DEFAULT,
                    Mnemonic::named(i.mnemonic).unwrap(),
                    i.operands(),
                    Modifiers::NONE,
                )
                .unwrap_or_else(|e| panic!("{src} {e:?}"));
                let n = encode(&j, 0, &mut out).unwrap();
                assert_eq!(&out[..n], bytes, "{src}");
            }
            let mut text = String::new();
            format(&i, syntax, &mut text).unwrap();
            printed.push(text);
        }
        for ((bytes, actual), line) in expected
            .iter()
            .zip(llvm::assemble(&printed, syntax))
            .zip(printed)
        {
            assert_eq!(bytes, &actual, "{line}");
        }
    }
}
