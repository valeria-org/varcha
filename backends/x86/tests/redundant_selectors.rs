//! Legacy F2/F3 forms with a redundant 66. XED's wider address and
//! selector matrix is checked in tools/check_redundant_selectors.py.
use varcha_core::{Error, Profile, Summary};
use varcha_x86::*;

#[test]
fn legacy_selector_precedence_and_fields() {
    for mode in [16, 32, 64] {
        let p = Profile { mode, ..DEFAULT };
        for profile in [
            p,
            p.with_options(p.options | STRICT_ENCODING),
            p.with_options(0),
        ] {
            let d = CompactDecoder::new(profile).unwrap();
            for (name, base) in [
                ("sqrtsd", &[0xf2, 0x0f, 0x51, 0xc1][..]),
                ("rsqrtss", &[0xf3, 0x0f, 0x52, 0x40, 0x80]),
                ("rcpss", &[0xf3, 0x0f, 0x53, 0xd0]),
                ("addsd", &[0xf2, 0x0f, 0x58, 0xd0]),
                ("mulss", &[0xf3, 0x0f, 0x59, 0xd0]),
                ("cvtss2sd", &[0xf3, 0x0f, 0x5a, 0x07]),
                ("cvttps2dq", &[0xf3, 0x0f, 0x5b, 0xd0]),
                ("subsd", &[0xf2, 0x0f, 0x5c, 0xc0]),
                ("minss", &[0xf3, 0x0f, 0x5d, 0x08]),
                ("divsd", &[0xf2, 0x0f, 0x5e, 0xf0]),
                ("maxss", &[0xf3, 0x0f, 0x5f, 0xc0]),
                ("movdqu", &[0xf3, 0x0f, 0x6f, 0xd0]),
                ("pshufhw", &[0xf3, 0x0f, 0x70, 0x40, 0x80, 0x39]),
                ("pshuflw", &[0xf2, 0x0f, 0x70, 0xc1, 0x1b]),
                ("movdqu", &[0xf3, 0x0f, 0x7f, 0x03]),
                ("cvtpd2dq", &[0xf2, 0x0f, 0xe6, 0xe0]),
                ("hreset", &[0xf3, 0x0f, 0x3a, 0xf0, 0xc0, 1]),
            ] {
                let (plain, plain_fields) = decode_fields(profile, base, 0, true).unwrap();
                assert_eq!(plain.mnemonic, name);
                for order in [[0x66, base[0]], [base[0], 0x66]] {
                    let bytes = [&order[..], &base[1..]].concat();
                    let view = d.decode(&bytes, 0, true).unwrap();
                    let (i, fields) = decode_fields(profile, &bytes, 0, false).unwrap();
                    assert_eq!(view.expand_fields(), (i, fields));
                    assert_eq!(view.summary(0), Summary::from_instruction(&i, 0));
                    assert_eq!(i.bytes, bytes);
                    assert_eq!(i.code, plain.code);
                    assert_eq!(i.available, plain.available);
                    assert_eq!(i.effects, plain.effects);
                    assert_eq!(i.operands, plain.operands);
                    assert_eq!(i.modifiers, plain.modifiers);
                    assert_eq!(fields.prefixes.len, 2);
                    assert_eq!(fields.opcode.offset, plain_fields.opcode.offset + 1);
                    assert_eq!(fields.modrm, plain_fields.modrm.map(|n| n + 1));
                    for (field, control) in [
                        (fields.displacement, plain_fields.displacement),
                        (fields.immediate, plain_fields.immediate),
                    ] {
                        assert_eq!(
                            field,
                            control.map(|s| Span {
                                offset: s.offset + 1,
                                ..s
                            })
                        );
                    }
                    for n in 0..bytes.len() {
                        assert_eq!(d.decode(&bytes[..n], 0, true), Err(Error::Truncated));
                        assert!(matches!(
                            d.summary(&bytes[..n], 0, false),
                            Err(Error::NeedMore(_))
                        ));
                    }
                    #[cfg(feature = "encode")]
                    if i.available {
                        let rebuilt =
                            from_code(profile, i.code, i.modifiers, i.operands()).unwrap();
                        for source in [i, rebuilt] {
                            let mut out = [0; 15];
                            let n = encode(&source, 0, &mut out).unwrap();
                            assert_eq!(&out[..n], base, "{mode} {name}");
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn redundant_prefixes_do_not_enable_unassigned_forms_or_legalize_lock() {
    for mode in [16, 32, 64] {
        let p = Profile { mode, ..DEFAULT };
        for bytes in [
            &[0x66, 0xf2, 0x0f, 0x6f, 0xd0][..],
            &[0xf3, 0x66, 0x0f, 0x28, 0xc1],
            &[0xf2, 0x66, 0x0f, 0x3a, 0xf0, 0xc0, 1],
            &[0x66, 0xf3, 0x0f, 0x3a, 0xf0, 0xc1, 1],
        ] {
            assert!(matches!(
                decode_fields(p, bytes, 0, true),
                Err(Error::Unsupported | Error::Invalid)
            ));
        }
        let bytes = [0x66, 0xf0, 0xf2, 0x0f, 0xe6, 0xe0];
        let (i, _) = decode_fields(p, &bytes, 0, true).unwrap();
        assert_ne!(i.modifiers & INVALID_LOCK, 0);
        assert_eq!(i.bytes, bytes);
        assert!(!i.available);
        let strict = p.with_options(p.options | STRICT_ENCODING);
        assert_eq!(decode_fields(strict, &bytes, 0, true), Err(Error::Invalid));
    }
}
