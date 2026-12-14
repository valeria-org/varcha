use varcha_core::{Error, Flow, Operand, Profile, Target};
use varcha_x86::*;

fn p(mode: u32) -> Profile {
    Profile::new(Target::X86, mode).with_extensions(RTM)
}

#[test]
fn fallback_uses_full_eip_or_rip_even_with_a_short_displacement() {
    for mode in [16, 32, 64] {
        for bits in [16, 32] {
            for displacement in [-32768i32, -1, 0, 1, 32767, 32768, i32::MIN, i32::MAX] {
                if bits == 16 && i16::try_from(displacement).is_err() {
                    continue;
                }
                let mut raw = Vec::new();
                if (bits == 16) != (mode == 16) {
                    raw.push(0x66);
                }
                raw.extend([0xc7, 0xf8]);
                raw.extend(&displacement.to_le_bytes()[..bits / 8]);
                for ip in [0u64, 0xfffc, 0xffff_fffc, 0xffff_ffff_ffff_fffc] {
                    let profile = p(mode);
                    let (i, f) = decode_fields(profile, &raw, ip, true).unwrap();
                    assert!(is_xbegin(&i) && i.available);
                    assert_eq!((i.flow, width(&i)), (Flow::Conditional, bits as u16));
                    assert_eq!((i.effects.reads, i.effects.writes), (1, 0));
                    let mask = if mode == 64 {
                        u64::MAX
                    } else {
                        u64::from(u32::MAX)
                    };
                    let target = ip
                        .wrapping_add(raw.len() as u64)
                        .wrapping_add_signed(displacement.into())
                        & mask;
                    assert_eq!(i.operands(), [Operand::Target(target)]);
                    assert_eq!(
                        f.immediate,
                        Some(Span {
                            offset: (raw.len() - bits / 8) as u8,
                            len: (bits / 8) as u8
                        })
                    );
                    assert_eq!(f.modrm, Some(f.immediate.unwrap().offset - 1));
                    assert_eq!(
                        relative_target_bits(&i, (bits / 8) as u8),
                        if mode == 64 { 64 } else { 32 }
                    );
                    #[cfg(feature = "encode")]
                    {
                        let j = xbegin(profile, target, bits as u8).unwrap();
                        let mut out = [0; 15];
                        let n = encode(&j, ip, &mut out).unwrap();
                        assert_eq!(raw, out[..n]);
                        assert_eq!(i.code, j.code);
                    }
                }
            }
        }
    }
}

#[test]
fn mandatory_prefix_exclusions_keep_shape_and_do_not_imply_hle() {
    for mode in [16, 32, 64] {
        let profile = p(mode);
        for prefix in [&[0x66][..], &[0xf2], &[0xf3], &[0x66, 0xf3], &[0x66, 0x48]] {
            if prefix.ends_with(&[0x48]) && mode != 64 {
                continue;
            }
            for byte in [0xd5, 0xd6] {
                let raw = [prefix, &[0x0f, 0x01, byte]].concat();
                let i = decode_fields(profile, &raw, 0, true).unwrap().0;
                assert_eq!(i.bytes, raw);
                assert!(!i.available);
                assert_eq!(
                    diagnostics(&i, None).unwrap().fault,
                    Some(Exception::InvalidOpcode)
                );
                assert_eq!(
                    decode_fields(profile.with_options(STRICT_ENCODING), &raw, 0, true)
                        .unwrap_err(),
                    Error::Invalid
                );
                #[cfg(feature = "encode")]
                assert_eq!(encode(&i, 0, &mut [0; 15]), Err(Error::Profile));
            }
        }
        for rep in [0xf2, 0xf3] {
            for op in [0xc6, 0xc7] {
                let raw = [rep, op, 0xf8, 1, 0, 0, 0];
                let i = decode_fields(profile, &raw, 0, true).unwrap().0;
                assert!(i.available);
                assert_eq!(hle(&i), None);
                #[cfg(feature = "encode")]
                {
                    let mut out = [0; 15];
                    let n = encode(&i, 0, &mut out).unwrap();
                    if op == 0xc6 {
                        assert_eq!(out[..n], i.bytes[1..]);
                    } else {
                        assert_eq!(
                            decode_fields(profile, &out[..n], 0, true)
                                .unwrap()
                                .0
                                .operands(),
                            i.operands()
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn feature_gates_are_separate_from_lock_and_transaction_state() {
    for raw in [
        &[0xc6, 0xf8, 0xa5][..],
        &[0xc7, 0xf8, 0, 0, 0, 0],
        &[0x0f, 0x01, 0xd5],
        &[0x0f, 0x01, 0xd6],
    ] {
        for n in 0..raw.len() {
            assert_eq!(
                decode_fields(DEFAULT, &raw[..n], 0, true).unwrap_err(),
                Error::Truncated
            );
            assert!(matches!(
                decode_fields(DEFAULT, &raw[..n], 0, false),
                Err(Error::NeedMore(_))
            ));
        }
        let test = raw.ends_with(&[0xd6]);
        for extensions in [0, RTM, HLE, RTM | HLE] {
            let profile = DEFAULT.with_extensions(extensions);
            let i = decode_fields(profile, raw, 0, true).unwrap().0;
            let enabled = extensions & RTM != 0 || test && extensions & HLE != 0;
            assert_eq!(i.available, enabled);
            assert_eq!(
                diagnostics(&i, None).unwrap().fault,
                (!enabled).then_some(Exception::InvalidOpcode)
            );
            assert_eq!(i.effects.written, if test { ZF } else { 0 });
            assert_eq!(i.effects.cleared, if test { STATUS & !ZF } else { 0 });
            #[cfg(feature = "encode")]
            if !enabled {
                let mut b = [0xcc; 15];
                assert_eq!(encode(&i, 0, &mut b), Err(Error::Profile));
                assert_eq!(b, [0xcc; 15]);
            }
        }
        let invalid = [&[0xf0][..], raw].concat();
        let i = decode_fields(DEFAULT, &invalid, 0, true).unwrap().0;
        assert_eq!(i.bytes, invalid);
        assert_eq!(diagnostics(&i, None).unwrap().lock, LockUse::Forbidden);
        assert!(!i.available);
        let strict = DEFAULT.with_options(ALL_FEATURES | STRICT_ENCODING);
        assert_eq!(
            decode_fields(strict, &invalid, 0, true).unwrap_err(),
            Error::Invalid
        );
    }
    for op in [0xc6, 0xc7] {
        for mr in 0..=255 {
            let b = [op, mr, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            let got = decode_fields(DEFAULT, &b, 0, true)
                .is_ok_and(|(i, _)| matches!(i.mnemonic, "xbegin" | "xabort"));
            assert_eq!(got, mr == 0xf8);
        }
    }
}

#[cfg(feature = "asm")]
#[test]
fn selection_and_checked_widening() {
    use Mnemonic::*;
    for (op, bytes) in [
        (Xtest, &[0x0f, 0x01, 0xd6][..]),
        (Xend, &[0x0f, 0x01, 0xd5]),
    ] {
        let i = select(DEFAULT, op, &[], Modifiers::NONE).unwrap();
        let mut b = [0; 15];
        let n = encode(&i, 0, &mut b).unwrap();
        assert_eq!(b[..n], *bytes);
        let j = from_code(DEFAULT, i.code, 0, &[]);
        assert!(j.is_ok());
    }
    let mut i = select(
        DEFAULT,
        Xbegin,
        &[Operand::Target(0x10000)],
        Modifiers::BRANCH16,
    )
    .unwrap();
    let mut b = [0xcc; 15];
    assert_eq!(encode(&i, 0, &mut b), Err(Error::Range));
    assert_eq!(b, [0xcc; 15]);
    assert!(promote(&mut i));
    assert!(!promote(&mut i));
    assert_eq!(encode(&i, 0, &mut b), Ok(6));
    assert_eq!(b[..6], [0xc7, 0xf8, 0xfa, 0xff, 0, 0]);
    assert_eq!(
        select(DEFAULT, Xabort, &[Operand::Imm(256)], Modifiers::NONE).unwrap_err(),
        Error::Range
    );
    assert!(xbegin(DEFAULT, 10, 8).is_err());
    let amd = DEFAULT.with_options(ALL_FEATURES | AMD_BRANCHES);
    let j = decode_fields(amd, &[0x66, 0xc7, 0xf8, 2, 0], 0x1_fffe, true)
        .unwrap()
        .0;
    assert_eq!(j.operands(), [Operand::Target(0x2_0005)]);
}

#[cfg(all(feature = "asm", feature = "format"))]
mod llvm;
#[cfg(all(feature = "asm", feature = "format"))]
#[test]
#[ignore = "Requires llvm-mc"]
fn llvm_rtm() {
    use Mnemonic::*;
    use varcha_core::Syntax::*;
    for syntax in [Intel, Gas] {
        let mut lines = Vec::new();
        let mut expected = Vec::new();
        for mode in [16, 32, 64] {
            for op in [Xabort, Xend, Xtest] {
                for imm in 0..=255 {
                    if op != Xabort && imm > 0 {
                        break;
                    }
                    let arg = [Operand::Imm(imm)];
                    let i = select(
                        p(mode),
                        op,
                        if op == Xabort { &arg } else { &[] },
                        Modifiers::NONE,
                    )
                    .unwrap();
                    let mut line = format!(".code{mode}\n");
                    format(&i, syntax, &mut line).unwrap();
                    lines.push(line);
                    let mut b = [0; 15];
                    let n = encode(&i, 0, &mut b).unwrap();
                    expected.push(b[..n].to_vec());
                }
            }
        }
        assert_eq!(lines.len(), 774);
        assert_eq!(llvm::assemble(&lines, syntax), expected);
    }
}
