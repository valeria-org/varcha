use varcha_core::{Error, Operand, Profile, State, Target};
use varcha_x86::*;

fn strict(p: Profile) -> Profile {
    p.with_options(p.options | STRICT_ENCODING)
}

#[test]
fn locked_prefetchw_keeps_the_complete_instruction() {
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode).with_options(ALL_FEATURES);
        let b = [0xf0, 0x0f, 0x0d, 0x08, 0x90];
        let (i, fields) = decode_fields(p, &b, 0x1000, true).unwrap();
        assert_eq!(i.mnemonic, "prefetchw");
        assert_eq!(i.bytes, &b[..4]);
        assert_eq!(i.advance, 4);
        assert!(matches!(i.operands(), [Operand::Mem(_)]));
        assert_eq!(fields.prefixes.len, 1);
        assert_eq!(fields.modrm, Some(3));
        assert_eq!(i.modifiers & (LOCK | INVALID_LOCK), LOCK | INVALID_LOCK);
        assert!(!i.available);
        let d = diagnostics(&i, None).unwrap();
        assert_eq!(d.lock, LockUse::Forbidden);
        assert_eq!(d.hint, Some(HintStatus::Defined));
        assert_eq!(d.fault, Some(Exception::InvalidOpcode));
        assert_eq!(decode_fields(strict(p), &b, 0, true), Err(Error::Invalid));
        assert_eq!(
            decode_fields(p, &b[4..], 0x1004, true).unwrap().0.mnemonic,
            "nop"
        );
        #[cfg(feature = "format")]
        {
            let mut s = String::new();
            format(&i, varcha_core::Syntax::Intel, &mut s).unwrap();
            assert!(s.starts_with("lock prefetchw "), "{s}");
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0xcc; 15];
            assert_eq!(encode(&i, i.ip, &mut out), Err(Error::Profile));
            assert_eq!(out, [0xcc; 15]);
        }
    }
}

#[test]
fn illegal_prefix_retains_address_spans_and_bounds() {
    let b = [0xf0, 0x0f, 0x0d, 0x8c, 0x48, 0xf0, 0, 0, 0];
    let (i, f) = decode_fields(DEFAULT, &b, 0, true).unwrap();
    assert_eq!(f.sib, Some(4));
    assert_eq!(f.displacement, Some(Span { offset: 5, len: 4 }));
    assert_eq!(i.bytes, &b);
    for end in 0..b.len() {
        assert_eq!(
            decode_fields(DEFAULT, &b[..end], 0, true),
            Err(Error::Truncated)
        );
        assert!(matches!(
            decode_fields(DEFAULT, &b[..end], 0, false),
            Err(Error::NeedMore(_))
        ));
    }
    let rip = [0xf0, 0x0f, 0x0d, 0x0d, 0xfc, 0xff, 0xff, 0xff];
    let i = decode_fields(DEFAULT, &rip, 0x1000, true).unwrap().0;
    assert!(matches!(i.operands[0], Operand::Mem(m) if m.target==Some(0x1004)));
    let mut overlong = [0x66; 16];
    overlong[7..].copy_from_slice(&b);
    assert_eq!(
        decode_fields(DEFAULT, &overlong, 0, false),
        Err(Error::Invalid)
    );
    assert_eq!(
        decode_fields(DEFAULT, &overlong[1..], 0, false)
            .unwrap()
            .0
            .bytes
            .len(),
        15
    );
}

#[test]
fn lock_checks_include_destination_kind_and_prefix_family() {
    for &b in &[
        &[0xf0, 1, 0xc0][..],
        &[0xf0, 0xd8, 0],
        &[0xf0, 0xd5, 0, 0xa1, 0, 0, 0, 0, 0, 0, 0, 0],
        &[0xf0, 0xc5, 0xf8, 0x58, 0xc1],
        &[0xf0, 0x0f, 0x1f, 0],
        &[0xf0, 0x90],
    ] {
        let (i, state) = decode(DEFAULT, b, 0, State { a: 2, b: 3 }, true).unwrap();
        assert_eq!(state, State { a: 2, b: 3 });
        assert_eq!(i.bytes, b);
        assert_eq!(
            diagnostics(&i, None).unwrap().lock,
            LockUse::Forbidden,
            "{b:x?}"
        );
        assert_eq!(
            decode_fields(strict(DEFAULT), b, 0, true),
            Err(Error::Invalid),
            "{b:x?}"
        );
    }
    for p in [DEFAULT, strict(DEFAULT)] {
        let i = decode_fields(p, &[0xf0, 1, 8], 0, true).unwrap().0;
        assert!(i.available);
        assert_eq!(diagnostics(&i, None).unwrap().lock, LockUse::Allowed);
        assert_eq!(diagnostics(&i, None).unwrap().fault, None);
        let i = decode_fields(p, &[0xb0, 0xf0], 0, true).unwrap().0;
        assert_eq!(diagnostics(&i, None).unwrap().lock, LockUse::Absent);
    }
}

#[test]
fn faults_are_scoped_to_known_conditions() {
    let d = |b: &[u8], cpl| diagnostics(&decode_fields(DEFAULT, b, 0, true).unwrap().0, cpl);
    assert!(d(&[0xf4], None).unwrap().requires_ring0);
    for cpl in [None, Some(0)] {
        assert_eq!(d(&[0xf4], cpl).unwrap().fault, None);
    }
    for cpl in 1..=3 {
        assert_eq!(
            d(&[0xf4], Some(cpl)).unwrap().fault,
            Some(Exception::GeneralProtection)
        );
    }
    for b in [[0x0f, 0x0b], [0xf0, 0xf4]] {
        assert_eq!(
            d(&b, Some(3)).unwrap().fault,
            Some(Exception::InvalidOpcode)
        );
    }
    assert_eq!(d(&[0x90], Some(4)), Err(Error::Operand));
    let i = decode_fields(DEFAULT.with_options(0), &[0x0f, 0x0d, 8], 0, true)
        .unwrap()
        .0;
    assert!(!i.available);
    assert_eq!(diagnostics(&i, None).unwrap().fault, None);
    let mut foreign = i;
    foreign.profile = Profile::new(Target::Arm, 64);
    assert_eq!(diagnostics(&foreign, None), Err(Error::Unsupported));
}

#[test]
fn privilege_checks_preserve_unknown_execution_state() {
    // LLVM MC 21.1.0, x86_64. Group 2 must not affect neighboring ENQCMD or CRC32.
    for (b, name, ring0, gp) in [
        (&[0xf3, 0x0f, 0x3a, 0xf0, 0xc0, 1][..], "hreset", true, true),
        (
            &[0x62, 0xec, 0x7e, 8, 0xf8, 12, 0x24],
            "enqcmds",
            true,
            true,
        ),
        (
            &[0x62, 0xec, 0x7f, 8, 0xf8, 12, 0x24],
            "enqcmd",
            false,
            false,
        ),
        (&[0x62, 0xec, 0x7e, 8, 0xf2, 0x4d, 0], "invpcid", true, true),
        (&[0x62, 0xec, 0x7e, 8, 0xf0, 0x4d, 0], "invept", true, false),
        (
            &[0x62, 0xec, 0x7e, 8, 0xf1, 0x4d, 0],
            "invvpid",
            true,
            false,
        ),
        (
            &[0x62, 0xec, 0xfd, 8, 0x65, 12, 0x24],
            "wrussq",
            true,
            false,
        ),
    ] {
        let i = decode_fields(DEFAULT, b, 0, true).unwrap().0;
        assert_eq!(i.mnemonic, name);
        assert_eq!(diagnostics(&i, None).unwrap().requires_ring0, ring0);
        assert_eq!(diagnostics(&i, Some(0)).unwrap().fault, None);
        assert_eq!(
            diagnostics(&i, Some(3)).unwrap().fault,
            gp.then_some(Exception::GeneralProtection),
            "{name}"
        );
        let unavailable = decode_fields(DEFAULT.with_options(0), b, 0, true)
            .unwrap()
            .0;
        assert!(!unavailable.available, "{name}");
        assert_eq!(diagnostics(&unavailable, Some(3)).unwrap().fault, None);
    }
}

#[test]
fn legacy_shapes_and_explicit_traps_are_distinct() {
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode).with_options(ALL_FEATURES);
        let (i, f) = decode_fields(p, &[0x82, 0xc0, 1, 0x90], 0, true).unwrap();
        let d = diagnostics(&i, None).unwrap();
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.bytes, &[0x82, 0xc0, 1]);
        assert_eq!(f.immediate, Some(Span { offset: 2, len: 1 }));
        assert_eq!(i.available, mode != 64);
        assert_eq!(d.invalid_mode, mode == 64);
        assert_eq!(d.fault, (mode == 64).then_some(Exception::InvalidOpcode));
        let i = decode_fields(p, &[0xd6], 0, true).unwrap().0;
        assert_eq!(i.mnemonic, if mode == 64 { "udb" } else { "salc" });
        assert!(i.available);
        assert_eq!(
            diagnostics(&i, None).unwrap().fault,
            (mode == 64).then_some(Exception::InvalidOpcode)
        );
        let i = decode_fields(p, &[0x0f, 0xc7, 0xc8], 0, true).unwrap().0;
        let d = diagnostics(&i, None).unwrap();
        assert!(d.invalid_operand);
        assert!(!i.available);
        assert_eq!(d.fault, Some(Exception::InvalidOpcode));
    }
}
