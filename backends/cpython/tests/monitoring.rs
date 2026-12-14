//! CPython 3.12.10 DE_INSTRUMENT, _Py_GetBaseOpcode and static sys.monitoring cases.
use varcha_core::{Error, Flow, Operand, State};
use varcha_cpython::{metadata::validate_code_object, *};

const P: varcha_core::Profile = PY312_MONITORED;

#[test]
fn profiles_and_physical_words() {
    for profile in [PY311, PY311_ADAPTIVE, PY312, PY312_ADAPTIVE] {
        for code in 237..=254 {
            assert_eq!(name_for(profile, code), None);
            assert_eq!(monitoring_event(profile, code, 0), None);
            assert_eq!(word_for(profile, &[code, 0], true), Err(Error::Unsupported));
        }
    }
    for p in [
        PY312.with_options(MONITORING),
        PY311.with_options(3),
        PY312.with_options(7),
    ] {
        assert_eq!(word_for(p, &[9, 0], true), Err(Error::Profile));
    }
    assert_eq!(word_for(P, &[255, 0], true), Err(Error::Unsupported));
    for (code, event) in [(253, Event::Instruction), (254, Event::Line)] {
        let bytes = [code, 7];
        assert_eq!(monitoring_event(P, code, 7), Some(event));
        assert_eq!(word_for(P, &bytes, true).unwrap().opcode, code);
        assert_eq!(baseline_opcode(P, code), None);
        assert_eq!(cache_layout(P, code), None);
        assert_eq!(stack_io_for(P, code, 7, None), None);
        assert_eq!(
            decode(P, &bytes, 0, State::default(), true).unwrap_err(),
            Error::Context
        );
        assert_eq!(
            deoptimize_stream(P, &bytes, 0, &mut []),
            Err(Error::Context)
        );
    }
    assert_eq!(monitoring_event(P, 240, 0), Some(Event::PyStart));
    assert_eq!(monitoring_event(P, 240, 1), Some(Event::PyResume));
    assert_eq!(name_for(P, 7), Some("BINARY_OP_ADD_INT"));
    assert_eq!(word_for(P, &[253], false), Err(Error::NeedMore(1)));
    assert_eq!(word_for(P, &[253], true), Err(Error::Truncated));
}

#[test]
fn static_families_use_the_underlying_layout() {
    let source = [144, 1, 248, 1, 253, 254];
    let (i, _) = decode(P, &source, 0x100, State::default(), true).unwrap();
    assert_eq!((i.code, i.opcode_offset, i.advance), (248, 2, 6));
    assert_eq!(i.mnemonic, "INSTRUMENTED_FOR_ITER");
    assert_eq!(i.flow, Flow::Conditional);
    assert_eq!(i.operands(), &[Operand::Target(0x308)]);
    assert_eq!(stack_io_for(P, 248, 257, Some(false)), Some((0, 1)));
    // Both compiler edges leave iterator cleanup to END_FOR in 3.12.
    assert_eq!(stack_io_for(P, 248, 257, Some(true)), Some((0, 1)));
    let baseline = deoptimize(&i).unwrap();
    assert_eq!(baseline.operands, i.operands);
    assert_eq!(baseline.code, 93);
    assert_eq!(baseline.profile, PY312);
    let mut edited = i;
    edited.operands[0] = Operand::Target(0x306);
    assert_eq!(deoptimize(&edited), Err(Error::Context));
    let mut dest = [0; 6];
    assert_eq!(deoptimize_stream(P, &source, 0x100, &mut dest), Ok(6));
    assert_eq!(dest, [144, 1, 93, 1, 0, 0]);
    assert_eq!(
        deoptimize_stream(P, &[246, 2], 0, &mut []),
        Err(Error::Overflow)
    );
    for tail in 2..8 {
        assert_eq!(
            decode(P, &[241; 8][..tail], 0, State::default(), false).unwrap_err(),
            Error::NeedMore(8 - tail)
        );
    }
    #[cfg(feature = "encode")]
    {
        assert_eq!(encode(&i, 0x100, &mut []), Err(Error::Context));
        assert_eq!(encode(&i, 0x200, &mut []), Err(Error::Context));
        assert_eq!(encode(&baseline, 0x100, &mut dest), Ok(6));
    }
    #[cfg(feature = "asm")]
    assert_eq!(
        assemble_for(P, 241, Argument::Oparg(1)),
        Err(Error::Context)
    );

    let (i, _) = decode(P, &[242, 255], 0, State::default(), true).unwrap();
    assert_eq!(
        (i.modifiers, i.flow, i.effects.pop),
        (0xff00, Flow::Return, Some(1))
    );
    assert!(i.operands().is_empty());
    assert_eq!(deoptimize(&i).unwrap().code, 83);
    assert_eq!(
        deoptimize_stream(P, &[144, 1, 242, 0], 0, &mut []),
        Err(Error::Invalid)
    );
    let (i, _) = decode(P, &[237, 7, 253, 254], 0, State::default(), true).unwrap();
    assert_eq!(
        i.operands(),
        &[Operand::Index(1), Operand::Imm(1), Operand::Imm(1)]
    );
    #[cfg(feature = "format")]
    {
        let mut text = String::new();
        format(&i, Default::default(), &mut text).unwrap();
        assert_eq!(
            text,
            "INSTRUMENTED_LOAD_SUPER_ATTR NULL|self + #1 (super, 2 args)"
        );
    }
}

#[test]
fn context_skips_opaque_cache_words_and_unwraps_prefixes() {
    let raw = [254, 1, 253, 0, 241, 1, 253, 3, 254, 5, 255, 255, 242, 1];
    let base = [144, 1, 100, 0, 171, 1, 0, 0, 0, 0, 0, 0, 83, 1];
    let mut buf = [0x55; 14];
    assert_eq!(
        resolve_monitoring(P, &raw, &base, 0, &mut buf[..13]),
        Err(Error::Capacity(14))
    );
    assert_eq!(buf, [0x55; 14]);
    assert_eq!(
        resolve_monitoring(P, &raw, &base[..12], 0, &mut buf),
        Err(Error::Context)
    );
    let mut bad = base;
    bad[13] = 2;
    assert_eq!(
        resolve_monitoring(P, &raw, &bad, 0, &mut buf),
        Err(Error::Context)
    );
    bad[13] = 1;
    bad[12] = 9;
    assert_eq!(
        resolve_monitoring(P, &raw, &bad, 0, &mut buf),
        Err(Error::Context)
    );
    bad = base;
    bad[6] = 1;
    assert_eq!(
        resolve_monitoring(P, &raw, &bad, 0, &mut buf),
        Err(Error::Unsupported)
    );
    assert_eq!(buf, [0x55; 14]);
    assert_eq!(resolve_monitoring(P, &raw, &base, 0, &mut buf), Ok(14));
    assert_eq!(&buf[..4], &base[..4]);
    assert_eq!(&buf[4..], &raw[4..]);
    let mut out = [0; 14];
    assert_eq!(deoptimize_stream(P, &buf, 0, &mut out), Ok(14));
    assert_eq!(out, base);
    for direct in [4, 151] {
        assert_eq!(
            resolve_monitoring(P, &[253, 0], &[direct, 0], 0, &mut []),
            Err(Error::Context)
        );
    }
    assert_eq!(
        resolve_monitoring(P, &[254, 0], &[9, 0], 1, &mut []),
        Err(Error::Alignment)
    );
    assert_eq!(
        resolve_monitoring(P, &[254, 0], &[9, 0], u64::MAX - 1, &mut []),
        Err(Error::Overflow)
    );
    assert_eq!(
        resolve_monitoring(PY312_ADAPTIVE, &raw, &base, 0, &mut []),
        Err(Error::Profile)
    );
}

#[test]
fn monitored_cache_and_cleanup_targets_and_companions() {
    let validate =
        |code: &[u8]| validate_code_object(P, code, Some(&[]), Some(&[]), 1, &mut [0; 2]);
    assert_eq!(validate(&[248, 1, 253, 254, 9, 0, 251, 0]), Ok(3));
    assert_eq!(
        validate(&[248, 1, 253, 254, 9, 0, 252, 0]),
        Err(Error::Invalid)
    );
    assert_eq!(validate(&[123, 1, 253, 254, 9, 0, 252, 0]), Ok(3));
    assert_eq!(
        validate(&[123, 1, 253, 254, 9, 0, 254, 0]),
        Err(Error::Context)
    );
    assert_eq!(validate(&[88, 0, 9, 0]), Err(Error::Invalid));
    assert_eq!(validate(&[88, 0, 253, 0]), Err(Error::Context));
    assert_eq!(validate(&[10, 0, 0, 0, 254, 0]), Err(Error::Context));
    assert_eq!(
        validate(&[43, 0, 0, 0, 0, 0, 0, 0, 253, 0]),
        Err(Error::Context)
    );
    assert_eq!(
        validate(&[245, 1, 241, 1, 253, 0, 253, 0, 253, 0, 242, 0]),
        Err(Error::Invalid)
    );
}
