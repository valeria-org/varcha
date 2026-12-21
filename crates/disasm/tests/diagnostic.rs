use varcha::*;

#[test]
fn no_evidence_for_bad_profiles_or_missing_backends() {
    for target in [Target::Arm, Target::X86] {
        let p = Profile::new(target, 7);
        let at = Checkpoint::default();
        let d = diagnose(p, &[0; 20], at, true).unwrap();
        assert_eq!(d.fault.at, at);
        assert!(matches!(d.fault.error, Error::Profile | Error::Unsupported));
        assert!(d.evidence.is_empty());
    }
}

#[cfg(feature = "x86")]
#[test]
fn iterator_failure_is_repeatable_without_resuming() {
    let p = x86::DEFAULT;
    let bytes = [0x90, 0xb8, 0xaa];
    let mut stream = Decoder::with_ip(p, &bytes, u64::MAX).unwrap();
    assert_eq!(stream.diagnose(), None);
    stream.next().unwrap().unwrap();
    let at = stream.checkpoint();
    let reported = stream.next().unwrap().unwrap_err();
    let d = stream.diagnose().unwrap();
    assert!(stream.next().is_none());
    assert_eq!(d.fault, reported);
    assert_eq!(d.fault.at, at);
    assert_eq!((at.position, at.ip), (1, 0));
    assert_eq!(d.evidence, &bytes[1..]);
    assert_eq!(d.fault.error, Error::Truncated);
    let more = diagnose(p, stream.remaining(), at, false).unwrap();
    assert_eq!(more.fault.error, Error::NeedMore(3));
    assert_eq!(more.evidence, d.evidence);
    assert_eq!(stream.checkpoint(), at);
    assert_eq!(diagnose(p, &[], at, true), None);
    let empty = diagnose(p, &[], at, false).unwrap();
    assert_eq!(empty.fault.error, Error::NeedMore(1));
    assert!(empty.evidence.is_empty());
}

#[cfg(feature = "x86")]
#[test]
fn structural_recognition_and_bounded_prefix_evidence() {
    let at = Checkpoint {
        position: 99,
        ip: 0x1000,
        ..Default::default()
    };
    let default = x86::DEFAULT;
    let p = default.with_options(default.options | x86::STRICT_ENCODING);
    let lock = [0xf0, 0x90, 0x90, 0x90];
    assert!(diagnose(default, &lock, at, true).is_none());
    let d = diagnose(p, &lock, at, true).unwrap();
    assert_eq!(d.evidence, &lock[..2]);
    assert_eq!(
        d.fault,
        Fault {
            at,
            error: Error::Invalid
        }
    );
    for mode in [16, 32, 64] {
        let profile = Profile::new(Target::X86, mode);
        for input in [&[0x66; 80][..], &[0x67; 15][..]] {
            let bad = diagnose(profile, input, at, true).unwrap();
            assert!(bad.evidence.len() <= 15);
            assert_eq!(bad.fault.error, Error::Invalid);
            assert_eq!(diagnose(profile, bad.evidence, at, false), Some(bad));
            for n in 0..bad.evidence.len() {
                let smaller = diagnose(profile, &input[..n], at, false);
                assert!(smaller.is_none_or(|d| d.fault.error != bad.fault.error));
            }
        }
        let edge = Checkpoint {
            position: usize::MAX,
            ..at
        };
        let d = diagnose(profile, &[0x90; 32], edge, true).unwrap();
        assert_eq!(d.fault.error, Error::Overflow);
        assert_eq!(d.evidence, &[0x90]);
    }
}

#[cfg(feature = "arm")]
#[test]
fn a64_diagnostics_use_complete_words_and_preserve_ip() {
    let p = arm::A64;
    let mut at = Checkpoint {
        position: 4,
        ip: 0x1004,
        ..Default::default()
    };
    let nop = [0x1f, 0x20, 3, 0xd5];
    assert_eq!(diagnose(p, &nop, at, false), None);
    for n in 1..4 {
        for last in [true, false] {
            let d = diagnose(p, &nop[..n], at, last).unwrap();
            assert_eq!(d.fault.at, at);
            assert_eq!(d.evidence, &nop[..n]);
            assert_eq!(
                d.fault.error,
                if last {
                    Error::Truncated
                } else {
                    Error::NeedMore(4 - n)
                }
            );
        }
    }
    let raw = [0xff; 32];
    let invalid = diagnose(p, &raw, at, true).unwrap();
    assert_eq!(invalid.evidence, &raw[..4]);
    at.ip += 1;
    let misaligned = diagnose(p, &nop, at, true).unwrap();
    assert_eq!(
        misaligned.fault,
        Fault {
            at,
            error: Error::Alignment
        }
    );
    assert!(misaligned.evidence.is_empty());
}

#[cfg(feature = "cil")]
#[test]
fn cil_diagnostics_bound_evidence_and_report_prefix_failures() {
    let p = cil::DEFAULT;
    let at = Checkpoint {
        position: 2,
        ip: 0x102,
        ..Default::default()
    };
    assert_eq!(diagnose(p, &[0x00], at, false), None);

    // Truncated FE escape and truncated switch payload.
    let fe = diagnose(p, &[0xfe], at, false).unwrap();
    assert_eq!(fe.fault.error, Error::NeedMore(1));
    assert_eq!(fe.evidence, &[0xfe]);

    let fe_last = diagnose(p, &[0xfe], at, true).unwrap();
    assert_eq!(fe_last.fault.error, Error::Truncated);
    assert_eq!(fe_last.evidence, &[0xfe]);

    let sw = [0x45, 2, 0, 0, 0, 1, 2];
    let d_sw = diagnose(p, &sw, at, false).unwrap();
    assert_eq!(d_sw.fault.error, Error::NeedMore(6));
    assert_eq!(d_sw.evidence, &sw);

    // Invalid opcode, F0 under DEFAULT, bad unaligned., incompatible volatile. nop, >20-byte prefix chain.
    let bad_op = diagnose(p, &[0x24, 0x00, 0x00], at, true).unwrap();
    assert_eq!(bad_op.fault.error, Error::Invalid);
    assert_eq!(bad_op.evidence, &[0x24]);

    let f0 = diagnose(p, &[0xf0, 0x01, 0x00], at, true).unwrap();
    assert_eq!(f0.fault.error, Error::Unsupported);
    assert_eq!(f0.evidence, &[0xf0]);

    let bad_align = diagnose(p, &[0xfe, 0x12, 0x03, 0x4a], at, true).unwrap();
    assert_eq!(bad_align.fault.error, Error::Invalid);
    assert_eq!(bad_align.evidence, &[0xfe, 0x12, 0x03]);

    let bad_pair = diagnose(p, &[0xfe, 0x13, 0x00, 0x2a], at, true).unwrap();
    assert_eq!(bad_pair.fault.error, Error::Invalid);
    assert_eq!(bad_pair.evidence, &[0xfe, 0x13, 0x00]);

    let chain = [0xfe, 0x13].repeat(16);
    let too_long = diagnose(p, &chain, at, true).unwrap();
    assert_eq!(too_long.fault.error, Error::Invalid);
    assert!(too_long.evidence.len() <= 32);
    assert_eq!(diagnose(p, too_long.evidence, at, false), Some(too_long));
}
