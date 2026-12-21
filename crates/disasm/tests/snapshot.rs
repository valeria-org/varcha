//! Retention and profile validation at both native stream boundaries.
use varcha::*;

#[test]
fn validate_without_consuming_a_byte() {
    for target in [Target::X86, Target::Arm, Target::Cil] {
        let Ok(profile) = default_profile(target) else {
            assert_eq!(
                check_profile(Profile::new(target, 64)),
                Err(Error::Unsupported)
            );
            continue;
        };
        for &(_, p) in presets(target) {
            assert_eq!(check_profile(p), Ok(()));
        }
        let reject = |p| {
            assert_eq!(check_profile(p), Err(Error::Profile));
            assert!(matches!(Decoder::new(p, &[]), Err(Error::Profile)));
            let start = Checkpoint {
                position: 17,
                ip: 0x1000,
                state: State::default(),
            };
            for last in [true, false] {
                for bytes in [&[][..], &[0; 16]] {
                    let mut at = start;
                    assert_eq!(step(p, bytes, at.ip, at.state, last), Err(Error::Profile));
                    for limit in [0, 1] {
                        assert_eq!(
                            visit(p, bytes, &mut at, last, limit, |_| panic!()),
                            Err(Error::Profile)
                        );
                        assert_eq!(
                            visit_summaries(p, bytes, &mut at, last, limit, |_| panic!()),
                            Err(Error::Profile)
                        );
                        assert_eq!(at, start);
                    }
                }
            }
        };
        reject(Profile { mode: 8, ..profile });
        #[cfg(feature = "x86")]
        if target == Target::X86 {
            reject(profile.with_extensions_2(x86::EARLY_16));
            reject(Profile {
                mode: 32,
                ..profile.with_extensions_1(x86::KNC)
            });
            reject(profile.with_extensions_1(x86::P5_REP));
        }
        #[cfg(feature = "arm")]
        if target == Target::Arm {
            reject(profile.with_options(arm::NO_FP | arm::FP16));
            reject(profile.with_options(arm::SME_I16I64));
            reject(profile.with_options(arm::F32MM));
        }
        #[cfg(feature = "cil")]
        if target == Target::Cil {
            reject(profile.with_options(1u64 << 63));
            reject(profile.with_extensions(1));
        }
    }
}

#[cfg(any(feature = "x86", feature = "arm", feature = "cil"))]
fn retain<D: CompactReader>(reader: &D, original: &[u8], base: u64) {
    fn is_copy<T: Copy>() {}
    is_copy::<Snapshot>();
    let profile = reader.profile();
    let mut buffer = original.to_vec();
    let mut expanded = Decoder::with_ip(profile, &buffer, base).unwrap();
    let mut compact = CompactStream::with_ip(reader, &buffer, base);
    let mut saved = Vec::new();
    while !expanded.remaining().is_empty() {
        let before = expanded.checkpoint();
        let a = expanded.try_snapshot().unwrap().unwrap();
        let b = compact.try_snapshot().unwrap().unwrap();
        assert_eq!(a, b);
        assert_eq!(a.profile(), profile);
        assert_eq!(a.origin(), before);
        assert_eq!(expanded.checkpoint(), compact.checkpoint());
        let i = a.view().unwrap();
        assert_eq!(i.snapshot(), a);
        assert_eq!(i.origin(), before);
        saved.push(a);
    }
    assert_eq!(expanded.try_snapshot(), Ok(None));
    assert_eq!(compact.try_snapshot(), Ok(None));
    buffer.fill(0xcc);
    for a in saved {
        let start = a.origin();
        let input = &original[start.position..];
        let (want, _) = step(profile, input, start.ip, start.state, true).unwrap();
        let got = a.view().unwrap();
        assert_eq!(got.edit(), want);
        assert_eq!(a.bytes(), want.bytes);
        let mut out = [0x55; 16];
        let n = want.bytes.len();
        assert_eq!(
            a.replay(start.ip.wrapping_add(1), &mut out),
            Err(Error::Context)
        );
        assert_eq!(
            a.replay(start.ip, &mut out[..n - 1]),
            Err(Error::Capacity(n))
        );
        assert_eq!(out, [0x55; 16]);
        assert_eq!(a.replay(start.ip, &mut out), Ok(n));
        assert_eq!(&out[..n], want.bytes);
        assert_eq!(out[n], 0x55);
    }
}

#[test]
#[cfg(feature = "x86")]
fn retained_x86_preserves_origin_unavailable_forms_and_long_nops() {
    let source = [
        0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xf0, 0x0f, 0x0d, 0x08, 0x62, 0xf4, 0xec, 0x14, 0x01, 0xd8, 0x9b, 0x90, 0xeb, 0xf0,
    ];
    for p in [x86::DEFAULT, x86::DEFAULT.with_options(0)] {
        retain(
            &x86::CompactDecoder::new(p).unwrap(),
            &source,
            u64::MAX - 14,
        );
    }
    for mode in [16, 32] {
        let d = x86::CompactDecoder::new(Profile {
            mode,
            ..x86::DEFAULT
        })
        .unwrap();
        retain(
            &d,
            &[0x90, 0x66, 0x6a, 0xff, 0xeb, 0x00],
            (1u64 << mode) - 1,
        );
    }
    let bytes = [0x90, 0x0f];
    let d = x86::CompactDecoder::new(x86::DEFAULT).unwrap();
    let mut a = CompactStream::new(&d, &bytes);
    let mut b = Decoder::new(d.profile(), &bytes).unwrap();
    assert_eq!(a.try_snapshot(), b.try_snapshot());
    let saved = a.checkpoint();
    assert_eq!(a.try_snapshot(), Err(Error::Truncated));
    assert_eq!(b.try_snapshot(), Err(Error::Truncated));
    assert_eq!(a.checkpoint(), saved);
    assert_eq!(b.checkpoint(), saved);
    let mut at = saved;
    at.position = usize::MAX;
    let mut c = CompactStream::resume(&d, &bytes, at);
    assert_eq!(c.try_snapshot(), Err(Error::Overflow));
    assert_eq!(c.checkpoint(), at);
}

#[test]
#[cfg(feature = "arm")]
fn retained_a64_preserves_context_and_does_not_consume_partial_words() {
    let d = arm::CompactDecoder::new(arm::A64).unwrap();
    retain(
        &d,
        &[
            0x1f, 0x20, 0x03, 0xd5, 0, 0, 0, 0x14, 0xc0, 0x03, 0x5f, 0xd6,
        ],
        u64::MAX - 3,
    );
    for n in 1..4 {
        let bytes = &[0x1f, 0x20, 0x03][..n];
        let mut a = CompactStream::new(&d, bytes);
        let mut b = Decoder::new(d.profile(), bytes).unwrap();
        assert_eq!(a.try_snapshot(), Err(Error::Truncated));
        assert_eq!(b.try_snapshot(), Err(Error::Truncated));
        assert_eq!((a.position(), b.position()), (0, 0));
    }
}

#[test]
#[cfg(feature = "x86")]
fn custom_scan_must_supply_a_bounded_native_span_at_the_cursor() {
    struct Mock(Profile, Summary);
    impl CompactReader for Mock {
        type View<'a> = x86::CompactInstruction<'a>;
        fn profile(&self) -> Profile {
            self.0
        }
        fn read_at<'a>(
            &'a self,
            _: &'a [u8],
            _: Checkpoint,
            _: bool,
        ) -> Result<(Self::View<'a>, State)> {
            panic!("snapshot should only call scan_at")
        }
        fn scan_at(&self, _: &[u8], _: Checkpoint, _: bool) -> Result<(Summary, State)> {
            Ok((self.1, State::default()))
        }
    }

    let data = [0x90; 16];
    let one = Summary {
        position: 0,
        ip: 0,
        len: 1,
        advance: 1,
        code: 0,
        flow: Flow::Next,
        available: true,
    };
    let bad = |profile, input: &[u8], summary| {
        let d = Mock(profile, summary);
        let mut stream = CompactStream::new(&d, input);
        let start = stream.checkpoint();
        assert_eq!(stream.try_snapshot(), Err(Error::Invalid));
        assert_eq!(stream.remaining(), input);
        assert_eq!(stream.checkpoint(), start);
    };
    for s in [
        Summary {
            len: 0,
            advance: 0,
            ..one
        },
        Summary {
            len: 16,
            advance: 16,
            ..one
        },
        Summary {
            len: usize::MAX,
            ..one
        },
        Summary { ip: 1, ..one },
        Summary { position: 1, ..one },
        Summary { advance: 2, ..one },
    ] {
        bad(x86::DEFAULT, &data, s);
    }
    bad(
        x86::DEFAULT,
        &data[..1],
        Summary {
            len: 2,
            advance: 2,
            ..one
        },
    );
    bad(Profile::new(Target::Arm, 64), &data, one);
}

#[test]
#[cfg(feature = "cil")]
fn retained_cil_supports_bounded_items_and_rejects_oversized_without_advancing() {
    let d = cil::CompactDecoder::new(cil::DEFAULT).unwrap();
    // nop; constrained. 0x02000001 callvirt 0x06000002 (11 bytes); br.s +0; ret
    let bounded = [
        0x00, 0xfe, 0x16, 0x01, 0x00, 0x00, 0x02, 0x6f, 0x02, 0x00, 0x00, 0x06, 0x2b, 0x00, 0x2a,
    ];
    retain(&d, &bounded, 0x1000);

    // 3-arm switch = 17 bytes (> Snapshot::MAX_LEN = 15) followed by ret.
    let mut big_switch = vec![0x45, 3, 0, 0, 0];
    big_switch.extend_from_slice(&[0; 12]);
    big_switch.push(0x2a);
    let mut a = CompactStream::new(&d, &big_switch);
    let mut b = Decoder::new(d.profile(), &big_switch).unwrap();
    assert_eq!(a.try_snapshot(), Err(Error::Unsupported));
    assert_eq!(b.try_snapshot(), Err(Error::Unsupported));
    assert_eq!((a.position(), b.position()), (0, 0));
    let mut dec = Decoder::new(d.profile(), &big_switch).unwrap();
    assert_eq!(
        dec.try_decode().unwrap().unwrap().try_snapshot(),
        Err(Error::Unsupported)
    );

    // 18-byte grouped prefix + callvirt: unaligned.1 volatile. tail. constrained. callvirt
    let big_prefixed = [
        0xfe, 0x12, 0x01, 0xfe, 0x13, 0xfe, 0x14, 0xfe, 0x16, 0x01, 0x00, 0x00, 0x02, 0x6f, 0x02,
        0x00, 0x00, 0x06,
    ];
    assert_eq!(big_prefixed.len(), 18);
    // Use a valid 17-byte grouped prefix: unaligned.1 (3) + volatile. (2) + no.4 (3) + ldfld (5) = 13 bytes (fits);
    // to exceed 15 bytes: constrained. (6) + tail. (2) + readonly. (2) + callvirt (5) = 15 bytes (fits);
    // constrained. (6) + tail. (2) + readonly. (2) + no.4 (3) + callvirt (5) = 18 bytes (> 15)!
    let valid_18 = [
        0xfe, 0x16, 0x01, 0x00, 0x00, 0x02, 0xfe, 0x14, 0xfe, 0x1e, 0xfe, 0x19, 0x04, 0x6f, 0x02,
        0x00, 0x00, 0x06,
    ];
    let mut ca = CompactStream::new(&d, &valid_18);
    let mut cb = Decoder::new(d.profile(), &valid_18).unwrap();
    assert_eq!(ca.try_snapshot(), Err(Error::Unsupported));
    assert_eq!(cb.try_snapshot(), Err(Error::Unsupported));
    assert_eq!((ca.position(), cb.position()), (0, 0));
}
