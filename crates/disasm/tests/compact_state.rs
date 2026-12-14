//! Typed readers must advance by the architectural step and keep incoming
//! state in a retained view, including when mixed with summaries.
#![cfg(any(feature = "arm", feature = "wip-evm"))]
use varcha::*;

fn check<D: CompactReader>(d: &D, bytes: &[u8], at: Checkpoint) {
    let p = d.profile();
    for scan_first in [true, false] {
        let mut compact = CompactStream::resume(d, bytes, at);
        let mut cursor = at;
        let mut recorded = Vec::new();
        let mut scan = scan_first;
        let mut summaries = Vec::new();
        visit(p, bytes, &mut cursor, true, usize::MAX, |full| {
            assert_eq!(compact.checkpoint(), full.origin());
            if scan {
                assert_eq!(compact.try_summary()?, Some(full.summary()));
            } else {
                let v = compact.try_decode()?.unwrap();
                assert_eq!(v.summary(full.origin().position), full.summary());
                recorded.push((v, full));
            }
            summaries.push(full.summary());
            scan = !scan;
            Ok(())
        })
        .unwrap();
        assert_eq!(compact.checkpoint(), cursor);
        assert!(compact.remaining().is_empty());
        assert!(compact.try_decode().unwrap().is_none());
        for (view, full) in recorded {
            assert!(core::ptr::eq(view.bytes(), full.bytes));
            assert_eq!(view.mnemonic(), full.mnemonic);
            assert_eq!(view.operands(), full.operands);
            assert_eq!(view.expand(), *full);
        }
        let mut index = at;
        let mut expected = summaries.iter();
        assert_eq!(
            visit_summaries(p, bytes, &mut index, true, usize::MAX, |s| {
                assert_eq!(Some(&s), expected.next());
                Ok(())
            }),
            Ok(summaries.len())
        );
        assert_eq!(index, cursor);
    }
}

#[cfg(feature = "arm")]
#[test]
fn arm_streams_preserve_context_and_address_width() {
    for (p, ip, bytes) in [
        (
            arm::A64,
            u64::MAX - 3,
            &[
                0xfd, 0x7b, 0xbf, 0xa9, 0x01, 0, 0, 0x14, 0xc0, 0x03, 0x5f, 0xd6,
            ][..],
        ),
        (arm::A64, 0x1000, &[0x1f, 0x20, 3, 0xd5, 0, 0, 0, 0x54]),
        #[cfg(feature = "wip-arm32")]
        (
            arm::A32,
            0xffff_fffc,
            &[0xfe, 0xff, 0xff, 0xea, 0, 0, 0xa0, 0xe1],
        ),
        #[cfg(feature = "wip-arm32")]
        (
            arm::THUMB,
            0xffff_fffe,
            &[0x18, 0xbf, 0x01, 0x20, 0x70, 0x47],
        ),
    ] {
        let reader = arm::CompactDecoder::new(p).unwrap();
        check(
            &reader,
            bytes,
            Checkpoint {
                position: 11,
                ip,
                state: State::default(),
            },
        );
    }
}

#[cfg(feature = "wip-arm32")]
#[test]
fn thumb_context() {
    let p = arm::THUMB.with_options(arm::M_PROFILE | arm::MVE);
    let reader = arm::CompactDecoder::new(p).unwrap();
    let vpt = Checkpoint {
        position: 12,
        ip: 4,
        state: State { a: 0, b: 8 },
    };
    check(&reader, &[0x22, 0xef, 0x44, 0x08, 0x70, 0x47], vpt);
}

#[cfg(feature = "arm")]
#[test]
fn inactive_a64_simd_replays_without_authorizing_checked_emission() {
    // ADD V, DUP from lane, LD4 to lane, LDR Q, then a scalar ADD.
    let words = [
        0x4e228420u32,
        0x4e140420,
        0x4dffb05e,
        0x3dc00820,
        0x91000400,
    ];
    let bytes = words.map(u32::to_le_bytes);
    let p = arm::A64.with_options(arm::NO_FP);
    let reader = arm::CompactDecoder::new(p).unwrap();
    let mut decoder = Decoder::with_ip(p, bytes.as_flattened(), 4).unwrap();
    check(&reader, bytes.as_flattened(), decoder.checkpoint());
    for (n, original) in bytes.iter().enumerate() {
        let i = decoder.try_decode().unwrap().unwrap();
        assert_eq!(i.summary().available, n == 4);
        let mut out = [0; 4];
        assert_eq!(i.replay(i.ip, &mut out), Ok(4));
        assert_eq!(&out, original);
        #[cfg(feature = "encode")]
        if !i.available {
            let mut edited = i.edit();
            edited.available = true;
            out.fill(0xcc);
            assert_eq!(encode(&edited, edited.ip, &mut out), Err(Error::Profile));
            assert_eq!(out, [0xcc; 4]);
        }
    }
}

#[cfg(feature = "wip-arm32")]
#[test]
fn it_retry_commits_only_accepted_slots() {
    let reader = arm::CompactDecoder::new(arm::THUMB).unwrap();
    let bytes = [0x18, 0xbf, 0x01, 0x20];
    let mut at = Checkpoint {
        position: 30,
        ip: 8,
        state: State::default(),
    };
    assert_eq!(
        visit_summaries(arm::THUMB, &bytes[..3], &mut at, false, 3, |_| Ok(())),
        Err(Error::NeedMore(1))
    );
    assert_eq!(
        at,
        Checkpoint {
            position: 32,
            ip: 10,
            state: State { a: 0x18, b: 0 }
        }
    );
    let saved = at;
    assert_eq!(
        visit_compact(&reader, &bytes[2..], &mut at, true, 1, |origin, view| {
            assert_eq!(view.state(), origin.state);
            Err(Error::Context)
        }),
        Err(Error::Context)
    );
    assert_eq!(at, saved);
    let mut stream = CompactStream::resume(&reader, &bytes[2..], at);
    let view = stream.try_decode().unwrap().unwrap();
    assert_eq!(stream.checkpoint().state, State::default());
    assert_eq!(arm::condition(&view.expand()), Some(1));
}

#[cfg(feature = "wip-evm")]
#[test]
fn terminal_push_advances_past_the_payload() {
    let d = evm::CompactDecoder::new(evm::DEFAULT).unwrap();
    let bytes = [0x01, 0x62, 0xfe];
    let mut at = Checkpoint {
        position: 4,
        ip: 9,
        state: State::default(),
    };
    check(&d, &bytes, at);
    assert_eq!(
        visit_compact(&d, &bytes, &mut at, false, 3, |_, _| Ok(())),
        Err(Error::NeedMore(2))
    );
    assert_eq!((at.position, at.ip), (5, 10));
    let mut stream = CompactStream::resume(&d, &bytes[1..], at);
    let summary = stream.try_summary().unwrap().unwrap();
    assert_eq!((summary.len, summary.advance), (2, 4));
    assert_eq!((stream.position(), stream.ip()), (7, 14));
}
