//! Failure measurements always restart at the beginning of a known slice.
use crate::timing::Suite;
use std::hint::black_box;
use varcha::{Error, Profile, State, x86 as x};

fn token(error: Error) -> u64 {
    match error {
        Error::Truncated => 1,
        Error::NeedMore(n) => 100 + n as u64,
        Error::Invalid => 2,
        _ => panic!("{error}"),
    }
}

fn rejected(s: &Suite<'_>, p: Profile, cases: &[&[u8]], last: bool, expected: Error) {
    #[cfg(feature = "compact")]
    let dense = x::CompactDecoder::new(p).unwrap();
    for &bytes in cases {
        let err = x::decode(p, bytes, 0, State::default(), last).unwrap_err();
        match expected {
            Error::NeedMore(_) => assert!(matches!(err, Error::NeedMore(n) if n != 0)),
            _ => assert_eq!(err, expected),
        }
        assert_eq!(x::decode_summary(p, bytes, 0, 0, last).unwrap_err(), err);
        #[cfg(feature = "compact")]
        {
            assert_eq!(dense.decode(bytes, 0, last).err(), Some(err));
            assert_eq!(dense.summary_at(bytes, 0, 0, last).err(), Some(err));
        }
    }
    let stages = &[
        (0, "raw"),
        (1, "summary"),
        #[cfg(feature = "compact")]
        (2, "compact"),
        #[cfg(feature = "compact")]
        (3, "compact_scan"),
    ];
    s.measure(stages, |id| {
        let mut sum = 0;
        for &bytes in black_box(cases) {
            let error = match id {
                0 => x::decode(p, bytes, 0, State::default(), last).unwrap_err(),
                1 => x::decode_summary(p, bytes, 0, 0, last).unwrap_err(),
                #[cfg(feature = "compact")]
                2 => dense.decode(bytes, 0, last).err().unwrap(),
                #[cfg(feature = "compact")]
                3 => dense.summary_at(bytes, 0, 0, last).err().unwrap(),
                _ => unreachable!(),
            };
            sum += token(error);
        }
        sum
    })
}

pub fn measure(mixed: &[u8], widths: &[u8], rounds: usize, target: usize) {
    let mut invalid = Vec::new();
    let mut at = 0;
    for &len in widths {
        for cut in 1..len {
            invalid.push(&mixed[at..at + usize::from(cut)]);
        }
        at += usize::from(len);
    }
    assert_eq!(at, mixed.len());
    let p = x::DEFAULT;
    for (name, last, error) in [
        ("truncated", true, Error::Truncated),
        ("partial", false, Error::NeedMore(1)),
    ] {
        let s = Suite {
            stream: name,
            profile: "x86-64",
            bytes: mixed,
            units: invalid.len(),
            available: 0,
            rounds,
            target,
        };
        rejected(&s, p, &invalid, last, error);
    }
    let mut malformed: Vec<&[u8]> = vec![
        &[0xf0, 0x0f, 0x0d, 8],
        &[0xf0, 0x90],
        &[0x82, 0xc0, 1],
        &[0x0f, 0xc7, 0xc8],
        &[0xf0, 0x0f, 0x1f, 0x00],
        &[0xf0, 1, 0xc0],
    ];
    let bytes = malformed.concat();
    let widths: Vec<_> = malformed.iter().map(|b| b.len() as u8).collect();
    let s = Suite {
        stream: "structural",
        profile: "x86-64",
        bytes: &bytes,
        units: malformed.len(),
        available: 0,
        rounds,
        target,
    };
    let records = crate::stream::check(p, &bytes, &widths);
    assert!(records.iter().all(|i| !i.available));
    crate::stream::measure(&s, p);
    malformed.push(&[0x66; 16]);
    let bytes = malformed.concat();
    let s = Suite {
        stream: "invalid",
        profile: "strict",
        bytes: &bytes,
        units: malformed.len(),
        available: 0,
        rounds,
        target,
    };
    rejected(
        &s,
        p.with_options(p.options | x::STRICT_ENCODING),
        &malformed,
        true,
        Error::Invalid,
    );
}
