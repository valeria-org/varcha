#![cfg(feature = "x86")]
use varcha::*;

fn start() -> Checkpoint {
    Checkpoint {
        position: 17,
        ip: 0xffff,
        state: State::default(),
    }
}
#[test]
fn retry_keeps_first_incomplete_origin() {
    let p = Profile::new(Target::X86, 16);
    let mut at = start();
    let mut summaries = Vec::new();
    let status = visit(p, &[0x90, 0xeb], &mut at, false, 3, |i| {
        summaries.push(i.summary());
        Ok(())
    });
    assert_eq!(status, Err(Error::NeedMore(1)));
    assert_eq!(summaries.len(), 1);
    assert_eq!((at.position, at.ip), (18, 0));
    let before = at;
    assert_eq!(
        visit(p, &[0xeb, 0], &mut at, true, 1, |i| {
            assert_eq!(i.origin(), before);
            Err(Error::Capacity(1))
        }),
        Err(Error::Capacity(1))
    );
    assert_eq!(at, before);
    let mut held = None;
    assert_eq!(
        visit(p, &[0xeb, 0, 0x90], &mut at, true, 1, |i| {
            held = Some(i);
            Ok(())
        }),
        Ok(1)
    );
    assert_eq!(held.unwrap().operands[0], Operand::Target(2));
    assert_eq!((at.position, at.ip), (20, 2));
}
#[test]
fn empty_and_overflow_do_not_visit() {
    let p = x86::DEFAULT;
    let mut at = Checkpoint {
        position: usize::MAX,
        ..start()
    };
    let before = at;
    assert_eq!(
        visit(p, &[0x90], &mut at, true, 1, |_| panic!()),
        Err(Error::Overflow)
    );
    assert_eq!(visit(p, &[], &mut at, false, 0, |_| panic!()), Ok(0));
    assert_eq!(
        visit(p, &[], &mut at, false, 1, |_| panic!()),
        Err(Error::NeedMore(1))
    );
    assert_eq!(visit(p, &[], &mut at, true, 1, |_| panic!()), Ok(0));
    assert_eq!(at, before);
}
#[test]
fn scan_commits_only_valid_prefix() {
    let mut d = Decoder::new(x86::DEFAULT, &[0x90, 0xc3, 0xeb]).unwrap();
    let mut slots = [Summary::default(); 3];
    let (n, f) = d.summaries(&mut slots).unwrap_err();
    assert_eq!(n, 2);
    assert_eq!(f.at, d.checkpoint());
    assert_eq!(f.error, Error::Truncated);
    assert_eq!(slots[1].position, 1);
    assert_eq!(slots[1].flow, Flow::Return);
    assert_eq!(slots[2], Summary::default());
}
#[test]
#[cfg(feature = "wip-evm")]
fn implicit_padding_has_distinct_logical_and_physical_lengths() {
    let mut d = Decoder::new(evm::DEFAULT, &[0x61, 0xab]).unwrap();
    let mut slots = [Summary::default(); 2];
    assert_eq!(d.summaries(&mut slots), Ok(1));
    assert_eq!((slots[0].len, slots[0].advance), (2, 3));
    assert_eq!((d.position(), d.ip()), (2, 3));
}

// Compare the offered entries as well as the committed cursor. A rejected
// callback sees its entry, while an overflowing position must not reach it.
fn parity(
    p: Profile,
    bytes: &[u8],
    origin: Checkpoint,
    final_input: bool,
    limit: usize,
    reject: Option<usize>,
) -> (Result<usize>, Checkpoint, Vec<Summary>) {
    let collect = |out: &mut Vec<Summary>, entry: Summary| {
        out.push(entry);
        if Some(entry.position) == reject {
            Err(Error::Context)
        } else {
            Ok(())
        }
    };
    let (mut full, mut fast) = (origin, origin);
    let (mut expected, mut actual) = (Vec::new(), Vec::new());
    let status = visit(p, bytes, &mut full, final_input, limit, |i| {
        collect(&mut expected, i.summary())
    });
    let result = visit_summaries(p, bytes, &mut fast, final_input, limit, |entry| {
        collect(&mut actual, entry)
    });
    assert_eq!((result, fast, &actual), (status, full, &expected));
    (result, fast, actual)
}

#[test]
fn summaries_across_modes_limits_and_unavailable_forms() {
    for (p, bytes, available) in [
        (
            Profile::new(Target::X86, 16),
            &[0x90, 0xeb, 0, 0xc3][..],
            true,
        ),
        (Profile::new(Target::X86, 32), &[0x90, 0x40, 0xc3], true),
        (x86::DEFAULT, &[0x90, 0x48, 0x8b, 0x44, 0x24, 8, 0xc3], true),
        (
            x86::DEFAULT.with_options(0),
            &[0x90, 0xc4, 0xe2, 0x68, 0xf7, 0xc1, 0xc3],
            false,
        ),
        (x86::DEFAULT, &[0x90, 0xf0, 0x0f, 0x0d, 8, 0xc3], false),
    ] {
        let ip = u64::MAX >> (64 - p.mode);
        let mut d = Decoder::with_ip(p, bytes, ip).unwrap();
        let (status, after, expected) = parity(p, bytes, d.checkpoint(), true, 4, None);
        assert_eq!(status, Ok(3));
        assert_eq!(expected[1].ip, 0);
        assert_eq!(expected[1].available, available);
        assert_eq!(expected[2].flow, Flow::Return);
        assert_eq!(d.summaries(&mut []), Ok(0));
        let mut slots = [Summary::default(); 4];
        assert_eq!(d.summaries(&mut slots[..1]), Ok(1));
        assert_eq!(d.summaries(&mut slots[1..]), Ok(2));
        assert_eq!(slots[..3], expected);
        assert_eq!(slots[3], Summary::default());
        assert_eq!(d.checkpoint(), after);
        assert_eq!(d.summaries(&mut slots), Ok(0));
    }
}

#[test]
fn summary_visitors_stop_at_the_same_uncommitted_byte() {
    let p = x86::DEFAULT.with_options(x86::ALL_FEATURES | x86::STRICT_ENCODING);
    let origin = Checkpoint {
        state: State { a: 7, b: 8 },
        ..start()
    };
    let second = Checkpoint {
        position: 18,
        ip: 0x10000,
        ..origin
    };
    for (bytes, final_input, limit, reject, status, offered) in [
        (
            &[0x90, 0xf0, 0x0f, 0x0d, 8][..],
            true,
            2,
            None,
            Err(Error::Invalid),
            1,
        ),
        (&[0x90, 0xeb], false, 2, None, Err(Error::NeedMore(1)), 1),
        (&[0x90, 0xeb], true, 2, None, Err(Error::Truncated), 1),
        (&[0x90, 0xeb], false, 1, None, Ok(1), 1),
        (&[0x90, 0xc3], true, 2, Some(18), Err(Error::Context), 2),
    ] {
        let (result, at, seen) = parity(p, bytes, origin, final_input, limit, reject);
        assert_eq!((result, at, seen.len()), (status, second, offered));
    }
    let edge = Checkpoint {
        position: usize::MAX - 1,
        ..origin
    };
    let (result, at, seen) = parity(p, &[0x90, 0x90], edge, true, 2, None);
    assert_eq!(
        (result, at.position, seen.len()),
        (Err(Error::Overflow), usize::MAX, 1)
    );
    for (final_input, limit, result) in [
        (false, 0, Ok(0)),
        (false, 1, Err(Error::NeedMore(1))),
        (true, 1, Ok(0)),
    ] {
        assert_eq!(
            parity(p, &[], origin, final_input, limit, None),
            (result, origin, vec![])
        );
    }
}

#[test]
#[cfg(feature = "wip-arm32")]
fn thumb_summary_retry_preserves_predication() {
    let bytes = [0x14, 0xbf, 8, 0x46, 0x41, 0xf2, 0x34, 0x23];
    let mut d = Decoder::with_ip(arm::THUMB, &bytes, 0x1000).unwrap();
    let (result, pending, first) = parity(arm::THUMB, &bytes[..6], d.checkpoint(), false, 3, None);
    assert!(matches!(result, Err(Error::NeedMore(_))));
    assert_ne!(pending.state, State::default());
    let mut slots = [Summary::default(); 2];
    assert_eq!(d.summaries(&mut slots), Ok(2));
    assert_eq!(slots[..], first);
    assert_eq!(d.checkpoint(), pending);
    let (result, end, last) = parity(arm::THUMB, &bytes[4..], pending, true, 1, None);
    assert_eq!(result, Ok(1));
    assert_eq!(d.summaries(&mut slots), Ok(1));
    assert_eq!(slots[0], last[0]);
    assert_eq!(d.checkpoint(), end);
    assert_eq!(end.state, State::default());
}
