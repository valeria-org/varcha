#![cfg(feature = "x86")]
use varcha::*;

fn inspect<'a>(view: impl CompactView<'a>, origin: Checkpoint, expected: &Instruction<'_>) {
    assert_eq!(view.bytes(), expected.bytes);
    assert_eq!(view.mnemonic(), expected.mnemonic);
    assert_eq!(view.operands(), expected.operands);
    assert_eq!(
        view.summary(origin.position),
        Summary::from_instruction(expected, origin.position)
    );
    assert_eq!(view.expand(), *expected);
}

#[test]
fn views_survive_advancement_and_a_dropped_cursor() {
    let decoder = x86::CompactDecoder::new(x86::DEFAULT).unwrap();
    let data = [0x48, 0x8b, 5, 1, 0, 0, 0, 0x75, 0x80, 0xf0, 15, 13, 8, 0xc3];
    let mut full = Decoder::with_ip(x86::DEFAULT, &data, u64::MAX - 4).unwrap();
    let expected = full.try_decode().unwrap().unwrap();
    let first = {
        let mut compact = CompactStream::with_ip(&decoder, &data, u64::MAX - 4);
        let first = compact.try_decode().unwrap().unwrap();
        assert_eq!(compact.checkpoint(), full.checkpoint());
        assert_eq!(
            compact.try_summary().unwrap(),
            Some(full.next().unwrap().unwrap().summary())
        );
        assert_eq!(compact.remaining(), full.remaining());
        for i in full {
            let at = compact.checkpoint();
            let view = compact.next().unwrap().unwrap();
            inspect(view, at, &i.unwrap());
        }
        assert_eq!(compact.position(), data.len());
        assert!(compact.try_decode().unwrap().is_none());
        assert!(compact.try_summary().unwrap().is_none());
        first
    };
    inspect(first, expected.origin(), &expected);
}

#[test]
fn incomplete_chunk_and_callback_failure_retry_from_first_uncommitted_byte() {
    let d = x86::CompactDecoder::new(Profile::new(Target::X86, 16)).unwrap();
    let mut at = Checkpoint {
        position: 11,
        ip: 0xffff,
        state: State::default(),
    };
    let mut first = None;
    let input = [0x90, 0x83, 0xc3, 0xff];
    assert_eq!(
        visit_compact(&d, &input[..3], &mut at, false, 4, |origin, view| {
            assert_eq!(origin.position, 11);
            first = Some(view);
            Ok(())
        }),
        Err(Error::NeedMore(1))
    );
    assert_eq!(at.position, 12);
    assert_eq!(at.ip, 0);
    let retry = at;
    assert_eq!(
        visit_compact(&d, &input[1..], &mut at, true, 1, |_, _| Err(
            Error::Context
        )),
        Err(Error::Context)
    );
    assert_eq!(at, retry);
    let mut tail = CompactStream::resume(&d, &input[1..], retry);
    assert_eq!(tail.try_decode().unwrap().unwrap().mnemonic(), "add");
    assert_eq!(tail.position(), 15);
    assert_eq!(tail.ip(), 3);
    assert_eq!(first.unwrap().mnemonic(), "nop");
}

#[test]
fn overflow_and_fault_leave_checkpoint_unchanged() {
    let d = x86::CompactDecoder::new(x86::DEFAULT).unwrap();
    let mut at = Checkpoint {
        position: usize::MAX,
        ip: 0,
        state: State::default(),
    };
    let mut stream = CompactStream::resume(&d, &[0x90], at);
    assert_eq!(stream.try_decode(), Err(Error::Overflow));
    assert_eq!(stream.checkpoint(), at);
    assert_eq!(
        stream.next(),
        Some(Err(Fault {
            at,
            error: Error::Overflow
        }))
    );
    assert!(stream.next().is_none());
    assert_eq!(
        visit_compact(&d, &[0x90], &mut at, true, 1, |_, _| panic!()),
        Err(Error::Overflow)
    );
    assert_eq!(at.position, usize::MAX);
    assert_eq!(
        visit_compact(&d, &[], &mut at, false, 1, |_, _| panic!()),
        Err(Error::NeedMore(1))
    );
    assert_eq!(
        visit_compact(&d, &[], &mut at, false, 0, |_, _| panic!()),
        Ok(0)
    );
}
