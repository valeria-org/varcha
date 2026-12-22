//! Runtime selection compared with the expanded reader on the same input.
#![cfg(any(
    feature = "x86",
    feature = "arm",
    feature = "mips",
    feature = "power",
    feature = "cil",
    feature = "evm",
    feature = "lua",
    feature = "cpython",
    feature = "wasm",
    feature = "riscv"
))]
use varcha::*;

#[test]
fn compact_storage() {
    println!(
        "native decoder {} view {} optional slot {} stream {}",
        size_of::<NativeDecoder>(),
        size_of::<NativeView>(),
        size_of::<Option<NativeView>>(),
        size_of::<CompactStream<NativeDecoder>>()
    );
    assert!(size_of::<NativeDecoder>() <= 48);
    assert!(size_of::<NativeView>() <= 48);
    assert!(size_of::<Option<NativeView>>() <= 48);
}

#[test]
fn checked_before_input() {
    for target in [
        Target::X86,
        Target::Arm,
        Target::Mips,
        Target::Power,
        Target::Cil,
        Target::Evm,
        Target::Lua,
        Target::CPython,
        Target::Wasm,
        Target::Riscv,
    ] {
        let p = Profile::new(target, 99);
        let expected = if backend(target).is_ok() {
            Error::Profile
        } else {
            Error::Unsupported
        };
        assert_eq!(NativeDecoder::new(p).unwrap_err(), expected);
        if backend(target).is_err() {
            assert_eq!(
                NativeDecoder::new(Profile::new(target, 64)).unwrap_err(),
                Error::Unsupported
            );
        }
    }
}

fn compare(p: Profile, bytes: &[u8], ip: u64) {
    let d = NativeDecoder::new(p).unwrap();
    assert_eq!(d.profile(), p);
    let at = Checkpoint {
        position: 731,
        ip,
        state: State::default(),
    };
    for cut in 0..=bytes.len() {
        let input = &bytes[..cut];
        for last in [true, false] {
            let mut plain = at;
            let mut expect = Vec::new();
            let e = visit(p, input, &mut plain, last, 3, |item| {
                expect.push(item);
                Ok(())
            });
            let mut actual = at;
            let mut records = Vec::new();
            let result = d.visit(input, &mut actual, last, 3, |origin, v| {
                records.push((origin, v));
                Ok(())
            });
            assert_eq!((actual, result), (plain, e), "{input:02x?} {p:?}");
            assert_eq!(records.len(), expect.len());
            for ((before, v), i) in records.iter().zip(&expect) {
                assert_eq!(*before, i.origin());
                assert_eq!(v.profile(), p);
                assert_eq!(v.ip(), i.ip);
                assert_eq!(v.bytes(), i.bytes);
                assert_eq!(v.bytes().as_ptr(), i.bytes.as_ptr());
                assert_eq!(v.len(), i.bytes.len());
                assert!(!v.is_empty());
                assert_eq!(v.is_available(), i.available);
                assert_eq!(v.flow(), i.flow);
                assert_eq!(v.mnemonic(), i.mnemonic);
                assert_eq!(v.operands(), i.operands);
                assert_eq!(v.code(), i.code);
                assert_eq!(v.opcode_offset(), i.opcode_offset);
                assert_eq!(v.modifiers(), i.modifiers);
                assert_eq!(v.summary(before.position), i.summary());
                assert_eq!(v.expand(), **i);
                assert_eq!(v.snapshot(*before), Ok(i.snapshot()));
                let wrong = Checkpoint {
                    ip: before.ip.wrapping_add(4),
                    ..*before
                };
                assert_eq!(v.snapshot(wrong), Err(Error::Context));
                if matches!(p.target, Target::Arm | Target::Mips | Target::Power) {
                    let mut invalid = *before;
                    invalid.state.a = 1;
                    assert_eq!(v.snapshot(invalid), Err(Error::Context));
                }
                let b = &input[before.position - at.position..];
                assert_eq!(d.read_at(b, *before, last).unwrap().0, *v);
                assert_eq!(d.scan_at(b, *before, last).unwrap().0, i.summary());
            }
            if last {
                let mut slots = [None; 3];
                let end = {
                    let mut stream = CompactStream::resume(&d, input, at);
                    let batch = stream.batch(&mut slots);
                    assert_eq!(
                        batch,
                        e.map_err(|error| (records.len(), Fault { at: plain, error }))
                    );
                    stream.checkpoint()
                };
                assert_eq!(end, plain);
                for (idx, slot) in slots.iter().enumerate() {
                    assert_eq!(*slot, records.get(idx).map(|p| p.1));
                }
                let mut stream = CompactStream::resume(&d, input, at);
                for (before, v) in &records {
                    assert_eq!(stream.try_summary(), Ok(Some(v.summary(before.position))));
                }
                assert_eq!(stream.checkpoint(), end);
            }
        }
    }
}

fn retry(p: Profile, one: &[u8]) {
    let bytes = one.repeat(3);
    let d = NativeDecoder::new(p).unwrap();
    let mut at = Checkpoint::default();
    let start = at;
    assert_eq!(d.visit(&bytes, &mut at, false, 0, |_, _| panic!()), Ok(0));
    assert_eq!(at, start);
    let mut saved = None;
    assert_eq!(
        d.visit(&bytes, &mut at, false, 3, |_, v| {
            if saved.is_some() {
                return Err(Error::Context);
            }
            saved = Some(v);
            Ok(())
        }),
        Err(Error::Context)
    );
    assert_eq!(at.position, one.len());
    let mut stream = CompactStream::resume(&d, &bytes[at.position..], at);
    let mut slots = [saved; 3];
    assert_eq!(stream.batch(&mut []), Ok(0));
    assert_eq!(stream.checkpoint(), at);
    assert_eq!(stream.batch(&mut slots), Ok(2));
    assert_eq!(slots[2], saved);
    assert_eq!(stream.position(), bytes.len());
    assert_eq!(stream.batch(&mut slots), Ok(0));
    assert_eq!(slots[0].unwrap().ip(), one.len() as u64);
    assert_eq!(saved.unwrap().bytes(), one);
    let mut overflow = Checkpoint {
        position: usize::MAX,
        ..start
    };
    assert_eq!(
        d.visit(one, &mut overflow, true, 1, |_, _| panic!()),
        Err(Error::Overflow)
    );
    assert_eq!(overflow.position, usize::MAX);
}

#[cfg(feature = "x86")]
#[test]
fn x86_modes_and_lock() {
    for mode in [16, 32, 64] {
        let p = Profile {
            mode,
            ..x86::DEFAULT
        };
        compare(
            p,
            &[0x90, 0xf0, 0x0f, 0x0d, 8, 0x66, 0x90],
            u64::MAX >> (64 - mode),
        );
        retry(p, &[0x90]);
    }
}

#[cfg(feature = "arm")]
#[test]
fn a64_unavailable_and_wrap() {
    compare(
        arm::A64,
        &[0x20, 0x40, 0xc2, 0x1a, 0x20, 0, 0x80, 0xd2],
        u64::MAX - 3,
    );
    compare(arm::A64, &[0x1f, 0x20, 3, 0xd5], 3);
    retry(arm::A64, &[0x1f, 0x20, 3, 0xd5]);
}

#[cfg(feature = "targets")]
#[test]
fn named_profiles_every_cut() {
    for line in include_str!("../../../consumers/examples/parity.psv")
        .lines()
        .skip(1)
    {
        let mut fields = line.split('|');
        let id = fields.next().unwrap().parse::<u16>().unwrap();
        let p = named_profile(Target::try_from(id).unwrap(), fields.next().unwrap()).unwrap();
        let hex = fields.next().unwrap();
        let raw: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|k| u8::from_str_radix(&hex[k..k + 2], 16).unwrap())
            .collect();
        compare(p, &raw.repeat(2), 4096);
    }
}

// A custom reader can advance virtual IP independently of input length.
// The iterator, visitor and batch must all reject a non-progressing or
// out-of-range record before exposing it or committing its outgoing state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TestView<'a> {
    input: &'a [u8],
    at: Checkpoint,
}

impl<'a> CompactView<'a> for TestView<'a> {
    fn bytes(&self) -> &'a [u8] {
        self.input
    }
    fn mnemonic(&self) -> &'static str {
        "test"
    }
    fn summary(&self, position: usize) -> Summary {
        assert_eq!(self.at.position, position);
        Summary {
            position,
            ip: self.at.ip,
            len: usize::from(self.input[0]),
            advance: 7,
            ..Summary::default()
        }
    }
    fn operands(&self) -> [Operand<'a>; 5] {
        panic!("batch must not materialize operands")
    }
    fn expand(&self) -> Instruction<'a> {
        panic!("batch must not expand")
    }
}

struct TestReader;
impl CompactReader for TestReader {
    type View<'a> = TestView<'a>;
    fn profile(&self) -> Profile {
        Profile::new(Target::X86, 64)
    }
    fn read_at<'a>(
        &'a self,
        bytes: &'a [u8],
        at: Checkpoint,
        last: bool,
    ) -> Result<(TestView<'a>, State)> {
        assert!(last);
        let width = bytes[0];
        if width == 255 {
            return Err(Error::Context);
        }
        let input = &bytes[..usize::from(width).clamp(1, bytes.len())];
        Ok((
            TestView { input, at },
            State {
                a: at.state.a + 1,
                b: at.state.b,
            },
        ))
    }
}

#[test]
fn batch_uses_the_same_commit_rules_for_custom_readers() {
    for (offset, second, error) in [
        (13, 0, Error::Invalid),
        (13, 2, Error::Invalid),
        (13, 255, Error::Context),
        (usize::MAX - 2, 1, Error::Overflow),
    ] {
        let start = Checkpoint {
            position: offset,
            ip: u64::MAX - 2,
            state: State { a: 3, b: 4 },
        };
        let expected = Checkpoint {
            position: offset + 2,
            ip: 4,
            state: State { a: 4, b: 4 },
        };
        let input = [2, 0xaa, second];
        let keep = Some(TestView {
            input: &[1],
            at: start,
        });
        let mut slots = [keep; 3];
        let mut stream = CompactStream::resume(&TestReader, &input, start);
        assert_eq!(
            stream.batch(&mut slots),
            Err((
                1,
                Fault {
                    at: expected,
                    error
                }
            ))
        );
        assert_eq!(stream.checkpoint(), expected);
        assert_eq!(stream.remaining(), &input[2..]);
        assert_eq!(slots[0].unwrap().bytes(), &input[..2]);
        assert_eq!(slots[0].unwrap().at, start);
        assert_eq!(slots[1..], [keep; 2]);
        let mut cursor = start;
        let mut count = 0;
        assert_eq!(
            visit_compact(&TestReader, &input, &mut cursor, true, 3, |at, record| {
                assert_eq!(at, start);
                assert_eq!(Some(record), slots[0]);
                count += 1;
                Ok(())
            }),
            Err(error)
        );
        assert_eq!((cursor, count), (expected, 1));
        assert_eq!(
            stream.next(),
            Some(Err(Fault {
                at: expected,
                error
            }))
        );
        assert_eq!(stream.next(), None);
    }
}
