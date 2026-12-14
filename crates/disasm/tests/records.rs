//! Packed record streams follow the compact stream's cursor, retry and
//! error rules, and their on-request effects match the full decoder.
#![cfg(feature = "x86")]
use varcha::*;

const STREAM: &[u8] = &[
    0x48, 0x89, 0xd8, // mov rax, rbx
    0x48, 0x8b, 0x05, 0x10, 0, 0, 0, // mov rax, [rip + 0x10]
    0xf0, 0x48, 0x0f, 0xc1, 0x0b, // lock xadd [rbx], rcx
    0x62, 0xf4, 0xec, 0x14, 1, 0xd8, // APX add with NF
    0xc5, 0xf8, 0x58, 0xc1, // vaddps xmm0, xmm0, xmm1
    0xd3, 0xe0, // shl eax, cl
    0x0f, 0x1f, 0x44, 0, 0, // wide nop
    0xe8, 0xfb, 0xff, 0xff, 0xff, // call
    0xc3,
];

fn records(
    d: &x86::CompactDecoder,
    bytes: &[u8],
    at: &mut Checkpoint,
    last: bool,
) -> (Result<usize>, Vec<(Checkpoint, x86::Inst)>) {
    let mut out = Vec::new();
    let r = visit_records(d, bytes, at, last, usize::MAX, |c, i| {
        out.push((c, i));
        Ok(())
    });
    (r, out)
}

#[test]
fn matches_compact_streams_at_every_split() {
    let d = x86::CompactDecoder::new(x86::DEFAULT).unwrap();
    for split in 0..=STREAM.len() {
        for last in [false, true] {
            let start = Checkpoint {
                ip: 0x1000,
                ..Default::default()
            };
            let (mut a, mut b) = (start, start);
            let (ra, got) = records(&d, &STREAM[..split], &mut a, last);
            let mut expected = Vec::new();
            let rb = visit_compact(&d, &STREAM[..split], &mut b, last, usize::MAX, |c, v| {
                expected.push((c, v.inst().unwrap()));
                Ok(())
            });
            assert_eq!(ra, rb, "split {split} last {last}");
            assert_eq!(a, b, "split {split} last {last}");
            assert_eq!(got, expected, "split {split} last {last}");
        }
    }
}

#[test]
fn callback_errors_keep_the_cursor() {
    let d = x86::CompactDecoder::new(x86::DEFAULT).unwrap();
    let mut at = Checkpoint::default();
    let mut seen = 0;
    let r = visit_records(&d, STREAM, &mut at, true, usize::MAX, |_, _| {
        seen += 1;
        if seen == 3 {
            Err(Error::Context)
        } else {
            Ok(())
        }
    });
    assert_eq!(r, Err(Error::Context));
    assert_eq!(at.position, 10);
    assert_eq!(
        visit_records(&d, &[], &mut at, false, 1, |_, _| Ok(())),
        Err(Error::NeedMore(1))
    );
}

#[test]
fn effects_on_request_match_the_full_decoder() {
    let d = x86::CompactDecoder::new(x86::DEFAULT).unwrap();
    let mut at = Checkpoint {
        ip: 0x1000,
        ..Default::default()
    };
    let mut n = 0;
    visit_records(&d, STREAM, &mut at, true, usize::MAX, |c, r| {
        let bytes = &STREAM[c.position..];
        let (full, _) = x86::decode(x86::DEFAULT, bytes, c.ip, State::default(), true)?;
        assert_eq!(x86_effects(x86::DEFAULT, &r, None)?, full.effects);
        n += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!(n, 9);
    let r = d.decode_inst(STREAM, 0, true).unwrap();
    let legacy = Profile::new(Target::X86, 32);
    assert_eq!(x86_effects(legacy, &r, None), Err(Error::Profile));
}
