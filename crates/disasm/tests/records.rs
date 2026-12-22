//! Packed record streams follow the compact stream's cursor, retry and
//! error rules, and their on-request effects match the full decoder.
#[cfg(any(feature = "x86", feature = "arm", feature = "mips", feature = "power"))]
use varcha::*;

#[cfg(feature = "x86")]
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

#[cfg(feature = "x86")]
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

#[cfg(feature = "x86")]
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

// The record cursor of a compact stream visits the same records and
// checkpoints, mixes with summaries and views, and keeps its checkpoint
// on a failure.
#[cfg(feature = "x86")]
#[test]
fn stream_records_follow_visit_records() {
    let d = x86::CompactDecoder::new(x86::DEFAULT).unwrap();
    let mut at = Checkpoint {
        ip: 0x1000,
        ..Default::default()
    };
    let (r, expected) = records(&d, STREAM, &mut at, true);
    assert_eq!(r, Ok(expected.len()));
    for skip in 0..expected.len() {
        let mut s = CompactStream::with_ip(&d, STREAM, 0x1000);
        for _ in 0..skip {
            s.try_summary().unwrap().unwrap();
        }
        for (c, i) in &expected[skip..] {
            assert_eq!(s.checkpoint(), *c);
            assert_eq!(s.try_record(), Ok(Some(*i)));
        }
        assert_eq!(s.checkpoint(), at);
        assert_eq!(s.try_record(), Ok(None));
    }
    let mut s = CompactStream::with_ip(&d, &STREAM[..2], 0x1000);
    assert_eq!(s.try_record(), Err(Error::Truncated));
    assert_eq!(s.position(), 0);
    let mut s = CompactStream::with_ip(&d, STREAM, 0x1000);
    assert_eq!(s.try_record().unwrap().unwrap().mnemonic(), "mov");
    assert_eq!(s.try_decode().unwrap().unwrap().mnemonic(), "mov");
    assert_eq!(s.try_record().unwrap().unwrap().mnemonic(), "xadd");
}

#[cfg(feature = "x86")]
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

#[cfg(feature = "x86")]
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

#[cfg(feature = "arm")]
#[test]
fn a64_records_match_compact_streams_at_every_split() {
    let words: [u32; 6] = [
        0x9100_0420,
        0x5400_0040,
        0xf940_0862,
        0x65a2_0020,
        0xd503_201f,
        0xd65f_03c0,
    ];
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let d = arm::CompactDecoder::new(arm::A64.with_extensions(arm::ext::MASK)).unwrap();
    for split in 0..=bytes.len() {
        for last in [false, true] {
            let start = Checkpoint {
                ip: 0x8000,
                ..Default::default()
            };
            let (mut a, mut b) = (start, start);
            let mut got = Vec::new();
            let ra = visit_records(&d, &bytes[..split], &mut a, last, usize::MAX, |c, r| {
                got.push((c, r));
                Ok(())
            });
            let mut expected = Vec::new();
            let rb = visit_compact(&d, &bytes[..split], &mut b, last, usize::MAX, |c, v| {
                expected.push((c, v.inst()));
                Ok(())
            });
            assert_eq!(
                (ra, a, &got),
                (rb, b, &expected),
                "split {split} last {last}"
            );
        }
    }
}

#[cfg(all(feature = "x86", feature = "arm"))]
#[test]
fn native_records_dispatch_once_per_profile() {
    let x = NativeDecoder::new(x86::DEFAULT).unwrap();
    let a = NativeDecoder::new(arm::A64).unwrap();
    let mut at = Checkpoint::default();
    let mut seen = Vec::new();
    visit_records(
        &x,
        &[0x48, 0x89, 0xd8, 0xc3],
        &mut at,
        true,
        usize::MAX,
        |_, r| {
            seen.push((r.mnemonic(), r.len()));
            assert!(matches!(r, NativeRecord::X86(_)));
            Ok(())
        },
    )
    .unwrap();
    let mut at = Checkpoint::default();
    visit_records(
        &a,
        &0xd65f_03c0u32.to_le_bytes(),
        &mut at,
        true,
        usize::MAX,
        |_, r| {
            seen.push((r.mnemonic(), r.len()));
            assert_eq!(r.to_instruction(arm::A64, &[]).mnemonic, "ret");
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(seen, [("mov", 3), ("ret", 1), ("ret", 4)]);
}

#[cfg(feature = "mips")]
#[test]
fn mips_records_preserve_delay_slot_state_and_match_compact_streams() {
    // beq $1, $2, +4; addiu $2, $0, 1; nop
    let bytes: &[u8] = &[1, 0, 0x22, 0x10, 1, 0, 2, 0x24, 0, 0, 0, 0];
    let d = mips::CompactDecoder::new(mips::DEFAULT).unwrap();
    for split in 0..=bytes.len() {
        for last in [false, true] {
            let start = Checkpoint {
                ip: 0xffff_fffc,
                ..Default::default()
            };
            let (mut a, mut b) = (start, start);
            let mut got = Vec::new();
            let ra = visit_records(&d, &bytes[..split], &mut a, last, usize::MAX, |c, r| {
                got.push((c, r));
                Ok(())
            });
            let mut expected = Vec::new();
            let rb = visit_compact(&d, &bytes[..split], &mut b, last, usize::MAX, |c, v| {
                expected.push((c, v.inst()));
                Ok(())
            });
            assert_eq!(
                (ra, a, &got),
                (rb, b, &expected),
                "split {split} last {last}"
            );
        }
    }
    let nd = NativeDecoder::new(mips::DEFAULT).unwrap();
    let mut at = Checkpoint {
        ip: 0x1000,
        ..Default::default()
    };
    let mut recs = Vec::new();
    visit_records(&nd, bytes, &mut at, true, usize::MAX, |cp, r| {
        assert!(matches!(r, NativeRecord::Mips(_)));
        let (full, _) = mips::decode(mips::DEFAULT, &bytes[cp.position..], cp.ip, cp.state, true)?;
        assert_eq!(r.effects(mips::DEFAULT), Ok(full.effects));
        assert_eq!(r.effects(mips::MIPS64), Err(Error::Profile));
        #[cfg(feature = "format")]
        {
            let mut buf = [0u8; 64];
            let mut exp = [0u8; 64];
            let got = r
                .format_into(
                    mips::DEFAULT,
                    &bytes[cp.position..],
                    Syntax::Default,
                    &mut buf,
                )
                .unwrap();
            let expected = format_into(&full, Syntax::Default, &mut exp).unwrap();
            assert_eq!(got, expected);
        }
        #[cfg(feature = "encode")]
        {
            let mut enc = [0u8; 4];
            let n = r.encode(mips::DEFAULT, cp.ip, &mut enc).unwrap();
            assert_eq!(&enc[..n], full.bytes);
        }
        recs.push(r);
        Ok(())
    })
    .unwrap();
    assert_eq!(recs.len(), 3);
    assert_eq!(recs[1].modifiers() & mips::SLOT, mips::SLOT);
}

#[cfg(feature = "power")]
#[test]
fn power_records_reject_nondefault_state_and_match_compact_streams() {
    // nop; addi r3, r4, 1; blr
    let bytes: &[u8] = &[
        0x60, 0x00, 0x00, 0x00, 0x38, 0x64, 0x00, 0x01, 0x4e, 0x80, 0x00, 0x20,
    ];
    let d = power::CompactDecoder::new(power::PPC64).unwrap();
    let bad = Checkpoint {
        state: State { a: 1, b: 0 },
        ..Default::default()
    };
    assert_eq!(d.record_at(bytes, bad, true), Err(Error::Context));
    // Misaligned IP takes precedence over nondefault state, matching power::decode.
    let misaligned = Checkpoint {
        ip: 2,
        state: State { a: 1, b: 0 },
        ..Default::default()
    };
    assert_eq!(d.record_at(bytes, misaligned, true), Err(Error::Alignment));

    let nd = NativeDecoder::new(power::PPC64).unwrap();
    let mut at = Checkpoint {
        ip: 0x2000,
        ..Default::default()
    };
    let mut count = 0;
    visit_records(&nd, bytes, &mut at, true, usize::MAX, |cp, r| {
        assert!(matches!(r, NativeRecord::Power(_)));
        let (full, _) = power::decode(power::PPC64, &bytes[cp.position..], cp.ip, cp.state, true)?;
        assert_eq!(r.effects(power::PPC64), Ok(full.effects));
        assert_eq!(r.effects(power::PPC32), Err(Error::Profile));
        #[cfg(feature = "format")]
        {
            let mut buf = [0u8; 64];
            let mut exp = [0u8; 64];
            let got = r
                .format_into(
                    power::PPC64,
                    &bytes[cp.position..],
                    Syntax::Default,
                    &mut buf,
                )
                .unwrap();
            let expected = format_into(&full, Syntax::Default, &mut exp).unwrap();
            assert_eq!(got, expected);
        }
        #[cfg(feature = "encode")]
        {
            let mut enc = [0u8; 8];
            let n = r.encode(power::PPC64, cp.ip, &mut enc).unwrap();
            assert_eq!(&enc[..n], full.bytes);
        }
        count += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!(count, 3);

    // Unavailable Power records return Error::Profile through NativeRecord::encode,
    // matching varcha::encode (while power::encode returns Error::Invalid directly).
    #[cfg(feature = "encode")]
    {
        let full_p = power::PPC64.with_options(power::VMX | power::VSX | power::POWER10);
        let unavail = 0x7c64_2b54u32.to_be_bytes();
        let (full, _) = power::decode(full_p, &unavail, 0, State::default(), true).unwrap();
        assert!(!full.available);
        assert_eq!(power::encode(&full, 0, &mut []), Err(Error::Invalid));
        assert_eq!(encode(&full, 0, &mut []), Err(Error::Profile));
        let rec = NativeRecord::Power(power::Inst::from_instruction(&full).unwrap());
        assert_eq!(rec.encode(full_p, 0, &mut []), Err(Error::Profile));
        assert_eq!(rec.encode(full_p, 4, &mut []), Err(Error::Profile));
    }
}
