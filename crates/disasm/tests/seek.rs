//! Compare checked seeking against an independent walk of expanded results.
use varcha::*;

#[test]
fn empty_validates_profile_and_range() {
    for target in [
        Target::Arm,
        Target::X86,
        Target::Mips,
        Target::Power,
        Target::Cil,
        Target::Evm,
        Target::Lua,
        Target::CPython,
        Target::Wasm,
        Target::Riscv,
    ] {
        let start = Checkpoint {
            position: 0,
            ip: 15,
            state: State::default(),
        };
        let p = Profile::new(target, 99);
        let error = if backend(target).is_ok() {
            Error::Profile
        } else {
            Error::Unsupported
        };
        assert_eq!(
            checkpoint_at(p, &[], 15, 0, false),
            Err(Fault { at: start, error })
        );
        if let Ok(p) = default_profile(target) {
            assert_eq!(checkpoint_at(p, &[], 15, 0, false), Ok(start));
            let bad = checkpoint_at(p, &[], 15, 1, true).unwrap_err();
            assert_eq!((bad.at, bad.error), (start, Error::Range));
        }
    }
}

#[cfg(any(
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
fn compare(profile: Profile, data: &[u8], base: u64) {
    for n in 0..=data.len() {
        let input = &data[..n];
        for last in [true, false] {
            let mut d = Decoder::with_ip(profile, input, base).unwrap();
            let mut current = Checkpoint {
                ip: base,
                position: 0,
                state: State::default(),
            };
            for position in 0..=n {
                let expected = loop {
                    if current.position == position {
                        break Ok(current);
                    }
                    match step(
                        profile,
                        &input[current.position..],
                        current.ip,
                        current.state,
                        last,
                    ) {
                        Ok((i, state)) if current.position + i.bytes.len() <= position => {
                            current.position += i.bytes.len();
                            current.ip = profile.next_ip(current.ip, i.advance);
                            current.state = state;
                        }
                        Ok(_) => {
                            break Err(Fault {
                                at: current,
                                error: Error::Alignment,
                            });
                        }
                        Err(error) => break Err(Fault { at: current, error }),
                    }
                };
                assert_eq!(
                    checkpoint_at(profile, input, base, position, last),
                    expected,
                    "{profile:?} {input:02x?} {position} {last}"
                );
                if last {
                    let before = d.checkpoint();
                    assert_eq!(d.seek(position), expected.map(|_| ()).map_err(|e| e.error));
                    assert_eq!(d.checkpoint(), expected.unwrap_or(before));
                }
            }
        }
    }
}

#[cfg(feature = "targets")]
#[test]
fn all_preset_words_all_cuts_and_both_finalities() {
    for line in include_str!("../../../consumers/examples/parity.psv")
        .lines()
        .skip(1)
    {
        let mut fields = line.split('|');
        let id = fields.next().unwrap().parse::<u16>().unwrap();
        let profile = named_profile(Target::try_from(id).unwrap(), fields.next().unwrap()).unwrap();
        let hex = fields.next().unwrap();
        let raw: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|k| u8::from_str_radix(&hex[k..k + 2], 16).unwrap())
            .collect();
        compare(profile, &raw.repeat(2), 4096);
    }
}

#[cfg(feature = "x86")]
#[test]
fn x86_wrap_truncation_and_unavailable() {
    for mode in [16, 32, 64] {
        let p = Profile {
            mode,
            ..x86::DEFAULT
        };
        let base = u64::MAX >> (64 - mode);
        compare(
            p,
            &[
                0x90, 0xf0, 0x0f, 0x0d, 8, 0x9b, 0xd9, 0x38, 0x9b, 0x90, 0x0f,
            ],
            base,
        );
        compare(p, &[0x66; 17], base);
    }
    let mut d = Decoder::new(x86::DEFAULT, &[0x90, 0x0f]).unwrap();
    assert!(d.next().unwrap().is_ok());
    assert!(d.next().unwrap().is_err());
    assert_eq!(d.seek(2), Err(Error::Truncated));
    assert!(d.next().is_none());
    d.seek(0).unwrap();
    assert_eq!(d.next().unwrap().unwrap().mnemonic, "nop");
}

#[cfg(feature = "arm")]
#[test]
fn arm_wrap_alignment_and_incomplete_word() {
    let words = [0x1f, 0x20, 3, 0xd5, 0xc0, 3, 0x5f, 0xd6, 0x00];
    for ip in [0, 2, u64::MAX - 3] {
        compare(arm::A64, &words, ip);
    }
}

#[cfg(feature = "cil")]
#[test]
fn cil_truncation_and_switch() {
    let stream = [
        0x00, 0x45, 2, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0, 0xfe, 0x06, 1, 0, 0, 0x06, 0xfe,
    ];
    compare(cil::DEFAULT, &stream, 0x1000);
}
