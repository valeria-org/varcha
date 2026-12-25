use varcha_core::{Error, Flow, Operand, Profile, State, Summary, Target};
use varcha_evm::{CompactDecoder, CompactInstruction, DEFAULT, FORKS, Fork, decode, opcode};

fn copy<T: Copy>() {}

#[test]
fn compact_contract() {
    copy::<CompactInstruction<'_>>();
    assert!(size_of::<CompactInstruction<'_>>() <= 32);
    let valid = CompactDecoder::new(DEFAULT).unwrap();
    let empty = &[];
    assert_eq!(valid.decode(empty, 0, false), Err(Error::NeedMore(1)));
    assert_eq!(valid.summary(empty, 0, true), Err(Error::Truncated));
    for profile in [
        Profile::new(Target::Evm, FORKS.len() as u32),
        DEFAULT.with_extensions(1),
        DEFAULT.with_extensions_1(1),
        DEFAULT.with_extensions_2(1),
        DEFAULT.with_options(1),
    ] {
        assert_eq!(CompactDecoder::new(profile), Err(Error::Profile));
        let state = State::default();
        assert_eq!(
            decode(profile, empty, 0, state, true),
            Err(Error::Truncated)
        );
        assert_eq!(
            decode(profile, &[0x7f], 0, state, false),
            Err(Error::NeedMore(32))
        );
        assert_eq!(
            decode(profile, &[0x7f], 0, state, true),
            Err(Error::Profile)
        );
    }
    let foreign = Profile::new(Target::X86, 0);
    assert_eq!(CompactDecoder::new(foreign), Err(Error::Unsupported));
    assert_eq!(
        decode(foreign, empty, 0, State::default(), true),
        Err(Error::Truncated)
    );
    assert_eq!(
        decode(foreign, &[0x7f], 0, State::default(), false),
        Err(Error::NeedMore(32))
    );
    assert_eq!(
        decode(foreign, &[0x7f], 0, State::default(), true),
        Err(Error::Unsupported)
    );
}

#[test]
fn every_fork_and_short_push() {
    let state = State { a: 47, b: 88 };
    let ip = u64::MAX - 2;
    let mut raw = [0x5b; 34];
    for fork in FORKS {
        let profile = fork.profile();
        let decoder = CompactDecoder::new(profile).unwrap();
        assert_eq!(decoder.profile(), profile);
        for byte in 0u8..=255 {
            raw[0] = byte;
            let full = match byte {
                0x60..=0x7f => usize::from(byte - 0x60) + 2,
                _ => 1,
            };
            for n in 1..=full + 1 {
                let input = &raw[..n];
                let end = n.min(full);
                for final_input in [false, true] {
                    let result = decoder.decode(input, ip, final_input);
                    let summary = decoder.summary_at(input, ip, 19, final_input);
                    if !final_input && n < full {
                        assert_eq!(result, Err(Error::NeedMore(full - n)));
                        assert_eq!(summary, Err(Error::NeedMore(full - n)));
                        continue;
                    }
                    let op = result.unwrap();
                    assert_eq!(op.profile(), profile);
                    assert_eq!(op.ip(), ip);
                    assert_eq!(op.code(), u32::from(byte));
                    assert_eq!(op.bytes(), &raw[..end]);
                    assert_eq!(op.bytes().as_ptr(), raw.as_ptr());
                    assert!(!op.is_empty());
                    assert_eq!(op.len(), end);
                    assert_eq!(op.advance(), full as u64);
                    assert_eq!(op.payload(), (full > 1).then_some(&raw[1..end]));
                    assert_eq!(op.descriptor(), opcode(byte, fork));
                    let (i, after) = decode(profile, input, ip, state, final_input).unwrap();
                    assert_eq!(state, after);
                    assert_eq!(op.expand(), i);
                    assert_eq!(op.mnemonic(), i.mnemonic);
                    assert_eq!(op.is_available(), i.available);
                    assert_eq!(op.flow(), i.flow);
                    assert_eq!(op.effects(), i.effects);
                    assert_eq!(op.operands(), i.operands);
                    assert_eq!(op.summary(19), Summary::from_instruction(&i, 19));
                    assert_eq!(summary, Ok(op.summary(19)));
                    assert_eq!(decoder.summary(input, ip, final_input), Ok(op.summary(0)));
                }
            }
        }
    }
}

#[test]
fn descriptor_and_effective_behavior() {
    let old = CompactDecoder::new(Fork::Frontier.profile()).unwrap();
    let current = CompactDecoder::new(DEFAULT).unwrap();
    let disabled = old.decode(&[0x5f], 9, true).unwrap();
    assert_eq!(disabled.mnemonic(), "PUSH0");
    assert_eq!(disabled.descriptor().unwrap().push, 1);
    assert!(!disabled.is_available());
    assert_eq!(disabled.effects().push, Some(0));
    assert_eq!(disabled.flow(), Flow::Trap);
    let enabled = current.decode(&[0x5f], 9, true).unwrap();
    assert!(enabled.is_available());
    assert_eq!(enabled.payload(), None);
    assert_eq!(enabled.effects().push, Some(1));
    let short = current.decode(&[0x7f], 9, true).unwrap();
    assert_eq!(short.operands()[0], Operand::Bytes(&[]));
    assert_eq!(short.effects().reads, 1);
    let trap = current.decode(&[0xfe], 9, true).unwrap();
    let hole = current.decode(&[0xef], 9, true).unwrap();
    assert_eq!(trap.mnemonic(), hole.mnemonic());
    assert!(trap.is_available() && !hole.is_available());
    assert_eq!(hole.descriptor(), None);
    assert_eq!(
        old.decode(&[0x44], 0, true).unwrap().mnemonic(),
        "DIFFICULTY"
    );
    assert_eq!(
        current.decode(&[0x44], 0, true).unwrap().mnemonic(),
        "PREVRANDAO"
    );
}
