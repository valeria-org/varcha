use varcha_core::{Error, State};
use varcha_evm::*;

#[test]
fn dependency_is_from_the_effective_code() {
    for version in FORKS {
        let p = version.profile();
        let mut i = decode(p, &[0x56], 0, State::default(), true).unwrap().0;
        for code in 0..=255 {
            i.code = code;
            let expected = match code {
                0x38 => Some(Dependency::CodeSize),
                0x39 => Some(Dependency::CodeCopy),
                0x56 => Some(Dependency::Jump),
                0x57 => Some(Dependency::JumpIf),
                0x58 => Some(Dependency::Pc),
                _ => None,
            };
            assert_eq!(dependency(&i), Ok(expected));
            assert_eq!(
                check_move(&i),
                expected.map_or(Ok(()), |_| Err(Error::Context))
            );
        }
        i.profile.options = 1;
        assert_eq!(dependency(&i), Err(Error::Profile));
    }
}

#[cfg(feature = "encode")]
#[test]
fn only_complete_unmodified_address_payloads() {
    use varcha_core::Operand;
    for version in FORKS {
        let p = version.profile();
        for width in 0..=32 {
            let mut wire = [0; 33];
            wire[0] = 0x5f + width as u8;
            for n in 1..=width {
                let short = decode(p, &wire[..n], 123, State::default(), true)
                    .unwrap()
                    .0;
                assert_eq!(dependency(&short), Ok(Some(Dependency::ShortPush)));
                assert_eq!(declare_jump(&short, true).unwrap_err(), Error::Context);
                assert_eq!(check_move(&short), Ok(()));
            }
            if width > 0 {
                wire[width] = 0x42;
            }
            let mut i = decode(p, &wire, 123, State::default(), true).unwrap().0;
            if width == 0 && version < Fork::Shanghai {
                assert_eq!(declare_jump(&i, false).unwrap_err(), Error::Operand);
                continue;
            }
            let d = declare_jump(&i, false).unwrap();
            assert_eq!((d.bytes, d.ip, d.advance), (i.bytes, i.ip, i.advance));
            assert_eq!(
                d.operands[0],
                Operand::Target(if width == 0 { 0 } else { 0x42 })
            );
            assert_eq!(encode(&d, 0, &mut []), Err(Error::Capacity(width + 1)));
            assert_eq!(dependency(&d), Ok(Some(Dependency::JumpAddress)));
            assert_eq!(check_move(&d), Err(Error::Context));
            let mut adjusted = declare_jump(&i, true).unwrap();
            adjusted.operands[0] = Operand::Target(u64::MAX);
            let mut out = [0u8; 9];
            assert_eq!(encode(&adjusted, 0, &mut out), Ok(9));
            assert_eq!(out[0], 0x67);
            assert_eq!(&out[1..], &[0xff; 8]);
            adjusted.modifiers = u64::MAX;
            assert_eq!(encode(&adjusted, 0, &mut []), Err(Error::Operand));
            i.operands[0] = Operand::Target(0);
            assert_eq!(declare_jump(&i, false).unwrap_err(), Error::Context);
            if width > 8 {
                wire[1] = 1;
                let huge = decode(p, &wire, 123, State::default(), true).unwrap().0;
                assert_eq!(declare_jump(&huge, true).unwrap_err(), Error::Range);
            }
        }
    }
}
