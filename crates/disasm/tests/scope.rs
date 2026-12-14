//! Build and discovery boundaries for the supported targets.
use varcha::*;

#[cfg(feature = "targets")]
#[test]
fn active_presets() {
    let x86 = presets(Target::X86);
    assert_eq!(x86.len(), 5);
    for mode in [16, 32, 64] {
        assert!(x86.iter().any(|(_, profile)| profile.mode == mode));
    }
    let a64 = presets(Target::Arm)
        .iter()
        .filter(|(_, p)| p.mode == 64)
        .count();
    assert_eq!(a64, 12);
}

#[cfg(all(feature = "arm", not(feature = "wip-arm32")))]
#[test]
fn a64_streams_check_modes_even_before_input() {
    assert!(presets(Target::Arm).iter().all(|(_, p)| p.mode == 64));
    for (name, bit) in profile_options(Target::Arm) {
        let companion = match *bit {
            arm::F32MM | arm::F64MM => arm::SVE,
            arm::SME_I16I64 | arm::SME_F64F64 => arm::SME,
            arm::SME_B16B16 | arm::SME_F16F16 => arm::SME2,
            arm::SVE_B16B16 | arm::SVE_BFSCALE => arm::SVE2,
            _ => 0,
        };
        assert_eq!(
            arm::check_profile(arm::A64.with_options(*bit | companion)),
            Ok(()),
            "unusable A64 option {name}"
        );
    }
    for name in ["t32", "a32", "a32-r", "t32-mve"] {
        assert_eq!(named_profile(Target::Arm, name), Err(Error::Profile));
    }
    for mode in [16, 32] {
        let p = Profile::new(Target::Arm, mode);
        let mut at = Checkpoint {
            ip: 4,
            position: 0,
            state: State::default(),
        };
        let before = at;
        assert!(matches!(Decoder::new(p, &[]), Err(Error::Profile)));
        assert_eq!(step(p, &[], 4, at.state, false), Err(Error::Profile));
        assert_eq!(
            visit_summaries(p, &[], &mut at, false, 0, |_| panic!()),
            Err(Error::Profile)
        );
        assert_eq!(at, before);
    }
}

#[test]
fn disabled_ids_remain_reserved() {
    for id in (0..=u16::MAX).filter(|&id| id != 1 && id != 2) {
        assert_eq!(Target::try_from(id), Err(Error::Unsupported));
    }
    for (enabled, target) in [
        (cfg!(feature = "x86"), Target::X86),
        (cfg!(feature = "arm"), Target::Arm),
    ] {
        assert_eq!(Target::try_from(target as u16), Ok(target));
        if enabled {
            assert!(default_profile(target).is_ok());
            continue;
        }
        assert_eq!(default_profile(target), Err(Error::Unsupported));
        assert!(presets(target).is_empty());
        assert!(profile_options(target).is_empty());
        let p = Profile::new(target, 0);
        assert!(matches!(Decoder::new(p, &[]), Err(Error::Unsupported)));
        assert_eq!(
            step(p, &[], 0, State::default(), false),
            Err(Error::Unsupported)
        );
    }
}
