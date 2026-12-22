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
    let arm_presets = presets(Target::Arm);
    assert_eq!(arm_presets.len(), 23);
    assert_eq!(arm_presets.iter().filter(|(_, p)| p.mode == 64).count(), 12);
    assert_eq!(arm_presets.iter().filter(|(_, p)| p.mode == 32).count(), 3);
    assert_eq!(arm_presets.iter().filter(|(_, p)| p.mode == 16).count(), 8);
    assert_eq!(presets(Target::Cil).len(), 10);
}

#[cfg(feature = "arm")]
#[test]
fn arm_streams_check_modes_even_before_input() {
    for (name, p) in presets(Target::Arm) {
        assert_eq!(arm::check_profile(*p), Ok(()), "unusable Arm preset {name}");
    }
    for (name, bit) in profile_options(Target::Arm) {
        let profile = match *bit {
            arm::M_PROFILE | arm::MVE | arm::DSP | arm::M_FP | arm::M_FP64 => {
                arm::THUMB.with_options(arm::M_PROFILE | *bit)
            }
            arm::BIG_ENDIAN => arm::THUMB.with_options(*bit),
            _ => {
                let companion = match *bit {
                    arm::F32MM | arm::F64MM => arm::SVE,
                    arm::SME_I16I64 | arm::SME_F64F64 => arm::SME,
                    arm::SME_B16B16 | arm::SME_F16F16 => arm::SME2,
                    arm::SVE_B16B16 | arm::SVE_BFSCALE => arm::SVE2,
                    _ => 0,
                };
                arm::A64.with_options(*bit | companion)
            }
        };
        assert_eq!(
            arm::check_profile(profile),
            Ok(()),
            "unusable Arm option {name}"
        );
    }
    for mode in [8, 24] {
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

#[cfg(feature = "cil")]
#[test]
fn cil_streams_check_modes_and_options_even_before_input() {
    for (name, p) in presets(Target::Cil) {
        assert_eq!(cil::check_profile(*p), Ok(()), "unusable CIL preset {name}");
    }
    for (name, bit) in profile_options(Target::Cil) {
        assert_eq!(
            cil::check_profile(cil::DEFAULT.with_options(*bit)),
            Ok(()),
            "unusable CIL option {name}"
        );
    }
    let bad = Profile::new(Target::Cil, 0);
    let mut at = Checkpoint {
        ip: 0,
        position: 0,
        state: State::default(),
    };
    let before = at;
    assert!(matches!(Decoder::new(bad, &[]), Err(Error::Profile)));
    assert_eq!(step(bad, &[], 0, at.state, false), Err(Error::Profile));
    assert_eq!(
        visit_summaries(bad, &[], &mut at, false, 0, |_| panic!()),
        Err(Error::Profile)
    );
    assert_eq!(at, before);
}

#[test]
fn disabled_ids_remain_reserved() {
    for id in (0..=u16::MAX).filter(|&id| !matches!(id, 1 | 2 | 5 | 6 | 7 | 8 | 9 | 10)) {
        assert_eq!(Target::try_from(id), Err(Error::Unsupported));
    }
    for (enabled, target) in [
        (cfg!(feature = "x86"), Target::X86),
        (cfg!(feature = "arm"), Target::Arm),
        (cfg!(feature = "cil"), Target::Cil),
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
