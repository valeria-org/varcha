//! Public mode boundaries for a normal A64-only build.
#![cfg(not(feature = "wip-arm32"))]

#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use varcha_arm::*;
use varcha_core::{Error, Instruction, Profile, State, Target};

#[test]
fn normal_build_rejects_legacy_profiles_before_reading_input() {
    assert_eq!(EXTENSIONS_HI, 0);
    for p in [
        A32,
        THUMB,
        A32_R,
        THUMB_R,
        THUMB.with_options(M_PROFILE | MVE),
        Profile::new(Target::Arm, 0),
        Profile::new(Target::Arm, 8),
        A64.with_extensions_hi(1),
        A64.with_options(M_PROFILE),
        A64.with_options(BIG_ENDIAN),
    ] {
        assert_eq!(check_profile(p), Err(Error::Profile));
        assert!(matches!(CompactDecoder::new(p), Err(Error::Profile)));
        for data in [&[][..], &[0x00, 0xbf], &[0x1e, 0xff, 0x2f, 0xe1]] {
            assert_eq!(
                decode(p, data, 0, State::default(), true),
                Err(Error::Profile)
            );
            assert_eq!(
                decode(p, data, 1, State { a: 1, b: 0 }, false),
                Err(Error::Profile)
            );
        }
    }
}

#[test]
fn shared_entry_points_cannot_emit_legacy_instructions() {
    for profile in [A32, THUMB] {
        let i = Instruction::new(profile, 0, &[], 0x1400_0000, "b");
        assert_eq!(check_move(&i), Err(Error::Profile));
        assert_eq!(crypto::AESE.code(profile), None);
        assert!(simd::effects(&i).is_none());
        #[cfg(feature = "format")]
        {
            let mut s = String::new();
            assert!(format(&i, Default::default(), &mut s).is_err());
            assert!(s.is_empty());
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0xcc; 4];
            assert_eq!(encode(&i, 0, &mut out), Err(Error::Profile));
            assert_eq!(encode_group(&[i], 0, &mut out), Err(Error::Profile));
            assert_eq!(out, [0xcc; 4]);
        }
        #[cfg(feature = "asm")]
        {
            assert_eq!(branch(profile, 0, 4, false), Err(Error::Profile));
            assert_eq!(
                system::barrier(profile, 0, system::Barrier::DataMemory, 11),
                Err(Error::Profile)
            );
            assert_eq!(
                crypto::assemble(profile, 0, crypto::AESE, &[]),
                Err(Error::Profile)
            );
        }
    }
}
