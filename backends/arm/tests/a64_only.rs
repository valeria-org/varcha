//! Public mode boundaries across A64, A32 and Thumb profiles.
use varcha_arm::*;
use varcha_core::{Error, Profile, State, Target};

#[test]
fn invalid_profiles_rejected_before_reading_input() {
    assert_eq!(EXTENSIONS_1, ext_1::MASK);
    for p in [
        Profile::new(Target::Arm, 0),
        Profile::new(Target::Arm, 8),
        A64.with_extensions_1(1),
        A64.with_options(M_PROFILE),
        A64.with_options(BIG_ENDIAN),
        A64.with_options(MVE),
        A32.with_options(M_PROFILE),
        A32.with_extensions_1(mve::MAIN),
        THUMB
            .with_options(M_PROFILE | MVE)
            .with_extensions_1(mve::FLOAT),
    ] {
        assert_eq!(check_profile(p), Err(Error::Profile), "{p:?}");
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
    for p in [
        A32,
        THUMB,
        A32_R,
        THUMB_R,
        THUMB.with_options(M_PROFILE | MVE),
        THUMB
            .with_options(M_PROFILE)
            .with_extensions_1(thumb16::BASELINE),
    ] {
        assert_eq!(check_profile(p), Ok(()), "{p:?}");
        assert!(CompactDecoder::new(p).is_ok());
    }
}
