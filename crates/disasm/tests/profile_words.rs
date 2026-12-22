//! Profile validation also runs in builds without any instruction backends.
use varcha::*;

#[test]
fn feature_words_are_independent() {
    let zero = Profile::new(Target::X86, 64);
    assert_eq!(zero.extensions_1, 0);
    assert_eq!(zero.extensions_2, 0);
    assert_eq!(check_extensions(zero), Ok(()));
    let mixed = zero
        .with_extensions_2(4)
        .with_extensions_1(3)
        .with_extensions(2)
        .with_options(1);
    assert_eq!(
        (mixed.options, mixed.extensions, mixed.extensions_1),
        (1, 2, 3)
    );
    assert_eq!(mixed.with_extensions_1(0).extensions, 2);
    assert_eq!(mixed.with_extensions_1(0).extensions_2, 4);
    assert_eq!(mixed.with_extensions_2(0).extensions_1, 3);
    assert_eq!(mixed.with_extensions(0).extensions_1, 3);
    #[cfg(not(feature = "x86"))]
    {
        assert!(profile_extensions_1(Target::X86).is_empty());
        assert_eq!(
            check_extensions(zero.with_extensions_1(1)),
            Err(Error::Profile)
        );
    }
}

#[test]
fn only_discovered_high_bits_are_valid() {
    for target in [
        Target::X86,
        Target::Arm,
        Target::Mips,
        Target::Power,
        Target::Evm,
        Target::Lua,
        Target::CPython,
        Target::Wasm,
        Target::Cil,
        Target::Riscv,
    ] {
        let hi = profile_extensions_1(target);
        let mut mask = 0;
        for (index, &(name, bit)) in hi.iter().enumerate() {
            assert!(!name.is_empty() && bit.is_power_of_two());
            assert_eq!(mask & bit, 0);
            assert!(hi[..index].iter().all(|other| other.0 != name));
            assert!(
                profile_extensions(target)
                    .iter()
                    .all(|other| other.0 != name)
            );
            mask |= bit;
        }
        let profile = Profile::new(target, 0);
        let mut extra = 0;
        for &(name, bit) in profile_extensions_2(target) {
            assert!(!name.is_empty() && bit.is_power_of_two());
            assert_eq!(extra & bit, 0);
            assert!(
                hi.iter()
                    .chain(profile_extensions(target))
                    .all(|v| v.0 != name)
            );
            extra |= bit;
        }
        for n in 0..64 {
            let bit = 1u64 << n;
            assert_eq!(
                check_extensions(profile.with_extensions_2(bit)).is_ok(),
                extra & bit != 0
            );
            assert_eq!(
                check_extensions(profile.with_extensions_1(bit)).is_ok(),
                mask & bit != 0
            );
        }
        let Ok((default, direct)) = backend(target) else {
            continue;
        };
        assert_eq!(default.extensions_1 & !mask, 0);
        assert_eq!(default.extensions_2 & !extra, 0);
        for (_, p) in presets(target) {
            assert_eq!(p.extensions_1 & !mask, 0);
            assert_eq!(p.extensions_2 & !extra, 0);
        }
        // Even an empty input or a disabled visitor cannot hide an unknown bit.
        let bad = default.with_extensions_2(1u64 << 63);
        assert!(
            matches!(
                direct(bad, &[0; 16], 0, State::default(), true),
                Err(Error::Profile)
            ),
            "{target:?}"
        );
        assert!(matches!(Decoder::new(bad, &[]), Err(Error::Profile)));
        let start = Checkpoint {
            position: 0,
            ip: 0,
            state: State::default(),
        };
        let mut cursor = start;
        assert_eq!(
            visit_summaries(bad, &[], &mut cursor, false, 0, |_| panic!()),
            Err(Error::Profile)
        );
        assert_eq!(cursor, start);
    }
}

#[cfg(feature = "x86")]
#[test]
fn x86_retains_both_words_and_names() {
    let high = profile_extensions_1(Target::X86);
    assert!(high.contains(&("lkgs", x86::LKGS)));
    assert_eq!(
        high.iter().fold(0, |mask, entry| mask | entry.1),
        x86::EXTENSION_1_MASK
    );
    for &(name, p) in presets(Target::X86) {
        assert_eq!(named_profile(Target::X86, name), Ok(p));
        if name == "x86-knc" {
            assert_eq!(p, x86::KNIGHTS_CORNER);
            assert_eq!(p.extensions_1, x86::KNC);
        } else {
            assert_ne!(p.extensions_1 & x86::LKGS, 0);
            assert_eq!(p.extensions_1 & x86::KNC, 0);
        }
    }
    for low in [0, x86::RTM] {
        for high in [0, x86::LKGS] {
            let p = Profile::new(Target::X86, 64)
                .with_extensions(low)
                .with_extensions_1(high);
            let (i, _) = step(p, &[0x0f, 0x01, 0xd5], 0, State::default(), true).unwrap();
            assert_eq!(i.profile, p);
            assert_eq!(i.available, low != 0);
            #[cfg(feature = "encode")]
            {
                let mut out = [0xcc; 15];
                let mut edited = i;
                edited.profile = edited.profile.with_extensions_2(1u64 << 63);
                assert_eq!(encode(&edited, 0, &mut out), Err(Error::Profile));
                assert_eq!(out, [0xcc; 15]);
            }
        }
    }
}
