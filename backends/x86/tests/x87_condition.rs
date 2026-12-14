//! Selected x87 conditions from Intel SDM 090, Vol. 1 Table 8-1 and Vol. 2.
//! The external XED and iced comparisons are documented in INSTRUCTION-INFO.md.
use varcha_core::{Instruction, Profile, Target};
use varcha_x86::{X87C1Source as Source, X87Condition as C, *};

fn read(raw: &[u8]) -> Instruction<'_> {
    decode_fields(DEFAULT, raw, 0, true).unwrap().0
}

fn status(word: u16) -> C {
    x87_condition(&read(&word.to_be_bytes())).unwrap()
}

#[test]
fn status_word_and_integer_flags_are_independent() {
    assert_eq!(
        (C::C0, C::C1, C::C2, C::C3, C::ALL),
        (0x100, 0x200, 0x400, 0x4000, 0x4700)
    );
    // FCOM(P), FICOM(P), FTST. A comparison writes C3:C2:C0.
    for word in [0xd8d7, 0xd81a, 0xded9, 0xda10, 0xde18, 0xd9e4] {
        assert_eq!(
            status(word),
            C {
                written: 0x4500,
                cleared: 0x200,
                ..C::default()
            }
        );
    }
    // FUCOM(P/PP) clears C1 both normally and on stack underflow.
    for word in [0xdde1, 0xddea, 0xdae9] {
        assert_eq!(
            status(word),
            C {
                written: 0x4500,
                cleared: 0x200,
                ..C::default()
            }
        );
    }
    for raw in [[0xdb, 0xe9], [0xdf, 0xf1]] {
        let i = read(&raw);
        assert_eq!(i.effects.written, CF | ZF | PF);
        assert_eq!(i.effects.cleared, OF | SF | AF);
        assert_eq!(
            x87_condition(&i),
            Some(C {
                cleared: C::C1,
                ..C::default()
            })
        );
    }
}

#[test]
fn saved_and_restored_status() {
    assert_eq!(
        x87_condition(&read(&[0x9b, 0xdb, 0xe3])),
        Some(C::default())
    );
    assert_eq!(
        status(0xdbe3),
        C {
            cleared: C::ALL,
            ..C::default()
        }
    );
    // FNSAVE saves the old conditions then resets them.
    assert_eq!(
        status(0xdd30),
        C {
            read: C::ALL,
            cleared: C::ALL,
            ..C::default()
        }
    );
    for word in [0xd930, 0xdd38, 0xdfe0] {
        assert_eq!(
            status(word),
            C {
                read: C::ALL,
                undefined: C::ALL,
                ..C::default()
            }
        );
    }
    for word in [0xd920, 0xdd20] {
        assert_eq!(
            status(word),
            C {
                written: C::ALL,
                c1: Source::Restored,
                ..C::default()
            }
        );
    }
    // FNOP explicitly leaves all four undefined in the Intel SDM.
    assert_eq!(
        status(0xd9d0),
        C {
            undefined: C::ALL,
            ..C::default()
        }
    );
}

#[test]
fn complete_reductions_and_conditional_rounding() {
    // When C2 is set, the quotient is incomplete or the input out of range.
    for word in [0xd9f8, 0xd9f5] {
        assert_eq!(
            status(word),
            C {
                written: C::ALL,
                if_complete: C::C0 | C::C3 | C::C1,
                c1: Source::Quotient,
                ..C::default()
            }
        );
    }
    for word in [0xd9ff, 0xd9fe, 0xd9fb, 0xd9f2] {
        assert_eq!(
            status(word),
            C {
                written: C::C1 | C::C2,
                if_complete: C::C1,
                undefined: C::C0 | C::C3,
                c1: Source::Rounding,
                ..C::default()
            }
        );
    }
    assert_eq!(
        status(0xd9e5),
        C {
            written: C::ALL,
            c1: Source::Sign,
            ..C::default()
        }
    );
    for word in [0xd9e1, 0xd9e0, 0xd9f6, 0xd9f7, 0xdb08, 0xd9cf, 0xdb38] {
        assert_eq!(
            status(word),
            C {
                cleared: C::C1,
                undefined: 0x4500,
                ..C::default()
            }
        );
    }
    for (word, source) in [
        (0xd9e8, Source::StackOverflow), // FLD1
        (0xdb00, Source::StackOverflow), // FILD
        (0xd9f4, Source::StackOverflow), // FXTRACT
        (0xd9_18, Source::Rounding),     // FSTP m32fp
        (0xdd_18, Source::Rounding),     // FSTP m64fp
        (0xdd_d8, Source::StackFault),   // FSTP ST(0)
        (0xdd_d0, Source::StackFault),   // FST ST(0)
        (0xdac1, Source::StackFault),    // FCMOVB
        (0xd800, Source::Rounding),      // FADD
        (0xd9fa, Source::Rounding),      // FSQRT
        (0xd9db, Source::Unspecified),   // FSTPNCE
    ] {
        assert_eq!(
            status(word),
            C {
                written: C::C1,
                undefined: 0x4500,
                c1: source,
                ..C::default()
            }
        );
    }
}

#[test]
fn nominal_effects_survive_feature_exclusion_but_unknown_forms_stay_unknown() {
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode).with_options(NO_X87);
        let mut i = decode_fields(p, &[0xd9, 0xf5], 0, true).unwrap().0;
        assert!(!i.available);
        i.mnemonic = "fnop";
        assert_eq!(x87_condition(&i), Some(status(0xd9f5)));
        i.profile.target = Target::Arm;
        assert!(x87_condition(&i).is_none());
        i.profile = p;
        i.code |= 1 << 31;
        assert!(x87_condition(&i).is_none());
    }
    for raw in [
        [0xdb, 0xe0],
        [0xdb, 0xe1],
        [0xdb, 0xe4],
        [0xdb, 0xe5],
        [0xdf, 0xe1],
        [0xdf, 0xe2],
        [0x90, 0x90],
    ] {
        assert!(x87_condition(&read(&raw)).is_none());
    }
    #[cfg(feature = "encode")]
    assert_eq!(
        x87_condition(&x87(DEFAULT, X87Op::Fprem1, &[]).unwrap()),
        Some(status(0xd9f5))
    );
}
