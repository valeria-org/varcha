//! A64 profile boundaries. Positive words were assembled with LLVM MC 21.1.0
//! using the same +v8.6a feature set as fp_inventory.rs.
use varcha_arm::*;
use varcha_core::{Error, State};

fn check(word: u32, required: u64, shared_bank: bool) {
    let bytes = word.to_le_bytes();
    let full = A64.with_options(required);
    let (i, state) = decode(full, &bytes, 4, State::default(), true).unwrap();
    assert!(i.available, "{word:08x}");
    let op = simd::Op::of(&i).unwrap();
    for options in [
        0,
        required,
        required & !FP16,
        required & !FCMA,
        NO_ASIMD,
        NO_ASIMD | FP16 | FRINTTS,
        NO_FP,
        NO_FP | NO_ASIMD,
    ] {
        let p = A64.with_options(options);
        let mut expected = i;
        expected.profile = p;
        expected.available = options & NO_FP == 0
            && (shared_bank || options & NO_ASIMD == 0)
            && options & required == required;

        let (j, next) = decode(p, &bytes, 4, State::default(), true).unwrap();
        assert_eq!(j, expected, "{word:08x}");
        assert_eq!(next, state);
        assert_eq!(simd::Op::of(&j), Some(op));
        assert_eq!(simd::effects(&j), simd::effects(&i));
        let reader = CompactDecoder::new(p).unwrap();
        let (view, next) = reader.read(&bytes, 4, State::default(), true).unwrap();
        assert_eq!(next, state);
        assert_eq!(view.is_available(), j.available);
        assert_eq!(view.expand(), j);

        #[cfg(feature = "encode")]
        {
            let mut out = [0xaa; 4];
            if j.available {
                assert_eq!(encode(&j, 4, &mut out), Ok(4));
                assert_eq!(out, bytes);
                expected.available = false;
                assert_eq!(encode(&expected, 4, &mut out), Err(Error::Profile));
            } else {
                assert_eq!(encode(&j, 4, &mut out), Err(Error::Profile));
                expected.available = true;
                assert_eq!(encode(&expected, 4, &mut out), Err(Error::Profile));
                assert_eq!(out, [0xaa; 4]);
            }
        }
        #[cfg(feature = "asm")]
        {
            let built = simd::assemble(p, 4, op, j.operands());
            if j.available {
                assert_eq!(built.unwrap().operands, j.operands);
            } else {
                assert_eq!(built, Err(Error::Profile), "{word:08x}");
            }
        }
    }
}

#[test]
fn vector_and_shared_register_profiles() {
    // Includes base FCVTL with half operands, scalar Advanced SIMD,
    // copy and broadcast lanes, table lookup and wrapping structure lists.
    for (feature, words) in [
        (
            0,
            &[
                0x4e228420, 0x4ec23820, 0x0e217820, 0x4e140420, 0x4e181c20, 0x6e1a24c2, 0x4f05e4a0,
                0x4e0223e0, 0x4c407020, 0x4dffb05e, 0x4dc3e45f, 0x4c9f845e,
            ][..],
        ),
        (
            FP16,
            &[
                0x4e421420, 0x2ef9f820, 0x4e30f820, 0x4f10fc20, 0x5e421c20, 0x5e30d820, 0x5ef9f820,
                0x4f03fe00, 0x4f321820,
            ],
        ),
        (FP16 | FCMA, &[0x6e42d420, 0x6f627820]),
        (FCMA, &[0x6e82e420]),
        (FRINTTS, &[0x6e21e820]),
        (BF16, &[0x6e42ec20, 0x0ea16820, 0x4f5ff841]),
        (DOTPROD, &[0x4e829420, 0x6f82e820]),
        (FHM, &[0x4e22ec20]),
        (I8MM, &[0x4e82a420]),
        (RDM, &[0x7e828420, 0x6fa2f820]),
    ] {
        for &word in words {
            check(word, feature, false);
        }
    }

    // Ordinary FP bank loads, stores and high FMOV do not require Advanced SIMD.
    for word in [
        0x3dc00820, 0x9c000020, 0x3ce27820, 0xadbf07e0, 0x7c5f0020, 0x9eae0041,
    ] {
        check(word, 0, true);
    }
}

#[test]
fn reserved_words_keep_their_errors() {
    // LLVM rejects these encodings. Constrained pairs have a separate sweep.
    for (error, words) in [
        (
            Error::Invalid,
            &[
                0x0ee28420u32,
                0x0e180c60,
                0x2e024020,
                0x7dc00820,
                0x0c000c20,
                0x0d00c020,
                0x0e61e820,
                0x2ec2c420,
                0x6fa21020,
            ][..],
        ),
        (Error::Unsupported, &[0x0f000c20, 0x2f00fc20, 0x0e402c20]),
    ] {
        for &word in words {
            let bytes = word.to_le_bytes();
            for options in [FP16 | FCMA | FRINTTS, 0, NO_ASIMD, NO_FP] {
                let p = A64.with_options(options);
                assert_eq!(
                    decode(p, &bytes, 0, State::default(), true),
                    Err(error),
                    "{word:08x}"
                );
                let reader = CompactDecoder::new(p).unwrap();
                assert_eq!(
                    reader.read(&bytes, 0, State::default(), true).err(),
                    Some(error)
                );
            }
        }
    }
}
