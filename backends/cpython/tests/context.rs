use varcha_core::{Error, Profile, Result, State};
use varcha_cpython::{metadata::validate_code_object, *};

fn validate(profile: Profile, code: &[u8]) -> Result<usize> {
    validate_code_object(profile, code, Some(&[]), Some(&[]), 1, &mut [0; 8])
}

#[test]
fn frame_return_offsets_are_physical_opcode_specific() {
    // CPython v3.12.10 Python/bytecodes.c SEND, SEND_GEN and FOR_ITER_GEN.
    // Plain FOR_ITER can have a large body and need not use the frame field.
    for (profile, opcode, limit) in [
        (PY312, 123, 65535),
        (PY312_ADAPTIVE, 123, 65535),
        (PY312_ADAPTIVE, 168, 65535),
        (PY312_ADAPTIVE, 65, 32767),
        (PY312, 93, u32::MAX),
        (PY312_ADAPTIVE, 93, u32::MAX),
        (PY312_ADAPTIVE, 62, u32::MAX),
        (PY312_ADAPTIVE, 63, u32::MAX),
        (PY312_ADAPTIVE, 64, u32::MAX),
    ] {
        for words in [32767, 32768, 65535, 65536] {
            let mut raw = vec![];
            if words > 65535 {
                raw.extend([144, 1]);
            }
            raw.extend([144, (words >> 8) as u8, opcode, words as u8]);
            // These cache bytes resemble a prefix. They never start a group.
            raw.extend(if profile == PY312 { [0, 0] } else { [144, 1] });
            let target = raw.len() + 2 * words as usize;
            raw.extend([9, 0].repeat(words as usize));
            raw.extend([if matches!(opcode, 123 | 168) { 5 } else { 4 }, 0, 83, 0]);
            let i = decode(profile, &raw, 0, State::default(), true).unwrap().0;
            assert_eq!(i.operands[0], varcha_core::Operand::Target(target as u64));
            let mut bits = vec![0; raw.len().div_ceil(8)];
            let got = validate_code_object(profile, &raw, Some(&[]), Some(&[]), 1, &mut bits);
            assert_eq!(
                got,
                if words > limit {
                    Err(Error::Range)
                } else {
                    Ok(words as usize + 3)
                },
                "{profile:?} opcode {opcode} words {words}"
            );
        }
    }
}

#[test]
fn complete_object_requires_cleanup_at_the_encoded_312_target() {
    for profile in [PY312, PY312_ADAPTIVE] {
        for (opcode, cleanup) in [(93, 4), (123, 5)] {
            let mut bytes = [144, 0, opcode, 1, 0, 0, 9, 0, cleanup, 0, 83, 0];
            assert_eq!(validate(profile, &bytes), Ok(4));
            bytes[8] = 9;
            assert_eq!(validate(profile, &bytes), Err(Error::Invalid));
            bytes[8] = 9 - cleanup;
            assert_eq!(validate(profile, &bytes), Err(Error::Invalid));
            // An isolated instruction remains inspectable without its target.
            assert_eq!(
                decode(profile, &bytes[..6], 0, State::default(), true)
                    .unwrap()
                    .0
                    .advance,
                6
            );
            bytes[3] = 3;
            assert_eq!(validate(profile, &bytes), Err(Error::Range));
        }
    }
    for op in [62, 63, 64, 65, 168] {
        let expected = if op == 168 { 5 } else { 4 };
        let mut bytes = [op, 1, 0xfc, 0xff, 9, 0, expected, 0, 83, 0];
        assert_eq!(validate(PY312_ADAPTIVE, &bytes), Ok(4));
        bytes[6] = 9;
        assert_eq!(validate(PY312_ADAPTIVE, &bytes), Err(Error::Invalid));
    }
    for profile in [PY311, PY311_ADAPTIVE] {
        for op in [93, 123] {
            assert_eq!(validate(profile, &[op, 1, 9, 0, 83, 0]), Ok(3));
        }
    }
}

#[test]
fn companion_words_are_adjacent_and_can_participate_in_overlapping_pairs() {
    for (profile, first, second, base) in [
        (PY311_ADAPTIVE, 44, 46, 124),
        (PY311_ADAPTIVE, 45, 44, 124),
        (PY311_ADAPTIVE, 46, 45, 100),
        (PY311_ADAPTIVE, 161, 46, 124),
        (PY311_ADAPTIVE, 167, 161, 124),
        (PY312_ADAPTIVE, 84, 88, 124),
        (PY312_ADAPTIVE, 86, 84, 124),
        (PY312_ADAPTIVE, 88, 86, 100),
        (PY312_ADAPTIVE, 154, 88, 124),
        (PY312_ADAPTIVE, 158, 154, 124),
    ] {
        let bytes = [first, 1, second, 2, base, 3];
        assert_eq!(validate(profile, &bytes), Ok(3));
        assert_eq!(validate(profile, &bytes[..2]), Err(Error::Truncated));
        assert_eq!(validate(profile, &bytes[..4]), Err(Error::Truncated));
        assert_eq!(validate(profile, &[first, 1, 9, 0]), Err(Error::Invalid));
        assert_eq!(
            validate(profile, &[first, 1, 144, 0, second, 2, base, 3]),
            Err(Error::Invalid)
        );
        let mut isolated = [0; 2];
        assert_eq!(
            deoptimize_stream(profile, &bytes[..2], 0, &mut isolated),
            Ok(2)
        );
    }
    for (p, add, store) in [(PY311_ADAPTIVE, 7, 161), (PY312_ADAPTIVE, 10, 154)] {
        assert_eq!(validate(p, &[add, 13, 0, 0, store, 0, 124, 1]), Ok(3));
        assert_eq!(validate(p, &[add, 13, 0, 0, 125, 1]), Ok(2));
        assert_eq!(validate(p, &[add, 13, 0, 0, 83, 0]), Err(Error::Invalid));
    }
    for compare in 27..=29 {
        for jump in [114, 115, 175, 176] {
            assert_eq!(
                validate(PY311_ADAPTIVE, &[compare, 2, 0, 0, 0, 0, jump, 0, 83, 0]),
                Ok(3)
            );
        }
        assert_eq!(
            validate(PY311_ADAPTIVE, &[compare, 2, 0, 0, 0, 0, 83, 0]),
            Err(Error::Invalid)
        );
    }
}

#[test]
fn specialized_calls_account_for_skipped_words_after_the_cache() {
    let mut list = [79, 1, 0, 0, 22, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0];
    assert_eq!(validate(PY311_ADAPTIVE, &list), Ok(3));
    assert_eq!(validate(PY311_ADAPTIVE, &list[..14]), Err(Error::Truncated));
    list[14] = 9;
    assert_eq!(validate(PY311_ADAPTIVE, &list), Err(Error::Invalid));
    for pre in [66, 67, 72, 73, 76, 77, 78, 80, 81, 113, 121, 127, 141] {
        list[0] = pre;
        assert_eq!(validate(PY311_ADAPTIVE, &list), Ok(3));
        list[4] = 9;
        assert_eq!(validate(PY311_ADAPTIVE, &list), Err(Error::Invalid));
        list[4] = 171;
    }
    let mut call = [43, 1, 0, 255, 0, 255, 0, 255, 1, 0];
    assert_eq!(validate(PY312_ADAPTIVE, &call), Ok(2));
    call[8] = 9;
    assert_eq!(validate(PY312_ADAPTIVE, &call), Err(Error::Invalid));
}

#[test]
fn reject_unassigned_profile_extension_words() {
    for valid in [PY311, PY311_ADAPTIVE, PY312, PY312_ADAPTIVE] {
        for invalid in [valid.with_extensions(1), valid.with_extensions_hi(1 << 63)] {
            assert_eq!(name_for(invalid, 9), None);
            assert_eq!(baseline_opcode(invalid, 9), None);
            assert_eq!(cache_layout(invalid, 9), None);
            assert_eq!(stack_io_for(invalid, 9, 0, None), None);
            assert_eq!(validate(invalid, &[9, 0]), Err(Error::Profile));
            assert_eq!(word_for(invalid, &[9, 0], true), Err(Error::Profile));
            assert_eq!(
                decode(invalid, &[9, 0], 0, State::default(), true),
                Err(Error::Profile)
            );
            #[cfg(feature = "asm")]
            assert_eq!(
                assemble_for(invalid, 9, Argument::None),
                Err(Error::Profile)
            );
        }
    }
}

#[test]
fn partially_known_arity_preserves_the_independent_count() {
    for (profile, bytes, pop, push) in [
        (PY311, &[111, 1][..], None, Some(0)),
        (PY311, &[112, 1], None, Some(0)),
        (PY311, &[123, 1], None, Some(1)),
        (PY311, &[93, 1], None, None),
        (PY312, &[144, 1, 144, 0, 92, 0, 0, 0], Some(1), None),
        (
            PY312,
            &[144, 255, 171, 255, 0, 0, 0, 0, 0, 0],
            None,
            Some(1),
        ),
        (PY311, &[144, 128, 105, 0], None, Some(1)),
    ] {
        let (i, _) = decode(profile, bytes, 0, State::default(), true).unwrap();
        assert_eq!((i.effects.pop, i.effects.push), (pop, push));
    }
}

#[cfg(feature = "asm")]
#[test]
fn typed_selection_reports_width_and_alignment() {
    for profile in [PY311, PY312] {
        for (arg, offset) in [(0, 0), (256, 2), (65536, 4), (1 << 24, 6)] {
            let op = assemble_for(profile, 116, Argument::Oparg(arg)).unwrap();
            let mut out = [0; 18];
            let n = encode(&op, 0, &mut out).unwrap();
            let (decoded, _) = decode(profile, &out[..n], 0, State::default(), true).unwrap();
            assert_eq!(op.opcode_offset, offset);
            assert_eq!(op.opcode_offset, decoded.opcode_offset);
            assert_eq!(op.advance, decoded.advance);
        }
        assert_eq!(
            assemble_for(profile, 110, Argument::Target(1)),
            Err(Error::Alignment)
        );
        assert_eq!(
            assemble_for(profile, 100, Argument::Oparg(1 << 31)),
            Err(Error::Range)
        );
    }
}

#[cfg(feature = "relocate")]
#[test]
fn deleted_position_runs_do_not_change_next_line_delta() {
    use varcha_cpython::metadata::*;
    // Five words at lines 10, 20, None, 18, 19. Drop three physical runs,
    // keeping the source coordinates of the two surviving words.
    let data = [0xe8, 0, 0xe8, 20, 0xf8, 0xe8, 5, 0xe8, 2];
    let map = |p| {
        Some(match p {
            0 => 0,
            2..=6 => 2,
            _ => 4,
        })
    };
    let mut out = [0xaa; 5];
    assert_eq!(
        remap_locations(Some(&data), 10, 4, 10, map, &mut out[..3]),
        Err(Error::Capacity(4))
    );
    assert_eq!(out, [0xaa; 5]);
    assert_eq!(
        remap_locations(Some(&data), 10, 4, 10, map, &mut out),
        Ok(4)
    );
    assert_eq!(out, [0xe8, 0, 0xe8, 16, 0xaa]);
    assert_eq!(
        remap_locations(Some(&data), 10, 0, 10, |_| Some(0), &mut out),
        Ok(0)
    );
    assert_eq!(
        remap_locations(Some(&data), 10, 2, 10, |_| Some(0), &mut out),
        Err(Error::Range)
    );
    let zero = Location {
        start: 0,
        end: 0,
        position: None,
    };
    assert_eq!(
        encode_locations(&[zero], 0, 10, &mut out),
        Err(Error::Range)
    );
}
