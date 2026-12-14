use varcha_core::{
    Error, Flow, Instruction,
    Operand::{Imm, Index, Target},
    Profile, State,
};
use varcha_cpython::*;

fn first(profile: Profile, bytes: &[u8], ip: u64) -> Instruction<'_> {
    decode(profile, bytes, ip, State::default(), true)
        .unwrap()
        .0
}

#[test]
fn all_slots_boundaries_and_disassembly_effects() {
    for (profile, named, specialized) in [(PY311_ADAPTIVE, 181, 71), (PY312_ADAPTIVE, 175, 64)] {
        let baseline = profile.with_options(0);
        let mut counts = (0, 0);
        for code in 0..=255 {
            let mut raw = [0xff; 24];
            raw[..2].copy_from_slice(&[code, 1]);
            let state = State { a: 456, b: 78 };
            let result = decode(profile, &raw, 1024, state, true);
            let Some(name) = name_for(profile, code) else {
                assert_eq!(word_for(profile, &raw, true), Err(Error::Unsupported));
                assert_eq!(result, Err(Error::Unsupported));
                assert_eq!(baseline_opcode(profile, code), None);
                assert_eq!(cache_layout(profile, code), None);
                assert_eq!(stack_io_for(profile, code, 1, None), None);
                continue;
            };
            counts.0 += 1;
            assert_eq!(word_for(profile, &raw, true).unwrap().name, name);
            let base = baseline_opcode(profile, code).unwrap();
            let caches = cache_words_for(profile, code);
            let layout = cache_layout(profile, code).unwrap();
            assert_eq!(
                layout.iter().map(|f| f.words as usize).sum::<usize>(),
                caches
            );
            assert_eq!(cache_layout(baseline, base), Some(layout));
            if code != base {
                counts.1 += 1;
                assert_eq!(name_for(baseline, code), None);
                assert_eq!(
                    decode(baseline, &raw, 1024, state, true),
                    Err(Error::Unsupported)
                );
            }
            if base == 0 || (baseline == PY312 && base == 17) {
                assert_eq!(result, Err(Error::Invalid));
                continue;
            }
            if base == 144 {
                assert_eq!(
                    decode(profile, &raw[..2], 0, state, true),
                    Err(Error::Truncated)
                );
                continue;
            }
            let (i, after) = result.unwrap();
            assert_eq!(after, state);
            assert_eq!(i.mnemonic, name);
            assert_eq!(i.profile, profile);
            assert_eq!(i.code, u32::from(code));
            let size = 2 + 2 * caches;
            assert_eq!(i.bytes, &raw[..size]);
            assert_eq!(i.advance, size as u64);
            for start in 0..size {
                assert_eq!(
                    decode(profile, &raw[..start], 1024, state, false),
                    Err(Error::NeedMore(if start < 2 {
                        2 - start
                    } else {
                        size - start
                    })),
                    "{name}"
                );
                assert_eq!(
                    decode(profile, &raw[..start], 1024, state, true),
                    Err(Error::Truncated)
                );
            }
            for edge in [None, Some(true), Some(false)] {
                assert_eq!(
                    stack_io_for(profile, code, 1, edge),
                    stack_io_for(baseline, base, 1, edge)
                );
            }
            let mut converted = [0x55; 24];
            assert_eq!(
                deoptimize_stream(profile, i.bytes, 1024, &mut converted),
                Ok(size)
            );
            assert_eq!(converted[..2], [base, 1]);
            assert_eq!(converted[2..size], [0; 24][2..size]);
            assert_eq!(converted[size], 0x55);
            let mut expected = first(baseline, &converted, 1024);
            assert_eq!(expected.operands, i.operands);
            assert_eq!(expected.flow, i.flow);
            assert_eq!(expected.effects, i.effects);
            expected.bytes = &[];
            let editable = deoptimize(&i).unwrap();
            assert_eq!(editable, expected);
            #[cfg(feature = "encode")]
            {
                let mut out = [0xff; 24];
                assert_eq!(encode(&i, 1024, &mut out), Err(Error::Context));
                assert_eq!(encode(&i, 1026, &mut out), Err(Error::Context));
                assert_eq!(out, [0xff; 24]);
                assert_eq!(encode(&editable, 1024, &mut out), Ok(size));
                assert_eq!(out[..size], converted[..size]);
            }
        }
        assert_eq!(counts, (named, specialized));
    }
}

#[test]
fn fused_words_keep_their_own_offsets_and_stack_transport() {
    for (profile, first_code, add) in [(PY311_ADAPTIVE, 46, 5), (PY312_ADAPTIVE, 88, 7)] {
        let bytes = [first_code, 0, 124, 1, add, 0, 0xde, 0xad, 83, 0];
        let first_load = first(profile, &bytes, 0);
        assert_eq!(first_load.mnemonic, "LOAD_FAST__LOAD_FAST");
        assert_eq!(first_load.bytes, &bytes[..2]);
        assert_eq!(first_load.operands(), &[Index(0)]);
        assert_eq!(first_load.effects.push, Some(1));
        let second_load = first(profile, &bytes[2..], 2);
        assert_eq!(second_load.mnemonic, "LOAD_FAST");
        assert_eq!(second_load.operands(), &[Index(1)]);
        assert_eq!(second_load.effects.push, Some(1));
        let sum = first(profile, &bytes[4..], 4);
        assert_eq!(sum.mnemonic, "BINARY_OP_ADD_INT");
        assert_eq!((sum.effects.pop, sum.effects.push), (Some(2), Some(1)));
        assert_eq!(sum.bytes, &bytes[4..8]);
        let mut out = [0; 10];
        deoptimize_stream(profile, &bytes, 0, &mut out).unwrap();
        assert_eq!(out, [124, 0, 124, 1, 122, 0, 0, 0, 83, 0]);
        assert_eq!(
            metadata::validate_code_object(profile, &bytes, Some(&[]), Some(&[]), 1, &mut [0; 2]),
            Ok(4)
        );
    }
}

#[test]
fn quick_prefixes_and_branches_keep_byte_positions() {
    let source = [
        34, 0, 144, 0, 34, 1, 48, 3, 0, 144, 0, 237, 34, 0, 0, 255, 0, 0, 38, 10,
    ];
    let load = first(PY311_ADAPTIVE, &source, 0);
    assert_eq!(load.operands(), &[Index(129), Imm(1)]);
    assert_eq!(
        (load.opcode_offset, load.modifiers, load.advance),
        (6, 3, 18)
    );
    let back = first(PY311_ADAPTIVE, &source[18..], 18);
    assert_eq!(back.flow, Flow::Branch);
    assert_eq!(back.operands(), &[Target(0)]);
    let mut out = [0xff; 20];
    assert_eq!(
        deoptimize_stream(PY311_ADAPTIVE, &source, 0, &mut out),
        Ok(20)
    );
    assert_eq!(
        out,
        [
            144, 0, 144, 0, 144, 1, 116, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 140, 10
        ]
    );
    assert_eq!(deoptimize(&load).unwrap().opcode_offset, 6);
    assert_eq!(deoptimize(&load).unwrap().modifiers, 3);
    for code in [62, 63, 64, 65, 168] {
        let cleanup = if code == 168 { 5 } else { 4 };
        let data = [code, 1, 255, 254, 9, 0, cleanup, 0, 83, 0];
        let i = first(PY312_ADAPTIVE, &data, 0);
        assert_eq!(i.flow, Flow::Conditional);
        assert_eq!(i.operands(), &[Target(6)]);
        assert_eq!(i.advance, 4);
        assert_eq!(deoptimize(&i).unwrap().operands(), &[Target(6)]);
        assert_eq!(
            metadata::validate_code_object(
                PY312_ADAPTIVE,
                &data,
                Some(&[]),
                Some(&[]),
                1,
                &mut [0; 2]
            ),
            Ok(4)
        );
        #[cfg(feature = "encode")]
        {
            let mut moved = deoptimize(&i).unwrap();
            moved.operands[0] = Target(1024);
            assert_eq!(encode(&moved, 2, &mut out), Ok(6));
            assert_eq!(first(PY312, &out, 2).operands(), &[Target(1024)]);
        }
    }
}

#[test]
fn invalid_snapshots_and_partial_outputs() {
    for op in 237..=254 {
        assert_eq!(name_for(PY312_ADAPTIVE, op), None);
        assert_eq!(
            decode(PY312_ADAPTIVE, &[op, 0], 0, State::default(), true),
            Err(Error::Unsupported)
        );
    }
    let mut out = [0xa5; 16];
    for (profile, bytes, ip, error) in [
        (PY311_ADAPTIVE, &[9, 0, 34, 0][..], 0, Error::Truncated),
        (PY311_ADAPTIVE, &[34, 1, 83, 0], 0, Error::Invalid),
        (
            PY311_ADAPTIVE,
            &[34, 1, 34, 1, 144, 0, 34, 1],
            0,
            Error::Range,
        ),
        (
            PY311_ADAPTIVE,
            &[34, 128, 34, 1, 34, 1, 48, 3],
            0,
            Error::Range,
        ),
        (PY311_ADAPTIVE, &[38, 2], 0, Error::Overflow),
        (PY312_ADAPTIVE, &[9, 0, 70, 0, 0, 0], 0, Error::Truncated),
        (PY312_ADAPTIVE, &[9, 0, 255, 0], 0, Error::Unsupported),
        (PY312_ADAPTIVE, &[9, 0, 254, 0], 0, Error::Unsupported),
        (PY312_ADAPTIVE, &[9, 0, 9, 0], u64::MAX - 3, Error::Overflow),
        (PY312_ADAPTIVE, &[9, 0], 1, Error::Alignment),
        (PY312, &[9, 0], 0, Error::Profile),
        (PY311.with_options(3), &[9, 0], 0, Error::Profile),
    ] {
        assert_eq!(deoptimize_stream(profile, bytes, ip, &mut out), Err(error));
        assert_eq!(out, [0xa5; 16]);
    }
    let bytes = [122, 1, 237, 255];
    assert_eq!(
        deoptimize_stream(PY312_ADAPTIVE, &bytes, 0, &mut out[..3]),
        Err(Error::Capacity(4))
    );
    assert_eq!(out, [0xa5; 16]);
    let original = first(PY312_ADAPTIVE, &bytes, 0);
    assert_eq!(original.bytes, &bytes);
    assert_eq!(
        decode(PY312, &bytes, 0, State::default(), true),
        Err(Error::Unsupported)
    );
    for field in 0..6 {
        let mut edited = original;
        match field {
            0 => edited.code = 7,
            1 => edited.operands[0] = Imm(2),
            2 => edited.modifiers = 1,
            3 => edited.opcode_offset = usize::MAX,
            4 => edited.advance = u64::MAX,
            _ => edited.bytes = &[122, 1, 237, 255, 9, 0],
        }
        assert_eq!(deoptimize(&edited), Err(Error::Context));
    }
    assert_eq!(deoptimize(&first(PY312, &[9, 0], 0)), Err(Error::Profile));
}

#[test]
#[cfg(feature = "asm")]
fn assembly_requires_a_baseline() {
    for profile in [PY311_ADAPTIVE, PY312_ADAPTIVE] {
        assert_eq!(
            assemble_for(profile, 122, Argument::Oparg(1)),
            Err(Error::Context)
        );
        assert_eq!(
            assemble_for(profile, 7, Argument::Oparg(1)),
            Err(Error::Context)
        );
        assert_eq!(
            load_attr(profile, 1, true, Receiver::Object),
            Err(Error::Context)
        );
        assert_eq!(compare(profile, Comparison::Equal), Err(Error::Context));
    }
}

#[test]
#[cfg(feature = "format")]
fn render_uses_physical_name_and_family_operands() {
    for (profile, bytes, expected) in [
        (
            PY311_ADAPTIVE,
            &[55, 3, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5][..],
            "LOAD_GLOBAL_MODULE NULL + #1",
        ),
        (
            PY312_ADAPTIVE,
            &[67, 7, 0, 1],
            "LOAD_SUPER_ATTR_METHOD NULL|self + #1 (super, 2 args)",
        ),
        (
            PY312_ADAPTIVE,
            &[58, 40, 0xff, 0x81],
            "COMPARE_OP_INT 2 (==), mask 0x8",
        ),
        (PY312_ADAPTIVE, &[64, 1, 237, 0], "FOR_ITER_RANGE 0x6"),
    ] {
        let i = first(profile, bytes, 0);
        let mut text = String::new();
        format(&i, varcha_core::Syntax::Default, &mut text).unwrap();
        assert_eq!(text, expected);
    }
}
