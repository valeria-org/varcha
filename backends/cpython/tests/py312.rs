use varcha_core::{
    Error, Flow,
    Operand::{Imm, Index, Target},
    State,
};
use varcha_cpython::{metadata::validate_code_object, *};

fn decode312(data: &[u8]) -> varcha_core::Instruction<'_> {
    decode(PY312, data, 0, State::default(), true).unwrap().0
}

#[test]
fn baseline_catalogue_and_grouping() {
    let mut names = 0;
    let mut logical = 0;
    for code in 0u8..=255 {
        let mut words = [0; 28];
        words[0] = code;
        let result = decode(PY312, &words, 0x1000, State::default(), true);
        let Some(symbol) = name_for(PY312, code) else {
            assert_eq!(result, Err(Error::Unsupported), "byte {code}");
            assert_eq!(word_for(PY312, &words, true), Err(Error::Unsupported));
            assert_eq!(stack_io_for(PY312, code, 0, Some(false)), None);
            continue;
        };
        names += 1;
        assert_eq!(word_for(PY312, &words, true).unwrap().name, symbol);
        if matches!(code, 0 | 17 | 144) {
            assert_eq!(result, Err(Error::Invalid));
            continue;
        }
        let (i, _) = result.unwrap();
        logical += 1;
        assert_eq!(i.profile, PY312);
        assert_eq!(i.mnemonic, symbol);
        assert_eq!(i.code, code as u32);
        assert_eq!(i.advance as usize, i.bytes.len());
        assert_eq!(i.bytes.len(), 2 + 2 * cache_words_for(PY312, code));
        for n in 0..i.bytes.len() {
            let prefix = &words[..n];
            let next = if n < 2 { 2 } else { i.bytes.len() };
            assert_eq!(
                decode(PY312, prefix, 0, State::default(), false),
                Err(Error::NeedMore(next - n))
            );
            assert_eq!(
                decode(PY312, prefix, 0, State::default(), true),
                Err(Error::Truncated)
            );
        }
        for n in 2..i.bytes.len() {
            let mut bad = words;
            bad[n] = 1;
            assert_eq!(
                decode(PY312, &bad, 0, State::default(), true),
                Err(Error::Unsupported)
            );
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0x55; 28];
            assert_eq!(
                encode(&i, i.ip, &mut out[..i.bytes.len() - 1]),
                Err(Error::Capacity(i.bytes.len()))
            );
            assert_eq!(out, [0x55; 28]);
            let n = encode(&i, i.ip, &mut out).unwrap();
            assert_eq!(&out[..n], i.bytes);
        }
        #[cfg(feature = "asm")]
        {
            let arg = match i.operands[0] {
                Target(t) => Argument::Target(t),
                _ if code >= 90 => Argument::Oparg(0),
                _ => Argument::None,
            };
            let j = assemble_for(PY312, code, arg).unwrap();
            assert!(j.bytes.is_empty());
            assert_eq!(j.operands, i.operands);
            assert_eq!(j.effects, i.effects);
            assert_eq!(j.advance, i.advance);
        }
    }
    assert_eq!((names, logical), (111, 108));
    assert_eq!(
        word_for(PY312.with_options(2), &[], false),
        Err(Error::Profile)
    );
    assert_eq!(name_for(PY312, 237), None);
    assert_eq!(
        decode(PY312, &[144, 1, 87, 1], 0, State::default(), true),
        Err(Error::Invalid)
    );
    assert_eq!(
        decode(
            PY312,
            &[144, 128, 144, 0, 144, 0, 121, 0],
            0,
            State::default(),
            true
        ),
        Err(Error::Range)
    );
}

#[test]
fn reused_slots_and_cached_control_edges() {
    for (code, old, new, flow) in [
        (87, "ASYNC_GEN_WRAP", "LOAD_LOCALS", Flow::Next),
        (
            114,
            "POP_JUMP_FORWARD_IF_FALSE",
            "POP_JUMP_IF_FALSE",
            Flow::Conditional,
        ),
        (
            173,
            "POP_JUMP_BACKWARD_IF_NOT_NONE",
            "CALL_INTRINSIC_1",
            Flow::Call,
        ),
        (
            174,
            "POP_JUMP_BACKWARD_IF_NONE",
            "CALL_INTRINSIC_2",
            Flow::Call,
        ),
        (
            175,
            "POP_JUMP_BACKWARD_IF_FALSE",
            "LOAD_FROM_DICT_OR_GLOBALS",
            Flow::Next,
        ),
        (
            176,
            "POP_JUMP_BACKWARD_IF_TRUE",
            "LOAD_FROM_DICT_OR_DEREF",
            Flow::Next,
        ),
    ] {
        let raw = [code, 1];
        assert_eq!(name(code), Some(old));
        let i = decode312(&raw);
        assert_eq!((i.mnemonic, i.flow), (new, flow));
        if code >= 175 {
            assert_eq!(i.operands(), &[Index(1)]);
        }
    }
    for (code, io) in [(93, (0, 1)), (123, (1, 1))] {
        let bytes = [code, 1, 0, 0, 9, 0, 4, 0];
        let i = decode312(&bytes);
        assert_eq!(i.operands[0], Target(6));
        let j = decode(DEFAULT, &bytes, 0, State::default(), true)
            .unwrap()
            .0;
        assert_eq!(j.operands[0], Target(4));
        for edge in [None, Some(false), Some(true)] {
            assert_eq!(stack_io_for(PY312, code, 1, edge), Some(io));
        }
        assert_eq!(stack_io(code, 1, None), None);
    }
    for (code, arg, io) in [
        (4, 0, (2, 0)),
        (5, 0, (2, 1)),
        (26, 0, (3, 1)),
        (27, 0, (4, 0)),
        (55, 0, (3, 2)),
        (106, 0, (1, 1)),
        (106, 1, (1, 2)),
        (121, 1, (0, 0)),
        (141, 2, (3, 1)),
        (141, 3, (3, 2)),
        (171, 13, (15, 1)),
        (173, 2, (1, 1)),
        (174, 1, (2, 1)),
        (175, 3, (1, 1)),
    ] {
        assert_eq!(stack_io_for(PY312, code, arg, None), Some(io));
    }
    assert_eq!(stack_io_for(PY312, 171, 65534, None), None);
    assert_eq!(stack_io_for(PY312, 171, u32::MAX, None), None);
    assert_eq!(decode312(&[121, 1]).flow, Flow::Return);
    assert_eq!(decode312(&[150, 9]).operands(), &[Imm(9)]);
}

#[cfg(feature = "asm")]
#[test]
fn cached_jump_origins_width_boundaries_and_edits() {
    for code in [93, 123] {
        for (target, width) in [
            (4, 4),
            (514, 4),
            (516, 6),
            (518, 6),
            (131076, 6),
            (131078, 8),
        ] {
            let i = assemble_for(PY312, code, Argument::Target(target)).unwrap();
            assert_eq!(encode(&i, 0, &mut []), Err(Error::Capacity(width)));
            let mut out = [0xff; 10];
            assert_eq!(encode(&i, 0, &mut out), Ok(width));
            let j = decode312(&out[..width]);
            assert_eq!(j.operands[0], Target(target));
            assert_eq!(j.opcode_offset, width - 4);
            assert_eq!(&out[width - 2..width], &[0, 0]);
        }
        for n in 0..=3 {
            let mut i = assemble_for(PY312, code, Argument::Target(0x1004 + 2 * n)).unwrap();
            i.modifiers = n;
            let mut out = [0xff; 10];
            let size = encode(&i, 0x1000, &mut out).unwrap();
            assert_eq!(size, 4 + 2 * n as usize);
            assert_eq!(&out[size - 4..size], &[code, 0, 0, 0]);
            assert_eq!(encode(&i, 0x1002, &mut []), Err(Error::Range));
            i.operands[0] = Target(3);
            assert_eq!(encode(&i, 0, &mut []), Err(Error::Alignment));
            i.modifiers = u64::MAX;
            assert_eq!(encode(&i, 0, &mut []), Err(Error::Range));
        }
        let bound = 2 * i32::MAX as u64 + 10;
        let mut i = assemble_for(PY312, code, Argument::Target(bound)).unwrap();
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Capacity(10)));
        i.operands[0] = Target(bound + 2);
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Range));
    }
}

#[cfg(feature = "asm")]
#[test]
fn packed_lookup_flags_and_comparison_masks() {
    use Comparison::*;
    use Receiver::*;
    for (ordinal, (predicate, raw)) in [
        (Less, 2),
        (LessEqual, 26),
        (Equal, 40),
        (NotEqual, 55),
        (Greater, 68),
        (GreaterEqual, 92),
    ]
    .into_iter()
    .enumerate()
    {
        let old = compare(PY311, predicate).unwrap();
        assert_eq!(old.operands(), &[Imm(ordinal as u64)]);
        let i = compare(PY312, predicate).unwrap();
        assert_eq!(
            i.operands(),
            &[Imm(ordinal as u64), Imm(u64::from(raw & 15))]
        );
        let mut out = [0; 4];
        encode(&i, 0, &mut out).unwrap();
        assert_eq!(out, [107, raw, 0, 0]);
        let mut j = decode312(&out);
        j.operands[1] = Imm(16);
        assert_eq!(encode(&j, 0, &mut []), Err(Error::Operand));
        j.operands[1] = Imm(0);
        j.operands[0] = Imm(u64::MAX);
        assert_eq!(encode(&j, 0, &mut []), Err(Error::Range));
    }
    for method in [false, true] {
        let old = load_attr(PY311, 5, method, Object).unwrap();
        assert_eq!(
            old.mnemonic,
            if method { "LOAD_METHOD" } else { "LOAD_ATTR" }
        );
        assert_eq!(old.operands(), &[Index(5)]);
        for (receiver, bits) in [(Object, 0), (ImplicitSuper, 0), (ExplicitSuper, 2)] {
            let i = load_attr(PY312, 63, method, receiver).unwrap();
            let mut out = [0xcc; 28];
            let len = encode(&i, 0, &mut out).unwrap();
            let super_attr = receiver != Object;
            assert_eq!(
                out[1],
                (if super_attr { 252 } else { 126 }) | bits | method as u8
            );
            assert_eq!(len, if super_attr { 4 } else { 20 });
            let mut moved = decode312(&out[..len]);
            moved.operands[0] = Index(256);
            moved.operands[1] = Imm(u64::from(!method));
            let mut buf = [0; 28];
            assert_eq!(encode(&moved, 0, &mut buf), Ok(len + 2));
            assert_eq!(decode312(&buf).operands, moved.operands);
            moved.operands[1] = Imm(2);
            assert_eq!(encode(&moved, 0, &mut []), Err(Error::Operand));
        }
    }
    assert_eq!(
        load_attr(PY311, 1, true, ImplicitSuper),
        Err(Error::Unsupported)
    );
    assert_eq!(
        load_attr(PY312, 1 << 29, true, ExplicitSuper),
        Err(Error::Range)
    );
}

#[cfg(feature = "format")]
#[test]
fn packed_display_keeps_both_super_flags() {
    for (bytes, expected) in [
        (
            &[141, 5, 0, 0][..],
            "LOAD_SUPER_ATTR NULL|self + #1 (super, 0 args)",
        ),
        (&[141, 14, 0, 0], "LOAD_SUPER_ATTR #3 (super, 2 args)"),
        (
            &[106, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            "LOAD_ATTR NULL|self + #1",
        ),
        (&[107, 40, 0, 0], "COMPARE_OP 2 (==), mask 0x8"),
        (
            &[173, 3],
            "CALL_INTRINSIC_1 3 (INTRINSIC_STOPITERATION_ERROR)",
        ),
        (
            &[174, 1],
            "CALL_INTRINSIC_2 1 (INTRINSIC_PREP_RERAISE_STAR)",
        ),
        (&[93, 7, 0, 0], "FOR_ITER 0x12"),
    ] {
        let mut output = String::new();
        format(&decode312(bytes), varcha_core::Syntax::Default, &mut output).unwrap();
        assert_eq!(output, expected);
    }
}

#[test]
fn validate_branches_handlers_and_partial_source_runs() {
    // JUMP_FORWARD to the prefixed RETURN_CONST. A location can end inside
    // LOAD_ATTR's nine cache words, while a protected range may not.
    let mut code = [0; 26];
    code[0..4].copy_from_slice(&[110, 10, 106, 1]);
    code[22..].copy_from_slice(&[144, 1, 121, 3]);
    let line = [0xff, 0xfc];
    let eh = [0x81, 10, 11, 0];
    let mut bits = [255; 4];
    assert_eq!(
        validate_code_object(PY312, &code, Some(&eh), Some(&line), 1, &mut bits[..3]),
        Err(Error::Scratch(4))
    );
    assert_eq!(
        validate_code_object(PY312, &code, Some(&eh), Some(&line), 1, &mut bits),
        Ok(3)
    );
    for malformed in [[0x81, 1, 11, 0], [0x82, 9, 11, 0], [0x81, 10, 12, 0]] {
        assert_eq!(
            validate_code_object(PY312, &code, Some(&malformed), Some(&line), 1, &mut bits),
            Err(Error::Invalid)
        );
    }
    assert_eq!(
        validate_code_object(PY312, &code, None, Some(&line), 1, &mut bits),
        Err(Error::Context)
    );
    assert_eq!(
        validate_code_object(PY312, &code, Some(&eh), Some(&line[..1]), 1, &mut bits),
        Err(Error::Truncated)
    );
    for (delta, err) in [
        (1, Error::Invalid),
        (11, Error::Invalid),
        (12, Error::Range),
    ] {
        code[1] = delta;
        assert_eq!(
            validate_code_object(PY312, &code, Some(&eh), Some(&line), 1, &mut bits),
            Err(err)
        );
    }
    assert_eq!(
        validate_code_object(PY311, &[110, 0, 83, 0], Some(&[]), Some(&[]), 1, &mut bits),
        Ok(2)
    );
}
