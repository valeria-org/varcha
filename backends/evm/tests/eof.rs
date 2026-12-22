use varcha_core::Error;
use varcha_evm::eof::{
    EofError, KIND_CODE, KIND_CONTAINER, KIND_DATA, KIND_TYPE, MAGIC, NON_RETURNING_FUNCTION,
    OP_CALLF, OP_JUMPF, OP_RETF, OP_RJUMP, OP_RJUMPI, OP_RJUMPV, TERMINATOR, VERSION, parse_eof,
    scratch_len, validate_eof,
};

fn build_eof(
    types: &[(u8, u8, u16)],
    codes: &[&[u8]],
    containers: &[&[u8]],
    data: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&MAGIC);
    out.push(VERSION);
    out.push(KIND_TYPE);
    out.extend_from_slice(&((types.len() * 4) as u16).to_be_bytes());
    out.push(KIND_CODE);
    out.extend_from_slice(&(codes.len() as u16).to_be_bytes());
    for c in codes {
        out.extend_from_slice(&(c.len() as u16).to_be_bytes());
    }
    if !containers.is_empty() {
        out.push(KIND_CONTAINER);
        out.extend_from_slice(&(containers.len() as u16).to_be_bytes());
        for sub in containers {
            out.extend_from_slice(&(sub.len() as u16).to_be_bytes());
        }
    }
    out.push(KIND_DATA);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.push(TERMINATOR);
    for &(i, o, m) in types {
        out.push(i);
        out.push(o);
        out.extend_from_slice(&m.to_be_bytes());
    }
    for c in codes {
        out.extend_from_slice(c);
    }
    for sub in containers {
        out.extend_from_slice(sub);
    }
    out.extend_from_slice(data);
    out
}

#[test]
fn valid_minimal_and_multi_section_containers() {
    let minimal = build_eof(&[(0, NON_RETURNING_FUNCTION, 0)], &[&[0x00]], &[], b"hi");
    let c = parse_eof(&minimal).unwrap();
    assert_eq!(c.code_count(), 1);
    assert_eq!(c.container_count(), 0);
    assert_eq!(c.code_section(0), Some(&[0x00][..]));
    assert_eq!(c.data_section(), b"hi");
    assert!(c.code_section(1).is_none());
    assert!(c.container_section(0).is_none());
    let mut scratch = vec![0u16; scratch_len(&c)];
    assert_eq!(validate_eof(&c, &mut scratch), Ok(()));

    // Scratch too small check.
    assert_eq!(validate_eof(&c, &mut []), Err(EofError::ScratchTooSmall(2)));
    assert_eq!(Error::from(EofError::ScratchTooSmall(2)), Error::Scratch(2));

    // Multi-section container with RJUMP, RJUMPI, RJUMPV, CALLF, RETF, JUMPF, JUMPDEST(NOOP),
    // and an embedded valid subcontainer.
    let sub = minimal.clone();
    // sec0: PUSH1 1, CALLF 1 (max_stack=2), RJUMPI +3 (to JUMPF 2), STOP, JUMPF 2
    // Wait: let's make exact stack heights:
    // sec0 (0 -> 0x80, max_stack=2):
    //   0: PUSH1 1 (h=1)
    //   2: CALLF 1 (h=1 -> peak=2, exit h=1)
    //   5: RJUMPI +1 (to 9, h=0; fallthrough 8, h=0)
    //   8: STOP
    //   9: JUMPF 2 (h=0 -> peak=0)
    let sec0 = [
        0x60, 0x01, // 0..2
        OP_CALLF, 0x00, 0x01, // 2..5
        OP_RJUMPI, 0x00, 0x01, // 5..8 -> next=8, target=9
        0x00, // 8: STOP
        OP_JUMPF, 0x00, 0x02, // 9..12
    ];
    // sec1 (1 -> 1, max_stack=2):
    //   0: PUSH1 2 (h=2)
    //   2: ADD (h=1)
    //   3: JUMPDEST/NOOP (h=1)
    //   4: RJUMP +0 (to 7, h=1)
    //   7: RETF
    let sec1 = [0x60, 0x02, 0x01, 0x5b, OP_RJUMP, 0x00, 0x00, OP_RETF];
    // sec2 (0 -> 0x80, max_stack=1):
    //   0: PUSH0 (h=1)
    //   1: RJUMPV max_index=1 (count=2) rel0=0 (to 7) rel1=1 (to 8) -> len 6 (next=7, h=0)
    //   7: STOP
    //   8: INVALID
    let sec2 = [0x5f, OP_RJUMPV, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0xfe];

    let full = build_eof(
        &[
            (0, NON_RETURNING_FUNCTION, 2),
            (1, 1, 2),
            (0, NON_RETURNING_FUNCTION, 1),
        ],
        &[&sec0, &sec1, &sec2],
        &[&sub],
        b"data",
    );
    let parsed = parse_eof(&full).unwrap();
    assert_eq!(parsed.code_count(), 3);
    assert_eq!(parsed.container_count(), 1);
    assert_eq!(parsed.container_section(0), Some(sub.as_slice()));
    assert_eq!(parsed.data_section(), b"data");
    let mut scratch = vec![0u16; scratch_len(&parsed)];
    assert_eq!(validate_eof(&parsed, &mut scratch), Ok(()));
    let sub_parsed = parse_eof(parsed.container_section(0).unwrap()).unwrap();
    assert_eq!(validate_eof(&sub_parsed, &mut scratch), Ok(()));
}

#[test]
fn malformed_headers_and_sections() {
    assert_eq!(parse_eof(&[0xef, 0x00]), Err(EofError::Truncated));
    assert_eq!(parse_eof(&[0x00, 0x00, 0x01]), Err(EofError::BadMagic));
    assert_eq!(parse_eof(&[0xef, 0x00, 0x02]), Err(EofError::BadVersion(2)));
    assert_eq!(Error::from(EofError::BadVersion(2)), Error::Unsupported);

    // Wrong section order (code before type).
    assert_eq!(
        parse_eof(&[0xef, 0x00, 0x01, KIND_CODE, 0, 1]),
        Err(EofError::BadSectionOrder)
    );
    // Bad types size (not multiple of 4).
    assert_eq!(
        parse_eof(&[0xef, 0x00, 0x01, KIND_TYPE, 0, 3]),
        Err(EofError::BadTypesSize)
    );
    // Mismatched code count.
    assert_eq!(
        parse_eof(&[0xef, 0x00, 0x01, KIND_TYPE, 0, 4, KIND_CODE, 0, 2]),
        Err(EofError::BadCodeCount)
    );
    // Zero code size.
    assert_eq!(
        parse_eof(&[0xef, 0x00, 0x01, KIND_TYPE, 0, 4, KIND_CODE, 0, 1, 0, 0]),
        Err(EofError::ZeroCodeSize)
    );
    // Zero container count.
    assert_eq!(
        parse_eof(&[
            0xef,
            0x00,
            0x01,
            KIND_TYPE,
            0,
            4,
            KIND_CODE,
            0,
            1,
            0,
            1,
            KIND_CONTAINER,
            0,
            0
        ]),
        Err(EofError::BadContainerCount)
    );
    // Zero container size.
    assert_eq!(
        parse_eof(&[
            0xef,
            0x00,
            0x01,
            KIND_TYPE,
            0,
            4,
            KIND_CODE,
            0,
            1,
            0,
            1,
            KIND_CONTAINER,
            0,
            1,
            0,
            0
        ]),
        Err(EofError::ZeroContainerSize)
    );
    // Missing terminator.
    assert_eq!(
        parse_eof(&[
            0xef, 0x00, 0x01, KIND_TYPE, 0, 4, KIND_CODE, 0, 1, 0, 1, KIND_DATA, 0, 0, 0xff
        ]),
        Err(EofError::BadSectionOrder)
    );

    let mut valid = build_eof(&[(0, NON_RETURNING_FUNCTION, 0)], &[&[0x00]], &[], b"ab");
    // Truncated body.
    assert_eq!(
        parse_eof(&valid[..valid.len() - 1]),
        Err(EofError::Truncated)
    );
    // Trailing bytes.
    valid.push(0x99);
    assert_eq!(parse_eof(&valid), Err(EofError::TrailingBytes));
}

#[test]
fn validation_rejects_bad_opcodes_jumps_calls_and_stacks() {
    let mut scratch = [0u16; 64];
    let check = |types: &[(u8, u8, u16)], codes: &[&[u8]], scratch: &mut [u16]| {
        let bytes = build_eof(types, codes, &[], &[]);
        let c = parse_eof(&bytes).unwrap();
        validate_eof(&c, scratch)
    };

    // Banned legacy opcode (JUMP 0x56).
    assert_eq!(
        check(&[(0, NON_RETURNING_FUNCTION, 0)], &[&[0x56]], &mut scratch),
        Err(EofError::InvalidOpcode(0x56))
    );
    // Truncated PUSH1 immediate.
    assert_eq!(
        check(&[(0, NON_RETURNING_FUNCTION, 0)], &[&[0x60]], &mut scratch),
        Err(EofError::TruncatedImmediate(0))
    );
    // Missing terminator (falls off end).
    assert_eq!(
        check(&[(0, NON_RETURNING_FUNCTION, 1)], &[&[0x5f]], &mut scratch),
        Err(EofError::MissingTerminator(0))
    );
    // Bad section 0 type.
    assert_eq!(
        check(&[(0, 0, 0)], &[&[OP_RETF]], &mut scratch),
        Err(EofError::BadFirstSectionType)
    );
    // Bad RJUMP landing inside PUSH1 immediate.
    assert_eq!(
        check(
            &[(0, NON_RETURNING_FUNCTION, 1)],
            &[&[OP_RJUMP, 0x00, 0x01, 0x60, 0x00, 0x00]],
            &mut scratch
        ),
        Err(EofError::BadRelativeJump(0))
    );
    // Bad RJUMPV out of bounds.
    assert_eq!(
        check(
            &[(0, NON_RETURNING_FUNCTION, 1)],
            &[&[0x5f, OP_RJUMPV, 0x00, 0x00, 0x10, 0x00]],
            &mut scratch
        ),
        Err(EofError::BadRelativeJump(1))
    );
    // CALLF targeting non-returning section 0.
    assert_eq!(
        check(
            &[(0, NON_RETURNING_FUNCTION, 0)],
            &[&[OP_CALLF, 0x00, 0x00, 0x00]],
            &mut scratch
        ),
        Err(EofError::BadCallfTarget(0))
    );
    // RETF inside non-returning section.
    assert_eq!(
        check(
            &[(0, NON_RETURNING_FUNCTION, 0)],
            &[&[OP_RETF]],
            &mut scratch
        ),
        Err(EofError::InvalidReturn(0))
    );
    // JUMPF from non-returning to returning section.
    assert_eq!(
        check(
            &[(0, NON_RETURNING_FUNCTION, 0), (0, 0, 0)],
            &[&[OP_JUMPF, 0x00, 0x01], &[OP_RETF]],
            &mut scratch
        ),
        Err(EofError::BadJumpfTarget(0))
    );
    // Stack height mismatch at RETF.
    assert_eq!(
        check(
            &[(0, NON_RETURNING_FUNCTION, 1), (0, 1, 0)],
            &[&[OP_CALLF, 0x00, 0x01, 0x00], &[OP_RETF]],
            &mut scratch
        ),
        Err(EofError::StackHeightMismatch(0))
    );
    // Stack underflow on ADD.
    assert_eq!(
        check(
            &[(0, NON_RETURNING_FUNCTION, 1)],
            &[&[0x5f, 0x01, 0x00]],
            &mut scratch
        ),
        Err(EofError::StackUnderflow(1))
    );
    // Declared max_stack_height mismatch.
    assert_eq!(
        check(
            &[(0, NON_RETURNING_FUNCTION, 2)],
            &[&[0x5f, 0x00]],
            &mut scratch
        ),
        Err(EofError::MaxStackHeightMismatch(0))
    );
    // Unreachable instruction after STOP.
    assert_eq!(
        check(
            &[(0, NON_RETURNING_FUNCTION, 0)],
            &[&[0x00, 0x00]],
            &mut scratch
        ),
        Err(EofError::UnreachableCode(1))
    );
    // Stack height mismatch at join point.
    assert_eq!(
        check(
            &[(0, NON_RETURNING_FUNCTION, 2)],
            &[&[
                0x5f, // 0: PUSH0 (h=1)
                OP_RJUMPI, 0x00, 0x01, // 1..4: target=5 (h=0), fallthrough=4 (h=0)
                0x5f, // 4: PUSH0 (h=1)
                0x00, // 5: STOP reached with h=0 and h=1
            ]],
            &mut scratch
        ),
        Err(EofError::StackHeightMismatch(5))
    );
}
