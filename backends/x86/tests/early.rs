//! Fixed 8086/8088 opcode aliases from the sources in EARLY.md.
//! All checks operate on data. No test executes an instruction stream.
use varcha_core::{Effects, Error, Flow, Instruction, Operand, Profile, Summary, Target};
use varcha_x86::{Register as R, *};

const NORMAL: Profile = Profile::new(Target::X86, 16);
const EARLY: Profile = NORMAL.with_extensions_2(EARLY_16);

fn one(p: Profile, bytes: &[u8]) -> Instruction<'_> {
    let (i, _) = decode_fields(p, bytes, 0, true).unwrap();
    assert!(i.available, "{i:?}");
    assert_eq!(i.bytes, bytes);
    assert_eq!(
        decode_summary(p, bytes, 0, 5, true),
        Ok(Summary::from_instruction(&i, 5))
    );
    i
}

#[cfg(feature = "encode")]
fn check_output(i: &Instruction<'_>, expected: &[u8]) {
    let mut out = [0xcc; 15];
    assert_eq!(
        encode(i, i.ip, &mut []),
        Err(Error::Capacity(expected.len()))
    );
    let (n, fields) = encode_fields(i, i.ip, &mut out).unwrap();
    assert_eq!(&out[..n], expected);
    let (j, actual) = decode_fields(i.profile, expected, i.ip, true).unwrap();
    assert_eq!(fields, actual);
    assert_eq!((j.code, j.effects, j.flow), (i.code, i.effects, i.flow));
    assert_eq!(j.operands(), i.operands());
    assert_eq!(j.modifiers, i.modifiers);
}

#[test]
fn original_lock_prefix_and_alias_cover_registers_and_non_rmw_operations() {
    for strict in [0, STRICT_ENCODING] {
        let p = EARLY.with_options(strict);
        for prefix in [0xf0, 0xf1] {
            for op in [
                &[0x90][..],
                &[0x91],
                &[0x40],
                &[0x01, 0xc0],
                &[0x3b, 0x04],
                &[0x8c, 0xec],
                &[0x8b, 0x07],
                &[0x89, 0x03],
                &[0xa4],
                &[0xf4],
                &[0x0f],
                &[0xc0, 2, 0],
                &[0x64, 0xfd],
                &[0xb0, 0xf1],
            ] {
                let mut raw = [prefix; 4];
                raw[1..=op.len()].copy_from_slice(op);
                let bytes = &raw[..=op.len()];
                let i = one(p, bytes);
                let ordinary = one(p, op);
                assert_eq!(
                    (i.code, i.effects, i.flow),
                    (ordinary.code, ordinary.effects, ordinary.flow)
                );
                assert_eq!(i.modifiers, ordinary.modifiers | LOCK);
                let fields = decode_fields(p, bytes, 0, true).unwrap().1;
                assert_eq!(fields.prefixes, Span { offset: 0, len: 1 });
                assert_eq!(fields.opcode.offset, 1);
                let d = diagnostics(&i, None).unwrap();
                assert_eq!((d.lock, d.hle, d.fault), (LockUse::Allowed, None, None));
                #[cfg(feature = "encode")]
                {
                    let mut buf = [0; 15];
                    let n = encode(&i, 0, &mut buf).unwrap();
                    assert_eq!(buf[0], 0xf0);
                    check_output(&i, &buf[..n]);
                }
            }
        }
        let raw = [0xf1, 0xf0, 0xf1, 0x90];
        assert_eq!(decode_fields(p, &raw, 0, true).unwrap().1.prefixes.len, 3);
        for cut in 1..4 {
            assert_eq!(
                decode_fields(p, &raw[..cut], 0, false),
                Err(Error::NeedMore(1))
            );
            assert_eq!(
                decode_fields(p, &raw[..cut], 0, true),
                Err(Error::Truncated)
            );
        }
        #[cfg(feature = "encode")]
        check_output(&one(p, &raw), &[0xf0, 0x90]);
    }
    assert_eq!(one(NORMAL, &[0xf1]).mnemonic, "int1");
    let i = decode_fields(NORMAL, &[0xf0, 0x90], 0, true).unwrap().0;
    assert!(!i.available);
    assert_eq!(diagnostics(&i, None).unwrap().lock, LockUse::Forbidden);
    assert_eq!(
        diagnostics(&i, None).unwrap().fault,
        Some(Exception::InvalidOpcode)
    );
}

#[test]
fn early_lock_does_not_authorize_later_encodings_or_hle() {
    let p = NORMAL
        .with_extensions_2(EARLY_LOCK)
        .with_extensions(RTM | HLE);
    for bytes in [
        &[0xf1, 0x0f, 0x0d, 0x08][..],
        &[0xf1, 0x60],
        &[0xf0, 0xc6, 0xf8, 1],
        &[0xf0, 0xc5, 0xf9, 0x60, 0xc0],
    ] {
        let i = decode_fields(p, bytes, 0, true).unwrap().0;
        assert_eq!(i.bytes, bytes);
        assert_eq!(diagnostics(&i, None).unwrap().lock, LockUse::Forbidden);
        assert_eq!(
            decode_fields(p.with_options(STRICT_ENCODING), bytes, 0, true),
            Err(Error::Invalid)
        );
    }
    let raw = [0xf2, 0xf0, 0x01, 0x07];
    assert_eq!(hle(&one(p, &raw)), None);
    assert_eq!(hle(&one(NORMAL, &raw)), Some(Hle::Xacquire));
}

#[test]
fn modern_reserved_selectors_keep_the_legacy_shape_by_default() {
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode);
        let mut count = 0;
        for op in [0xc6, 0xc7, 0xff] {
            for mr in 0u8..=255 {
                let group = (mr >> 3) & 7;
                if if op == 0xff {
                    group != 7
                } else {
                    group == 0 || mr == 0xf8
                } {
                    continue;
                }
                let raw = [op, mr, 0x95, 0x20, 0xff, 0xff, 0xff, 0x80, 0x67, 0x34, 0x12];
                let mut base = raw;
                base[1] &= if op == 0xff { !8 } else { !0x38 };
                let (shape, fields) = decode_fields(p, &base, 0x4090, true).unwrap();
                // FF/6 and C6/C7 /0 supply the comparison boundary, fields and operands.
                let end = shape.bytes.len();
                let (i, actual) = decode_fields(p, &raw, 0x4090, true).unwrap();
                assert_eq!(i.bytes, &raw[..end]);
                assert_eq!(
                    (i.code, i.operands(), i.effects, i.flow, actual),
                    (
                        shape.code,
                        shape.operands(),
                        shape.effects,
                        shape.flow,
                        fields
                    )
                );
                assert_eq!(i.modifiers, shape.modifiers | INVALID_ENCODING);
                assert!(!i.available);
                let d = diagnostics(&i, None).unwrap();
                assert!(d.invalid_operand);
                assert_eq!(d.fault, Some(Exception::InvalidOpcode));
                assert_eq!(
                    decode_summary(p, &raw, 0x4090, 12, true),
                    Ok(Summary::from_instruction(&i, 12))
                );
                for cut in 0..end {
                    assert!(matches!(
                        decode_fields(p, &raw[..cut], 0, true),
                        Err(Error::Truncated)
                    ));
                    assert!(matches!(
                        decode_fields(p, &raw[..cut], 0, false),
                        Err(Error::NeedMore(_))
                    ));
                }
                assert_eq!(
                    decode_fields(p.with_options(STRICT_ENCODING), &raw, 0, true),
                    Err(Error::Invalid)
                );
                #[cfg(feature = "encode")]
                {
                    let mut out = [0xcc; 15];
                    assert_eq!(encode(&i, 0, &mut out), Err(Error::Profile));
                    assert_eq!(out, [0xcc; 15]);
                    let mut edited = i;
                    edited.available = true;
                    assert!(encode(&edited, 0, &mut out).is_err());
                    assert_eq!(out, [0xcc; 15]);
                }
                count += 1;
            }
        }
        assert_eq!(count, 478);
    }
}

#[test]
fn duplicate_push_group_preserves_address_fields() {
    for mode in 0..4 {
        for rm in 0..8 {
            let mr = mode << 6 | 7 << 3 | rm;
            let size = match (mode, rm) {
                (0, 6) | (2, _) => 4,
                (1, _) => 3,
                _ => 2,
            };
            let raw = [0xff, mr, 0x34, 0x12];
            let normal = [0xff, mr & !8, 0x34, 0x12];
            let ordinary = one(NORMAL, &normal[..size]);
            let reserved = decode_fields(NORMAL, &raw[..size], 0, true).unwrap().0;
            assert_eq!(reserved.code, ordinary.code);
            assert!(!reserved.available);
            assert_eq!(reserved.modifiers, INVALID_ENCODING);
            for strict in [0, STRICT_ENCODING] {
                let p = EARLY.with_options(strict);
                let i = one(p, &raw[..size]);
                assert_eq!((i.mnemonic, width(&i)), ("push", 16));
                assert_eq!(
                    (i.operands(), i.code, i.effects),
                    (ordinary.operands(), ordinary.code, ordinary.effects)
                );
                assert_eq!(
                    decode_fields(p, i.bytes, 0, true).unwrap().1,
                    decode_fields(NORMAL, ordinary.bytes, 0, true).unwrap().1
                );
                #[cfg(feature = "encode")]
                check_output(&i, ordinary.bytes);
            }
        }
    }
}

#[cfg(feature = "asm")]
#[test]
fn early_lock_construction_and_int1_collision() {
    for (name, args, expected) in [
        (Mnemonic::Nop, &[][..], &[0xf0, 0x90][..]),
        (
            Mnemonic::Add,
            &[R::AX.operand(), R::CX.operand()],
            [0xf0, 0x01, 0xc8].as_slice(),
        ),
        (
            Mnemonic::Jcc(Condition::E),
            &[Operand::Target(0)],
            &[0xf0, 0x74, 0xfd],
        ),
    ] {
        let i = select(EARLY, name, args, Modifiers::LOCK).unwrap();
        check_output(&i, expected);
        assert!(select(NORMAL, name, args, Modifiers::LOCK).is_err());
    }
    assert!(select(EARLY, Mnemonic::Int1, &[], Modifiers::NONE).is_err());
    let mut i = one(NORMAL, &[0xf1]);
    i.profile = EARLY;
    let mut out = [0xcc; 15];
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Profile));
    assert_eq!(out, [0xcc; 15]);
}

#[test]
fn early_rules_are_independent_16_bit_dialects() {
    assert_eq!(DEFAULT.extensions_2, DEFAULT_EXTENSIONS_2);
    assert_eq!(DEFAULT_EXTENSIONS_2 & EARLY_16, 0);
    for bit in [
        POP_CS,
        EARLY_SEGMENT,
        EARLY_JCC,
        EARLY_RET,
        EARLY_MOV_IMM,
        EARLY_LOCK,
        EARLY_PUSH,
    ] {
        for mode in [32, 64] {
            let p = Profile::new(Target::X86, mode).with_extensions_2(bit);
            assert_eq!(decode_fields(p, &[0x90], 0, true), Err(Error::Profile));
            assert_eq!(decode_summary(p, &[0x90], 0, 0, true), Err(Error::Profile));
            #[cfg(feature = "encode")]
            assert_eq!(nop(p), Err(Error::Profile));
        }
        let p = NORMAL.with_extensions_2(bit);
        assert_eq!(
            one(p, &[0x60; 2][..1 + usize::from(bit == EARLY_JCC)]).mnemonic,
            if bit == EARLY_JCC { "jo" } else { "pusha" }
        );
        assert_eq!(
            one(p, &[0xc9]).mnemonic,
            if bit == EARLY_RET { "retf" } else { "leave" }
        );
        assert_eq!(
            one(p, &[0x8c, 0xe0]).operands[1],
            if bit == EARLY_SEGMENT { R::ES } else { R::FS }.operand()
        );
        assert_eq!(decode_fields(p, &[0x0f], 0, true).is_ok(), bit == POP_CS);
        assert_eq!(
            one(p.with_extensions(RTM), &[0xc6, 0xf8, 1]).mnemonic,
            if bit == EARLY_MOV_IMM {
                "mov"
            } else {
                "xabort"
            }
        );
    }
}

#[test]
fn pop_cs_consumes_exactly_one_opcode_without_lookahead() {
    for strict in [0, STRICT_ENCODING] {
        let normal = NORMAL.with_options(strict);
        let p = normal.with_extensions_2(POP_CS).with_extensions_hi(CYRIX);
        assert_eq!(
            decode_fields(normal, &[0x0f], 0, true),
            Err(Error::Truncated)
        );
        assert_eq!(
            decode_fields(normal, &[0x0f], 0, false),
            Err(Error::NeedMore(1))
        );
        assert_eq!(one(normal, &[0x0f, 0x0b]).mnemonic, "ud2");
        let (i, fields) = decode_fields(p, &[0x0f], 0, false).unwrap();
        assert_eq!(i.mnemonic, "pop");
        assert_eq!(i.operands(), [R::CS.operand()]);
        assert_eq!((i.flow, i.advance, width(&i)), (Flow::Next, 1, 16));
        assert_eq!(
            i.effects,
            Effects {
                writes: 1,
                ..Effects::default()
            }
        );
        assert_eq!(diagnostics(&i, None).unwrap().fault, None);
        assert_eq!(
            fields,
            Fields {
                opcode: Span { offset: 0, len: 1 },
                ..Fields::default()
            }
        );
        assert_eq!(one(p, &[0x0e]).mnemonic, "push");
        for next in 0..=255 {
            let bytes = [0x0f, next];
            let j = decode_fields(p, &bytes, 0, false).unwrap().0;
            assert_eq!(i, j);
            assert_eq!(
                decode_summary(p, &bytes, 0, 7, false),
                Ok(Summary::from_instruction(&i, 7))
            );
        }
        assert_eq!(
            decode_fields(p, &[0x66, 0x0f], 0, true),
            Err(Error::Invalid)
        );
        let prefixed = one(p, &[0x26, 0x0f]);
        assert_eq!(prefixed.opcode_offset, 1);
        assert_eq!(prefixed.code, i.code);
        #[cfg(feature = "encode")]
        {
            check_output(&i, &[0x0f]);
            check_output(&pop(p, R::CS).unwrap(), &[0x0f]);
            check_output(&segment_stack(p, R::CS, true, 16).unwrap(), &[0x0f]);
            assert!(segment_stack(p, R::CS, true, 32).is_err());
            assert!(pop(normal, R::CS).is_err());
            assert!(from_code(normal, i.code, 0, i.operands()).is_err());
            assert!(from_code(p, i.code ^ (1 << 10), 0, i.operands()).is_err());
            assert!(exact(&i, &[R::DS.operand()]).is_err());
            let mut j = i;
            j.profile = normal;
            assert!(encode(&j, 0, &mut [0; 15]).is_err());
        }
        #[cfg(feature = "asm")]
        {
            let k = select(p, Mnemonic::Pop, i.operands(), Modifiers::NONE).unwrap();
            assert_eq!(k.code, i.code);
            check_output(&k, &[0x0f]);
        }
        #[cfg(feature = "format")]
        {
            for (syntax, expected) in [
                (varcha_core::Syntax::Intel, "pop cs"),
                (varcha_core::Syntax::Gas, "popw %cs"),
            ] {
                let mut out = String::new();
                format(&i, syntax, &mut out).unwrap();
                assert_eq!(out, expected);
            }
        }
    }
}

#[test]
fn primary_decode_precedes_prefixes_and_escapes_in_a_stream() {
    // POP CS, JE -2, RET, MOV CS,AX (alias), RETF 0x200.
    let bytes = [0x0f, 0x64, 0xfe, 0xc1, 0x8e, 0xe8, 0xc8, 0, 2];
    let mut at = 0;
    for (name, len) in [("pop", 1), ("je", 2), ("ret", 1), ("mov", 2), ("retf", 3)] {
        let ip = 0x8100 + at as u64;
        let summary = decode_summary(EARLY, &bytes[at..], ip, at, false).unwrap();
        let (i, _) = decode(EARLY, &bytes[at..], ip, Default::default(), false).unwrap();
        assert_eq!(i.mnemonic, name);
        assert_eq!(summary, Summary::from_instruction(&i, at));
        assert_eq!(summary.len, len);
        at += len;
    }
    assert_eq!(at, bytes.len());
    // A profile may enable EARLY_JCC without changing normal 0F opcodes.
    let partial = NORMAL
        .with_extensions_2(EARLY_JCC)
        .with_options(ALL_FEATURES);
    let i = one(partial, &[0x0f, 0x60, 0xc0]);
    assert_eq!(i.mnemonic, "punpcklbw");
    #[cfg(feature = "encode")]
    check_output(&i, &[0x0f, 0x60, 0xc0]);
}

#[test]
fn selector_bit_two_is_ignored_and_cs_is_writable() {
    for op in [0x8c, 0x8e] {
        let pos = usize::from(op == 0x8c);
        for mr in 0..=255u8 {
            let mut raw = [op, mr, 0x35, 0x12];
            let len = match (mr >> 6, mr & 7) {
                (0, 6) | (2, _) => 4,
                (1, _) => 3,
                _ => 2,
            };
            let p = EARLY.with_options(STRICT_ENCODING);
            let i = one(p, &raw[..len]);
            let seg = [R::ES, R::CS, R::SS, R::DS][(mr >> 3 & 3) as usize];
            assert_eq!(i.operands[pos], seg.operand());
            assert_eq!(
                i.effects,
                Effects {
                    reads: 2,
                    writes: 1,
                    ..Effects::default()
                }
            );
            assert_eq!(diagnostics(&i, None).unwrap().fault, None);
            #[cfg(feature = "encode")]
            {
                let mut canonical = raw;
                canonical[1] &= !0x20;
                check_output(&i, &canonical[..len]);
                let j = from_code(p, i.code, i.modifiers, i.operands()).unwrap();
                check_output(&j, &canonical[..len]);
            }
            raw[1] &= !0x20;
            let modern = decode_fields(NORMAL, &raw[..len], 0, true).unwrap().0;
            assert_eq!(modern.available, op == 0x8c || seg != R::CS);
        }
    }
    #[cfg(feature = "asm")]
    {
        let ops = [R::CS.operand(), R::AX.operand()];
        let i = select(EARLY, Mnemonic::Mov, &ops, Modifiers::NONE).unwrap();
        check_output(&i, &[0x8e, 0xc8]);
        assert!(select(NORMAL, Mnemonic::Mov, &ops, Modifiers::NONE).is_err());
        for seg in [R::FS, R::GS] {
            assert!(mov(EARLY, seg.operand(), R::AX.operand()).is_err());
            assert!(mov(EARLY, R::AX.operand(), seg.operand()).is_err());
            assert!(exact(&i, &[seg.operand(), R::AX.operand()]).is_err());
        }
    }
}

#[test]
fn all_c6_c7_fields_are_moves_even_with_rtm_enabled() {
    let p = EARLY.with_extensions(RTM).with_options(STRICT_ENCODING);
    for op in [0xc6, 0xc7] {
        for mr in 0..=255u8 {
            let pos = match (mr >> 6, mr & 7) {
                (0, 6) | (2, _) => 4,
                (1, _) => 3,
                _ => 2,
            };
            let len = if op == 0xc6 { 1 } else { 2 };
            let mut raw = [op, mr, 0x35, 0x12, 0, 0];
            raw[pos..pos + len].copy_from_slice(&[0x97, 0xfe][..len]);
            let input = &raw[..pos + len];
            let (i, fields) = decode_fields(p, input, 0, true).unwrap();
            assert!(i.available && !is_xbegin(&i));
            assert_eq!(i.mnemonic, "mov");
            assert_eq!(i.bytes, input);
            assert_eq!(i.flow, Flow::Next);
            assert_eq!(
                i.effects,
                Effects {
                    reads: 2,
                    writes: 1,
                    ..Effects::default()
                }
            );
            assert_eq!(
                i.operands[1],
                Operand::Imm(if len == 1 { 0x97 } else { 0xfe97 })
            );
            assert_eq!(
                fields.immediate,
                Some(Span {
                    offset: pos as u8,
                    len: len as u8
                })
            );
            if mr == 0xf8 {
                assert_eq!(
                    i.operands[0],
                    if len == 1 { R::AL } else { R::AX }.operand()
                );
            }
            assert_eq!(
                decode_summary(p, input, 0, 9, true),
                Ok(Summary::from_instruction(&i, 9))
            );
            assert_eq!(
                decode_fields(p, &input[..input.len() - 1], 0, true),
                Err(Error::Truncated)
            );
            #[cfg(feature = "encode")]
            {
                let mut canonical = raw;
                canonical[1] &= !0x38;
                check_output(&i, &canonical[..input.len()]);
                let j = exact(&i, i.operands()).unwrap();
                check_output(&j, &canonical[..input.len()]);
            }
        }
    }
    #[cfg(feature = "encode")]
    {
        assert!(xbegin(p, 0x20, 16).is_err());
        for input in [&[0xc6, 0xf8, 0x12][..], &[0xc7, 0xf8, 0x12, 0x34]] {
            let mut modern = one(NORMAL.with_extensions(RTM), input);
            assert!(matches!(modern.mnemonic, "xabort" | "xbegin"));
            modern.profile = p;
            assert_eq!(encode(&modern, 0, &mut []), Err(Error::Profile));
            assert!(from_code(p, modern.code, modern.modifiers, modern.operands()).is_err());
        }
        let prefixed = one(p, &[0xf3, 0xc7, 0xf8, 0x34, 0x12]);
        check_output(&prefixed, &[0xf3, 0xc7, 0xc0, 0x34, 0x12]);
    }
}

#[test]
fn duplicate_returns_keep_width_and_immediate_boundaries() {
    for (alias, canonical, name) in [
        (0xc0, 0xc2, "ret"),
        (0xc1, 0xc3, "ret"),
        (0xc8, 0xca, "retf"),
        (0xc9, 0xcb, "retf"),
    ] {
        let raw = [alias, 0x34, 0x12];
        let normal = [canonical, 0x34, 0x12];
        let len = if alias & 1 == 0 { 3 } else { 1 };
        let (i, fields) = decode_fields(EARLY, &raw, 0, true).unwrap();
        let other = one(NORMAL, &normal[..len]);
        assert_eq!(i.bytes, &raw[..len]);
        assert_eq!(i.mnemonic, name);
        assert_eq!(i.flow, Flow::Return);
        assert_eq!(i.code, other.code);
        assert_eq!(i.operands(), other.operands());
        assert_eq!(i.effects, other.effects);
        if len == 3 {
            assert_eq!(i.operands(), [Operand::Imm(0x1234)]);
            assert_eq!(fields.immediate, Some(Span { offset: 1, len: 2 }));
            assert_eq!(
                decode_fields(EARLY, &raw[..2], 0, true),
                Err(Error::Truncated)
            );
        }
        #[cfg(feature = "encode")]
        check_output(&i, &normal[..len]);
    }
}

#[test]
fn duplicate_branches_have_short_targets_flags_and_wraparound() {
    let names = [
        "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja", "js", "jns", "jp", "jnp", "jl", "jge",
        "jle", "jg",
    ];
    let flags = [
        OF,
        OF,
        CF,
        CF,
        ZF,
        ZF,
        CF | ZF,
        CF | ZF,
        SF,
        SF,
        PF,
        PF,
        SF | OF,
        SF | OF,
        SF | OF | ZF,
        SF | OF | ZF,
    ];
    for cc in 0..16 {
        let alias = 0x60 + cc as u8;
        let canonical = 0x70 + cc as u8;
        assert_eq!(
            decode_fields(EARLY, &[alias], 0, false),
            Err(Error::NeedMore(1))
        );
        for delta in 0..=255 {
            let raw = [alias, delta];
            let normal = [canonical, delta];
            let (i, fields) = decode_fields(EARLY, &raw, 0xfffe, true).unwrap();
            assert_eq!(i.bytes, raw);
            assert_eq!(i.mnemonic, names[cc]);
            assert_eq!(i.flow, Flow::Conditional);
            assert_eq!(i.effects.read, flags[cc]);
            assert_eq!(i.operands(), [Operand::Target(delta as i8 as u16 as u64)]);
            assert_eq!(fields.opcode.offset, 0);
            assert_eq!(fields.immediate, Some(Span { offset: 1, len: 1 }));
            assert_eq!(
                decode_summary(EARLY, &raw, i.ip, 3, true),
                Ok(Summary::from_instruction(&i, 3))
            );
            assert_eq!(
                i.code,
                decode_fields(NORMAL, &normal, i.ip, true).unwrap().0.code
            );
            #[cfg(feature = "encode")]
            check_output(&i, &normal);
        }
    }
    #[cfg(feature = "encode")]
    {
        let mut i = one(EARLY, &[0x64, 0xfe]);
        assert!(!promote(&mut i));
        check_output(&i, &[0x74, 0xfe]);
        assert_eq!(encode(&i, 0x1000, &mut [0; 15]), Err(Error::Range));
        let mut j = one(EARLY, &[0xeb, 0xfe]);
        assert!(promote(&mut j));
        check_output(&j, &[0xe9, 0xfd, 0xff]);
    }
}

#[cfg(feature = "encode")]
#[test]
fn no_modern_escape_or_repurposed_prefix_can_be_emitted() {
    for raw in [
        &[0x0f, 0x0b][..],
        &[0x0f, 0xa0],
        &[0x0f, 0x84, 0, 0],
        &[0xf3, 0x0f, 0x10, 0xc0],
        &[0x60],
        &[0x61],
        &[0x62, 0x00],
        &[0x63, 0xc0],
        &[0x64, 0x8b, 0x04],
        &[0x65, 0x8b, 0x04],
        &[0x66, 0x40],
        &[0x67, 0x8b, 0x03],
        &[0x68, 0, 1],
        &[0x6a, 0],
        &[0x6c],
        &[0xc0, 0xc0, 2],
        &[0xc1, 0xe0, 3],
        &[0xc8, 0, 0, 0],
        &[0xc9],
        &[0x8e, 0xe0],
    ] {
        let mut modern = decode_fields(NORMAL, raw, 0, true).unwrap().0;
        modern.profile = EARLY;
        let mut out = [0xcc; 15];
        assert!(encode(&modern, 0, &mut out).is_err(), "{raw:02x?}");
        assert_eq!(out, [0xcc; 15]);
        assert!(
            from_code(EARLY, modern.code, modern.modifiers, modern.operands()).is_err(),
            "{raw:02x?}"
        );
    }
    // A collision byte inside a literal or vector opcode is not a primary.
    check_output(&one(EARLY, &[0xb8, 0x0f, 0xc0]), &[0xb8, 0x0f, 0xc0]);
    let vex = EARLY.with_options(ALL_FEATURES);
    check_output(
        &one(vex, &[0xc5, 0xf9, 0x60, 0xc0]),
        &[0xc5, 0xf9, 0x60, 0xc0],
    );
}
