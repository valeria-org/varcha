use varcha_core::{Error, State};
use varcha_cpython::*;

#[test]
fn logical_kinds_and_unknown_words_are_profile_specific() {
    for profile in [
        PY311,
        PY312,
        PY311_ADAPTIVE,
        PY312_ADAPTIVE,
        PY312_MONITORED,
    ] {
        let mut logical = 0;
        for code in 0..=255 {
            let shape = operand_spec(profile, code);
            let Some(base) = baseline_opcode(profile, code) else {
                let reason = if name_for(profile, code).is_some() {
                    Error::Context
                } else {
                    Error::Unsupported
                };
                assert_eq!(shape, Err(reason));
                continue;
            };
            if matches!(base, 0 | 144) || profile.mode == 312 && base == 17 {
                assert_eq!(shape, Err(Error::Invalid));
                continue;
            }
            logical += 1;
            assert_eq!(shape, operand_spec(profile.with_options(0), base));
        }
        let count = match profile {
            PY311 | PY312 => 108,
            PY311_ADAPTIVE => 178, // EXTENDED_ARG_QUICK is a physical prefix
            PY312_ADAPTIVE => 172,
            _ => 188,
        };
        assert_eq!(logical, count);
    }
    assert_eq!(operand_spec(PY311, 175).unwrap().kind, OperandKind::Target);
    assert_eq!(operand_spec(PY312, 175).unwrap().kind, OperandKind::Name);
    assert_eq!(operand_spec(PY312, 176).unwrap().kind, OperandKind::Free);
    assert_eq!(operand_spec(PY312, 141).unwrap().flags, 2);
    assert!(operand_spec(PY312, 107).unwrap().comparison_mask);
    assert_eq!(
        operand_spec(PY311.with_extensions_1(1), 124),
        Err(Error::Profile)
    );
}

#[test]
fn windows_use_full_counts_and_preserve_earlier_transport() {
    assert_eq!(compiler_window(PY311, 99, 4), Err(Error::Unsupported));
    assert_eq!(compiler_window(PY312, 99, 4), Ok((4, 4)));
    assert_eq!(stack_io_for(PY312, 99, 4, None), Some((0, 0)));
    assert_eq!(compiler_window(PY312, 123, 1), Ok((2, 2)));
    assert_eq!(compiler_window(PY312, 49, 0), Ok((4, 5)));
    assert_eq!(compiler_window(PY312, 33, 0), Ok((2, 3)));
    assert_eq!(
        compiler_window(PY312, 120, 1 << 30),
        Ok((1 << 30, (1 << 30) + 1))
    );
    assert_eq!(
        compiler_window(PY312, 105, 0x7fff_ffff),
        Ok((0xffff_fffe, 1))
    );
    assert_eq!(
        compiler_window(PY312, 171, 0x7fff_ffff),
        Ok((0x8000_0001, 1))
    );
    assert_eq!(compiler_window(PY312, 171, 0x8000_0000), Err(Error::Range));
    assert_eq!(compiler_window(PY312_MONITORED, 248, 3), Ok((1, 2)));
    assert_eq!(
        compiler_window(PY312_MONITORED, 254, 0),
        Err(Error::Context)
    );
    assert_eq!(compiler_window(PY312, 248, 3), Err(Error::Unsupported));
    let large = decode(
        PY312,
        &[144, 255, 171, 255, 0, 0, 0, 0, 0, 0],
        0,
        State::default(),
        true,
    )
    .unwrap()
    .0;
    assert_eq!((large.effects.pop, large.effects.push), (None, Some(1)));
    assert_eq!(compiler_window(PY312, 171, 65535), Ok((65537, 1)));
}

#[cfg(feature = "asm")]
#[test]
fn typed_selection_rejects_bad_domains_keeps_numeric_path() {
    use varcha_core::Operand::*;
    let bad = |p, name, ops: &[_], why| assert_eq!(select(p, 0, name, ops).unwrap_err(), why);
    bad(PY311, "CACHE", &[], Error::Invalid);
    bad(PY312, "EXTENDED_ARG", &[Imm(1)], Error::Invalid);
    bad(PY312_ADAPTIVE, "LOAD_GLOBAL", &[], Error::Context);
    bad(PY312, "PRECALL", &[Imm(2)], Error::Unsupported);
    bad(PY311, "CALL_INTRINSIC_1", &[Imm(1)], Error::Unsupported);
    bad(PY311, "", &[], Error::Unsupported);
    bad(PY311, "NOP", &[None], Error::Operand);
    bad(PY312, "LOAD_GLOBAL", &[Index(4)], Error::Operand);
    bad(
        PY312,
        "LOAD_SUPER_ATTR",
        &[Index(4), Imm(1), Imm(0), Imm(1)],
        Error::Operand,
    );
    bad(
        PY312,
        "LOAD_SUPER_ATTR",
        &[Index(1 << 29), Imm(1), Imm(1)],
        Error::Range,
    );
    bad(PY311, "JUMP_FORWARD", &[Target(3)], Error::Alignment);
    bad(PY312, "COMPARE_OP", &[Imm(5), Imm(0)], Error::Operand);
    bad(PY312, "COMPARE_OP", &[Imm(6)], Error::Operand);
    bad(PY312, "CALL_INTRINSIC_1", &[Imm(0)], Error::Operand);
    bad(PY312, "CALL_INTRINSIC_2", &[Imm(5)], Error::Operand);
    let mut op = select(PY312, 0, "CoMpArE_oP", &[Imm(5)]).unwrap();
    assert_eq!(op.operands(), &[Imm(5), Imm(12)]);
    op.operands[1] = Imm(0);
    assert_eq!(canonical(&op).unwrap_err(), Error::Operand);
    let mut output = [0xcc; 4];
    assert_eq!(encode(&op, 0, &mut output), Ok(4));
    assert_eq!(output, [107, 80, 0, 0]);
    assert_eq!(
        select(PY312, 0, "load_super_attr", &[Index(256), Imm(1), Imm(1)])
            .unwrap()
            .opcode_offset,
        2
    );
}

#[cfg(feature = "encode")]
#[test]
fn canonical_edit_retains_targets_and_replans_prefixes_at_placement() {
    use varcha_core::Operand;
    for profile in [PY311, PY312] {
        let raw = [144, 0, 144, 0, 110, 1];
        let exact = decode(profile, &raw, 10, State::default(), true).unwrap().0;
        assert_eq!(exact.operands[0], Operand::Target(18));
        assert_eq!(encode(&exact, 10, &mut []), Err(Error::Capacity(6)));
        let mut out = [0xcc; 6];
        assert_eq!(encode(&exact, 10, &mut out), Ok(6));
        assert_eq!(out, raw);
        let mut fresh = canonical(&exact).unwrap();
        assert_eq!(fresh.ip, 10);
        assert!(fresh.bytes.is_empty());
        assert_eq!(fresh.modifiers, 0);
        assert_eq!(encode(&fresh, 10, &mut out), Ok(2));
        assert_eq!(&out[..2], &[110, 3]);
        fresh.operands[0] = Operand::Target(514);
        assert_eq!(encode(&fresh, 0, &mut []), Err(Error::Capacity(4)));
        assert_eq!(encode(&fresh, 0, &mut out), Ok(4));
        assert_eq!(&out[..4], &[144, 0, 110, 255]);
        fresh.operands[0] = Operand::Target(516);
        assert_eq!(encode(&fresh, 0, &mut out), Ok(4));
        assert_eq!(&out[..4], &[144, 1, 110, 0]);
        fresh.modifiers = 4;
        assert_eq!(canonical(&fresh).unwrap_err(), Error::Range);
        let ignored = decode(profile, &[9, 0xa5], 0, State::default(), true)
            .unwrap()
            .0;
        assert_eq!(canonical(&ignored).unwrap().modifiers, 0);
    }
}
