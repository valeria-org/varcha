use varcha_cil::{
    mono::{self, Kind, Operation::*},
    *,
};
use varcha_core::{Error, Flow, Instruction, Operand, Profile, State};

const DIALECTS: [(Profile, usize); 8] = [
    (MONO_JUL_2002, 7),
    (MONO_MAR_2004, 12),
    (MONO_MAY_2004, 15),
    (MONO_JUN_2018, 31),
    (MONO_SEP_2018, 30),
    (MONO_612, 31),
    (MONO, 34),
    (MONO_RUNTIME, 35),
];

fn read(p: Profile, bytes: &[u8]) -> Instruction<'_> {
    decode(p, bytes, 4096, State::default(), true).unwrap().0
}

#[test]
fn slot_inventory_and_all_splits() {
    let mut names = std::collections::BTreeSet::new();
    for (profile, assigned) in DIALECTS {
        for options in [
            0,
            RAW_PREFIXES,
            STATIC_VIRTUAL,
            RAW_PREFIXES | STATIC_VIRTUAL,
        ] {
            let p = profile.with_options(options);
            let mut count = 0;
            assert_eq!(name_for(p, 0x2a), Some("ret"));
            for sub in 0..=255 {
                let wire = [0xf0, sub, 0xff, 0xab, 0xcd, 0xef, 0x2a];
                let code = 0xf000 + u32::from(sub);
                let Some(op) = mono::operator(p, sub) else {
                    assert_eq!(name_for(p, code), None);
                    assert!(matches!(
                        decode(p, &wire, 0, State::default(), true),
                        Err(Error::Invalid | Error::Unsupported)
                    ));
                    continue;
                };
                count += 1;
                names.insert(op.name);
                assert_eq!(op.operation.subopcode(p), Some(sub));
                assert_eq!(name_for(p, code), Some(op.name));
                let i = read(p, &wire);
                let len = 2 + op.width();
                assert_eq!(i.bytes, &wire[..len]);
                assert_eq!(
                    (i.code, i.mnemonic, i.flow, i.advance),
                    (code, op.name, op.flow, len as u64)
                );
                let operand = match op.kind {
                    Kind::None => Operand::None,
                    Kind::Conversion => Operand::Imm(255),
                    Kind::Index => Operand::Index(0xefcdabff),
                };
                assert_eq!(i.operands[0], operand);
                assert_eq!(tokens(&i).unwrap().count(), 0);
                for n in 0..len {
                    assert_eq!(
                        decode(p, &wire[..n], 0, State::default(), true),
                        Err(Error::Truncated)
                    );
                    assert!(matches!(
                        decode(p, &wire[..n], 0, State::default(), false),
                        Err(Error::NeedMore(_))
                    ));
                }
                #[cfg(feature = "info")]
                {
                    assert_eq!(i.effects.pop.zip(i.effects.push), op.stack);
                    assert_eq!(
                        effects_with(&i, None, None, |_| panic!()).unwrap(),
                        i.effects
                    );
                }
                #[cfg(feature = "format")]
                {
                    let mut text = String::new();
                    format(&i, varcha_core::Syntax::Default, &mut text).unwrap();
                    assert_eq!(text.split_whitespace().next(), Some(op.name));
                    assert_eq!(
                        text.split_whitespace().count(),
                        1 + usize::from(op.width() > 0)
                    );
                }
                #[cfg(feature = "encode")]
                {
                    let mut out = [0xcc; 6];
                    assert_eq!(
                        encode(&i, 0, &mut out[..len - 1]),
                        Err(Error::Capacity(len))
                    );
                    assert_eq!(out, [0xcc; 6]);
                    assert_eq!(encode(&i, 0, &mut out), Ok(len));
                    assert_eq!(&out[..len], i.bytes);
                }
                #[cfg(feature = "asm")]
                {
                    use mono::Argument;
                    let arg = match op.kind {
                        Kind::None => Argument::None,
                        Kind::Conversion => Argument::Conversion(255),
                        Kind::Index => Argument::Index(0xefcdabff),
                    };
                    let emitted = mono::assemble(p, op.operation, arg).unwrap();
                    assert_eq!(emitted.code, code);
                    assert_eq!(emitted.operands, i.operands);
                    assert_eq!(emitted.advance, len as u64);
                    let mut buf = [0; 6];
                    assert_eq!(encode(&emitted, 123, &mut buf), Ok(len));
                    assert_eq!(&buf[..len], i.bytes);
                }
            }
            assert_eq!(count, assigned, "mode {}", p.mode);
        }
    }
    assert_eq!(names.len(), 43);
    assert_eq!(name(0xf001), Some("mono_objaddr"));
    assert_eq!(name(0xf024), None);
    assert_eq!(name_for(DEFAULT, 0xf001), None);
    for (profile, _) in DIALECTS {
        let invalid = profile.with_extensions(1);
        assert_eq!(name_for(invalid, 0x2a), None);
        assert_eq!(mono::operator(invalid, 0), None);
        assert_eq!(
            decode(invalid, &[0x2a], 0, State::default(), true),
            Err(Error::Profile)
        );
    }
    assert!(mono::operator(MONO_RUNTIME.with_options(4), 0x24).is_none());
    assert_eq!(name_for(MONO_JUL_2002, 0x1f001), None);
}

#[test]
fn colliding_slots_and_stack_semantics() {
    let same = [0xf0, 1, 0xff, 0x2a];
    for (p, op, stack, len) in [
        (MONO_JUL_2002, Proc3, (3, 0), 3),
        (MONO_MAR_2004, Proc2, (2, 0), 3),
        (MONO_MAY_2004, Func2, (2, 1), 3),
        (MONO, Objaddr, (1, 1), 2),
    ] {
        let i = read(p, &same);
        assert_eq!(i.mnemonic, op.name());
        assert_eq!(i.bytes.len(), len);
        assert_eq!(mono::operator(p, 1).unwrap().stack, Some(stack));
    }
    for (p, sub, op, stack) in [
        (MONO_JUN_2018, 0x11, JitAttach, (0, 0)),
        (MONO_JUN_2018, 0x12, JitDetach, (0, 0)),
        (MONO_SEP_2018, 0x1b, GetLastError, (0, 1)),
        (MONO_612, 0x1b, SaveLastError, (0, 0)),
        (MONO_RUNTIME, 0x24, LdvirtftnDelegate, (2, 1)),
        (MONO_RUNTIME, 0x0f, DynCall, (2, 0)),
        (MONO, 0x0f, DynCall, (2, 0)),
        (MONO_612, 0x0f, DynCall, (2, 0)),
    ] {
        let desc = mono::operator(p, sub).unwrap();
        assert_eq!((desc.operation, desc.stack), (op, Some(stack)));
    }
    assert_eq!(JitAttach.subopcode(MONO_SEP_2018), None);
    assert_eq!(JitDetach.subopcode(MONO_RUNTIME), None);
    assert_eq!(LdvirtftnDelegate.subopcode(MONO), None);
    assert_eq!(
        read(MONO_MAY_2004, &[0xf0, 0xa, 1, 2, 3, 4]).flow,
        Flow::Next
    );
    assert_eq!(
        read(MONO_MAY_2004, &[0xf0, 9, 1, 2, 3, 4]).flow,
        Flow::Return
    );
    assert_eq!(read(MONO_RUNTIME, &[0xf0, 0xf]).flow, Flow::Call);
    assert_eq!(read(MONO_JUL_2002, &[0xf0, 0, 255]).flow, Flow::Next);
    assert_eq!(
        read(MONO_RUNTIME, &[0xf0, 0, 255, 1, 2, 3]).flow,
        Flow::Call
    );
}

#[test]
fn dyn_call_is_a_two_input_call_in_every_assigning_jit() {
    for (profile, _) in DIALECTS {
        for flags in 0..4 {
            let p = profile.with_options(flags);
            if matches!(profile, MONO_JUL_2002 | MONO_MAR_2004 | MONO_MAY_2004) {
                assert_eq!(mono::checked_operator(p, 0xf), Err(Error::Unsupported));
                continue;
            }
            let op = mono::checked_operator(p, 0xf).unwrap();
            assert_eq!(op.operation, DynCall);
            assert_eq!(
                (op.declared_flow(), op.declared_stack()),
                (Flow::Next, Some((0, 1)))
            );
            assert_eq!((op.flow, op.stack), (Flow::Call, Some((2, 0))));
            let i = read(p, &[0xf0, 0xf, 0x2a]);
            assert_eq!((i.flow, i.bytes.len()), (Flow::Call, 2));
            #[cfg(feature = "info")]
            {
                assert_eq!((i.effects.pop, i.effects.push), (Some(2), Some(0)));
                assert_eq!(
                    effects_with(&i, None, None, |_| unreachable!()).unwrap(),
                    i.effects
                );
            }
            let indirect = mono::checked_operator(p, 0).unwrap();
            assert_eq!(
                (indirect.declared_stack(), indirect.declared_flow()),
                (None, Flow::Next)
            );
            assert_eq!((indirect.stack, indirect.flow), (None, Flow::Call));
            let load = mono::checked_operator(p, 6).unwrap();
            assert_eq!(
                (load.declared_flow(), load.flow),
                (Flow::Return, Flow::Next)
            );
        }
    }
    assert_eq!(mono::checked_operator(DEFAULT, 15), Err(Error::Unsupported));
    assert_eq!(
        mono::checked_operator(MONO.with_extensions(1), 15),
        Err(Error::Profile)
    );
}

#[test]
fn method_boundaries_respect_dialect_and_prefix_groups() {
    use method::MethodBody;
    // Tiny method, br.s +3 from 2 to 5, FUNC2 255, ret. In the runtime
    // profile OBJADDR has no argument and leaves an invalid FF at offset 4.
    let m = MethodBody::parse(&[26, 0x2b, 3, 0xf0, 1, 255, 0x2a]).unwrap();
    let mut bits = [0u8; 1];
    assert!(m.validate(MONO_MAY_2004, &mut bits).is_ok());
    assert!(m.validate(MONO_RUNTIME, &mut bits).is_err());
    let split = MethodBody::parse(&[26, 0x2b, 2, 0xf0, 1, 255, 0x2a]).unwrap();
    assert!(split.validate(MONO_MAY_2004, &mut bits).is_err());
    for p in [MONO_MAY_2004, MONO_RUNTIME] {
        assert_eq!(
            decode(p, &[0xfe, 0x14, 0xf0, 1, 255], 0, State::default(), true),
            Err(Error::Invalid)
        );
    }
}

#[cfg(feature = "asm")]
#[test]
fn typed_selection_rejects_bad_operands() {
    use mono::{Argument, assemble};
    let p = MONO_MAY_2004;
    assert_eq!(assemble(p, Func2, Argument::Index(2)), Err(Error::Operand));
    assert_eq!(
        assemble(p, Icall, Argument::Index(2)),
        Err(Error::Unsupported)
    );
    assert_eq!(
        assemble(MONO_612, JitAttach, Argument::None),
        Err(Error::Unsupported)
    );
    assert_eq!(
        assemble(MONO_RUNTIME, Ldptr, Argument::Conversion(1)),
        Err(Error::Operand)
    );
    let mut i = assemble(p, Func2, Argument::Conversion(1)).unwrap();
    i.operands[0] = Operand::Imm(256);
    let mut out = [0xab; 6];
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Range));
    i.operands[0] = Operand::Index(2);
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
    assert_eq!(out, [0xab; 6]);
}
