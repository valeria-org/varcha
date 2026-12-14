//! DDI0553B.v C2.3.7 and Armv8-A T32 memory forms.
#![cfg(all(feature = "asm", feature = "format"))]
use varcha_arm::{
    thumb_mem::{Address::*, Kind::*, Op, Stack, info},
    *,
};
use varcha_core::{
    Error, Flow, Instruction,
    Operand::{Imm, Mem, Reg},
    Profile, State,
    printing::{Options, Printer},
};

const M: Profile = THUMB.with_options(M_PROFILE).with_extensions_hi(mve::MAIN);
fn read(p: Profile, raw: &[u8], ip: u64) -> varcha_core::Result<Instruction<'_>> {
    decode(p, raw, ip, State::default(), true).map(|p| p.0)
}
fn text(i: &Instruction<'_>, no_aliases: bool) -> String {
    let mut out = String::new();
    render(
        i,
        &mut Printer::new(
            &mut out,
            Options {
                no_aliases,
                ..Default::default()
            },
            None,
            None,
        ),
    )
    .unwrap();
    out
}

#[test]
fn stack_aliases_return_and_it() {
    for (raw, alias, explicit, stack, read_mask, written, flow) in [
        (
            [0x4d, 0xf8, 4, 0xed],
            "push.w {lr}",
            "str lr, [sp, #-4]!",
            Stack::Push,
            0x6000,
            0x2000,
            Flow::Next,
        ),
        (
            [0x5d, 0xf8, 4, 0xeb],
            "pop.w {lr}",
            "ldr lr, [sp], #4",
            Stack::Pop,
            0x2000,
            0x6000,
            Flow::Next,
        ),
        (
            [0x5d, 0xf8, 4, 0xfb],
            "pop.w {pc}",
            "ldr pc, [sp], #4",
            Stack::Pop,
            0x2000,
            0xa000,
            Flow::Return,
        ),
    ] {
        let i = read(M, &raw, 0).unwrap();
        let m = info(&i).unwrap();
        assert_eq!(text(&i, false), alias);
        assert_eq!(text(&i, true), explicit);
        assert_eq!(m.stack, Some(stack));
        assert_eq!((m.gpr_read, m.gpr_written), (read_mask, written));
        assert_eq!(i.flow, flow);
        let (it, state) = decode(M, &[0x18, 0xbf], 0, State::default(), true).unwrap();
        let j = m.op.assemble(M, 2, state).unwrap();
        assert_eq!(j.effects.read, Z);
        assert_eq!(text(&j, false), alias.replace(".w", "ne.w"));
        let mut buf = [0; 6];
        assert_eq!(encode(&j, 4, &mut buf), Err(Error::Context));
        assert_eq!(encode_group(&[it, j], 0x104, &mut buf), Ok(6));
        assert_eq!(&buf[2..], &raw);
        let first = State { a: 4, b: 0 };
        assert_eq!(m.op.assemble(M, 2, first).is_err(), flow == Flow::Return);
    }
    let i = read(M, &[0x51, 0xf8, 0x24, 0xf0], 0).unwrap();
    assert_eq!(i.flow, Flow::Indirect);
    assert_ne!(i.modifiers & INTERWORK, 0);
    assert_eq!(info(&i).unwrap().gpr_written, 0x8000);
    assert_eq!(
        decode(M, i.bytes, 2, State { a: 4, b: 0 }, true),
        Err(Error::Context)
    );
}

#[test]
fn typed_literals_wrap_and_pair_alignment() {
    let op = Op {
        kind: Ldrsh,
        rt: 0,
        rt2: None,
        address: Literal {
            target: 0xffff_fffd,
        },
    };
    let inst = op.assemble(M, 0xffff_fffe, State::default()).unwrap();
    let mut buf = [0; 4];
    assert_eq!(encode(&inst, inst.ip, &mut buf), Ok(4));
    assert_eq!(buf, [0x3f, 0xf9, 3, 0]);
    assert_eq!(encode(&inst, 0xffff_fff4, &mut buf), Ok(4));
    assert_eq!(buf, [0xbf, 0xf9, 5, 0]);
    let meta = info(&read(M, &buf, 0xffff_fff4).unwrap()).unwrap();
    assert_eq!(meta.op, op);
    assert_eq!((meta.gpr_read, meta.gpr_written), (0x8000, 1));
    assert_eq!(encode(&inst, 0x1000, &mut []), Err(Error::Range));
    let op = Op {
        kind: Ldrd,
        rt: 8,
        rt2: Some(4),
        address: Literal { target: 0x101c },
    };
    let i = op.assemble(M, 0x1000, State::default()).unwrap();
    assert_eq!(encode(&i, 0x1000, &mut buf), Ok(4));
    assert_eq!(buf, [0xdf, 0xe9, 6, 0x84]);
    let bad = read(M, &buf, 0x1002).unwrap();
    assert!(!bad.available && info(&bad).unwrap().constrained);
    assert_eq!(encode(&bad, 0x1002, &mut []), Err(Error::Alignment));
    assert_eq!(
        op.assemble(M, 0x1002, State::default()),
        Err(Error::Alignment)
    );
    assert_eq!(encode(&i, 0x1002, &mut []), Err(Error::Alignment));
    assert_eq!(encode(&i, 0x1004, &mut []), Err(Error::Capacity(4)));
    assert_eq!(info(&read(THUMB, &buf, 0x1002).unwrap()).unwrap().op, op);
    assert_eq!(encode(&i, 0x1020, &mut buf), Ok(4));
    assert_eq!(buf, [0x5f, 0xe9, 2, 0x84]);
    assert_eq!(encode(&i, 0x4000, &mut []), Err(Error::Range));
}

#[test]
fn structural_constraints_and_form_selection() {
    for (p, w, err) in [
        (M, 0xf891_d004u32, Error::Operand),  // subword SP
        (M, 0xf851_001d, Error::Operand),     // index SP
        (M, 0xf851_000f, Error::Operand),     // index PC
        (M, 0xf851_de00, Error::Operand),     // LDRT SP
        (THUMB, 0xf811_fe04, Error::Operand), // LDRBT PC, not PLD
        (THUMB, 0xf811_fb04, Error::Operand), // post-index LDRB PC
        (THUMB, 0xf841_f000, Error::Operand),
        (THUMB, 0xf8df_f003, Error::Alignment), // known misaligned address for PC
        (THUMB, 0xe8ff_1203, Error::Operand),   // LDRD W=1 literal diagram
        (THUMB, 0xe9ff_1203, Error::Operand),
    ] {
        let b = w.rotate_left(16).to_le_bytes();
        let i = read(p, &b, 0).unwrap();
        assert!(!i.available);
        let m = info(&i).unwrap();
        assert!(m.constrained);
        assert!(!text(&i, false).is_empty());
        assert_eq!(i.bytes, b);
        assert_eq!(m.op.assemble(p, 0, State::default()), Err(err));
        assert_eq!(encode(&i, 0, &mut []), Err(err));
        assert_eq!(thumb_mem::rebuild(&i), Err(err));
    }
    for w in [0xe8ff_1203_u32, 0xe9ff_1203, 0xe9cf_1203, 0xf841_0804] {
        assert!(read(M, &w.rotate_left(16).to_le_bytes(), 0).is_err());
    }
    let raw = [0x51, 0xf8, 0x04, 0x1f]; // LDR R1, [R1, #4]!
    let mut i = read(M, &raw, 0).unwrap();
    i.operands[0] = Reg(2);
    let valid = thumb_mem::rebuild(&i).unwrap();
    assert!(valid.available && !info(&valid).unwrap().constrained);
    let mut buf = [0; 4];
    encode(&valid, 0, &mut buf).unwrap();
    assert_eq!(buf, [0x51, 0xf8, 4, 0x2f]);
}

#[test]
fn source_sign_and_fresh_zero() {
    for (raw, name, canonical) in [
        (
            [0x51, 0xf8, 0, 0x0c],
            "ldr r0, [r1, #-0]",
            [0xd1, 0xf8, 0, 0],
        ),
        (
            [0x51, 0xf8, 0, 0x0d],
            "ldr r0, [r1, #-0]!",
            [0x51, 0xf8, 0, 0x0f],
        ),
        (
            [0x51, 0xf8, 0, 0x09],
            "ldr r0, [r1], #-0",
            [0x51, 0xf8, 0, 0x0b],
        ),
        ([0x5f, 0xf8, 0, 0x00], "ldr.w r0, 0x4", [0xdf, 0xf8, 0, 0]),
        (
            [0x53, 0xe9, 0, 0x01],
            "ldrd r0, r1, [r3, #-0]",
            [0xd3, 0xe9, 0, 1],
        ),
        (
            [0x5f, 0xe9, 0, 0x01],
            "ldrd r0, r1, 0x4",
            [0xdf, 0xe9, 0, 1],
        ),
    ] {
        let i = read(M, &raw, 0).unwrap();
        assert_eq!(text(&i, false), name);
        let meta = info(&i).unwrap();
        assert!(meta.negative_zero);
        let mut b = [0; 4];
        encode(&i, 0, &mut b).unwrap();
        assert_eq!(b, raw);
        let j = meta.op.assemble(M, 0, State::default()).unwrap();
        assert!(!info(&j).unwrap().negative_zero);
        encode(&j, 0, &mut b).unwrap();
        assert_eq!(b, canonical);
    }
}

#[test]
fn malformed_accesses_and_edits() {
    let a = Op {
        kind: Ldr,
        rt: 1,
        rt2: None,
        address: Offset {
            base: 2,
            displacement: 1,
        },
    };
    for addr in [
        Offset {
            base: 2,
            displacement: 4096,
        },
        Offset {
            base: 2,
            displacement: -256,
        },
        Offset {
            base: 15,
            displacement: 4,
        },
        Pre {
            base: 1,
            displacement: 0,
        },
        Post {
            base: 1,
            displacement: 0,
        },
        Pre {
            base: 3,
            displacement: 256,
        },
        Register {
            base: 0,
            index: 13,
            lsl: 0,
        },
        Register {
            base: 0,
            index: 15,
            lsl: 0,
        },
        Register {
            base: 0,
            index: 3,
            lsl: 4,
        },
        Post {
            base: 1,
            displacement: i32::MIN,
        },
    ] {
        assert!(
            Op { address: addr, ..a }
                .assemble(M, 0, State::default())
                .is_err()
        );
    }
    for op in [
        Op { rt: 255, ..a },
        Op { rt2: Some(1), ..a },
        Op {
            kind: Ldrb,
            rt: 15,
            ..a
        },
        Op {
            kind: Str,
            rt: 15,
            ..a
        },
        Op {
            kind: Ldrd,
            rt2: Some(1),
            address: Literal { target: 4 },
            ..a
        },
        Op {
            kind: Strd,
            rt2: Some(2),
            address: Post {
                base: 2,
                displacement: 4,
            },
            ..a
        },
        Op {
            kind: Strd,
            rt2: Some(3),
            address: Literal { target: 4 },
            ..a
        },
        Op {
            kind: Ldrd,
            rt2: Some(3),
            address: Offset {
                base: 2,
                displacement: 2,
            },
            ..a
        },
        Op {
            kind: Ldrd,
            rt2: Some(3),
            address: Register {
                base: 2,
                index: 3,
                lsl: 0,
            },
            ..a
        },
    ] {
        assert!(op.assemble(M, 0, State::default()).is_err());
    }
    for addr in [
        Register {
            base: 2,
            index: 13,
            lsl: 1,
        },
        Unprivileged {
            base: 4,
            offset: 255,
        },
        Literal { target: 4 },
    ] {
        let op = Op {
            kind: Ldrb,
            rt: 13,
            address: addr,
            ..a
        };
        assert!(op.assemble(M, 0, State::default()).is_err());
        assert_eq!(
            Op::of(&op.assemble(THUMB, 0, State::default()).unwrap()),
            Some(op)
        );
    }
    let raw = [0x57, 0xf8, 0x35, 0x80];
    assert_eq!(read(M, &raw[..3], 0), Err(Error::Truncated));
    let inst = read(M, &raw, 0).unwrap();
    assert_eq!(text(&inst, false), "ldr.w r8, [r7, r5, lsl #3]");
    let Mem(m) = inst.operands[1] else {
        unreachable!()
    };
    let mut invalid = m;
    invalid.index = 13;
    for (k, arg) in [
        (0, Reg(16)),
        (1, Mem(invalid)),
        (2, Imm(1)),
        (3, Imm(0)),
        (3, Imm(4)),
        (3, Imm(u64::MAX)),
    ] {
        let mut j = inst;
        j.operands[k] = arg;
        assert!(info(&j).is_none_or(|m| m.constrained));
        let mut buf = [0xcc; 4];
        assert!(encode(&j, 0, &mut buf).is_err());
        assert_eq!(buf, [0xcc; 4]);
    }
    let mut j = inst;
    j.operands[3] = Imm(1);
    let mut buf = [0; 4];
    encode(&j, 8, &mut buf).unwrap();
    assert_eq!(buf, [0x57, 0xf8, 0x15, 0x80]);
    assert_eq!(thumb_mem::rebuild(&j).unwrap().operands, j.operands);
    assert!(info(&read(M, &[0x91, 0xf8, 0x04, 0xf0], 0).unwrap()).is_none()); // PLD
    assert!(info(&read(M, &[0x08, 0x68], 0).unwrap()).is_none()); // 16-bit LDR
}

#[test]
fn alias_slots_and_zero_sign_after_edits() {
    use varcha_core::printing::{Part, Role};
    for (raw, expected) in [
        ([0x4d, 0xf8, 4, 0xed], "push.w {lr}"),
        ([0x5d, 0xf8, 4, 0xfb], "pop.w {pc}"),
    ] {
        let i = read(M, &raw, 0).unwrap();
        let mut line = String::new();
        let mut regs = Vec::new();
        let mut observe = |part: Part| {
            if part.role == Role::Register {
                regs.push(part.operand)
            }
        };
        render(
            &i,
            &mut Printer::new(&mut line, Options::default(), None, Some(&mut observe)),
        )
        .unwrap();
        assert_eq!(line, expected);
        assert_eq!(regs, [Some(0)]);
    }
    // A prior nonzero displacement does not request subtract-zero
    // when an edited operand or a move instead makes the distance zero.
    let mut i = read(M, &[0x53, 0xe9, 3, 1], 0).unwrap();
    let Mem(m) = &mut i.operands[2] else {
        unreachable!()
    };
    m.displacement = 0;
    let mut b = [0; 4];
    encode(&i, 0, &mut b).unwrap();
    assert_eq!(b, [0xd3, 0xe9, 0, 1]);
    assert!(!info(&i).unwrap().negative_zero);
    let literal = read(M, &[0x5f, 0xf8, 4, 0], 4).unwrap();
    encode(&literal, 0, &mut b).unwrap();
    assert_eq!(b, [0xdf, 0xf8, 0, 0]);
}
