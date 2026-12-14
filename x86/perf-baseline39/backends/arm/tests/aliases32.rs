//! AARCHMRS 2026-03_rel build 751. Static LLVM MC 21.1.0 assembly cases.
//! See tools/check_a32_aliases.py for the independent record census.
#![cfg(all(feature = "format", feature = "encode"))]
use varcha_arm::*;
use varcha_core::{
    Error, Flow, Instruction,
    Operand::{Mem, Reg},
    Profile, State,
    printing::{Options, Part, Printer, ReferenceKind, Role, Symbol},
};

fn check(p: Profile, w: u32, it: bool, inspect: impl Fn(&Instruction<'_>)) {
    for big in [false, true] {
        let p = p.with_options(p.options | if big { BIG_ENDIAN } else { 0 });
        let (raw, len) = if p.mode == 16 && w <= u16::MAX as u32 {
            (
                if big {
                    (w << 16).to_be_bytes()
                } else {
                    w.to_le_bytes()
                },
                2,
            )
        } else if big {
            (w.to_be_bytes(), 4)
        } else if p.mode == 16 {
            (w.rotate_left(16).to_le_bytes(), 4)
        } else {
            (w.to_le_bytes(), 4)
        };
        let state = if it {
            State { a: 8, b: 0 }
        } else {
            State::default()
        };
        let ip = if p.mode == 16 { 0x1002 } else { 0x1000 };
        let (i, next) = decode(p, &raw[..len], ip, state, true).unwrap();
        assert_eq!(next, State::default());
        let mut buf = [0; 4];
        assert_eq!(encode(&i, ip, &mut buf), Ok(len));
        assert_eq!(&buf[..len], &raw[..len]);
        inspect(&i);
    }
}

fn inspect_text(i: &Instruction<'_>, explicit: bool, text: &str, slots: &[u8]) {
    let mut rendered = String::new();
    let mut seen = Vec::new();
    let mut observe = |part: Part| {
        if matches!(
            part.role,
            Role::Register | Role::Displacement | Role::Immediate | Role::Address
        ) {
            seen.push(part.operand.unwrap());
        }
    };
    let opts = Options {
        no_aliases: explicit,
        ..Options::default()
    };
    render(
        i,
        &mut Printer::new(&mut rendered, opts, None, Some(&mut observe)),
    )
    .unwrap();
    assert_eq!(rendered, text);
    assert_eq!(seen, slots);
}

#[test]
fn single_transfer_aliases_preserve_operands_and_follow_edits() {
    check(A32, 0x052d_3004, false, |i| {
        assert_eq!(i.mnemonic, "str");
        assert_eq!(i.effects.reads, 1);
        assert_eq!(i.effects.writes, 2);
        inspect_text(i, false, "pusheq {r3}", &[0]);
        inspect_text(i, true, "streq r3, [sp, #-4]!", &[0, 1, 1]);
        let mut edit = *i;
        let Mem(ref mut m) = edit.operands[1] else {
            panic!()
        };
        m.displacement = -8;
        inspect_text(&edit, false, "streq r3, [sp, #-8]!", &[0, 1, 1]);
        let mut dst = [0; 4];
        encode(&edit, 0x1400, &mut dst).unwrap();
        let reread = decode(i.profile, &dst, 0x1400, State::default(), true)
            .unwrap()
            .0;
        assert_eq!(reread.operands, edit.operands);
    });
    check(A32, 0x149d_f004, false, |i| {
        assert_eq!(i.flow, Flow::Return);
        inspect_text(i, false, "popne {pc}", &[0]);
        inspect_text(i, true, "ldrne pc, [sp], #4", &[0, 1, 1]);
    });
    for (w, text) in [
        (0xe5ad_3004, "str r3, [sp, #4]!"),
        (0xe4bd_3004, "ldrt r3, [sp], #4"),
        (0xe40d_3004, "str r3, [sp], #-4"),
    ] {
        check(A32, w, false, |i| inspect_text(i, false, text, &[0, 1, 1]));
    }
    check(A32, 0xe5cf_3004, false, |i| {
        inspect_text(i, false, "strb r3, 0x100c", &[0, 1]);
        inspect_text(i, true, "strb r3, [pc, #4]", &[0, 1, 1]);
    });
}

#[test]
fn deprecated_a32_store_of_pc_cannot_move() {
    check(A32, 0xe52d_f004, false, |i| {
        assert_eq!(i.flow, Flow::Next);
        inspect_text(i, false, "push {pc}", &[0]);
        assert_eq!(check_move(i), Err(Error::Context));
        let mut edited = *i;
        edited.effects.reads = 0;
        assert_eq!(encode(&edited, 0x2000, &mut []), Err(Error::Context));
        edited.operands[0] = Reg(2);
        assert_eq!(encode(&edited, 0x2000, &mut []), Err(Error::Capacity(4)));
    });
    assert!(
        decode(
            A32,
            &0xe56d_f004u32.to_le_bytes(),
            0,
            State::default(),
            true
        )
        .is_err()
    );
    let (t, _) = decode(THUMB, &[0x4d, 0xf8, 0x04, 0xfd], 0, State::default(), true).unwrap();
    assert!(!t.available);
}

#[test]
fn explicit_mov_in_and_out_of_it() {
    for (word, it, normal, explicit, slots) in [
        (
            0x0891,
            false,
            "lsrs r1, r2, #2",
            "movs r1, r2, lsr #2",
            [0, 1, 2],
        ),
        (
            0x1011,
            true,
            "asreq r1, r2, #32",
            "moveq r1, r2, asr #32",
            [0, 1, 2],
        ),
        (
            0x4101,
            false,
            "asrs r1, r0",
            "movs r1, r1, asr r0",
            [0, 0, 1],
        ),
        (
            0x41d1,
            true,
            "roreq r1, r2",
            "moveq r1, r1, ror r2",
            [0, 0, 1],
        ),
        (
            0xfa50_f103,
            false,
            "asrs.w r1, r0, r3",
            "movs.w r1, r0, asr r3",
            [0, 1, 2],
        ),
        (
            0xfa00_f101,
            true,
            "lsleq.w r1, r0, r1",
            "moveq.w r1, r0, lsl r1",
            [0, 1, 2],
        ),
    ] {
        check(THUMB, word, it, |i| {
            inspect_text(
                i,
                false,
                normal,
                if slots[1] == 0 { &[0, 1] } else { &[0, 1, 2] },
            );
            inspect_text(i, true, explicit, &slots);
        });
    }
    check(THUMB, 0x0011, false, |i| {
        inspect_text(i, true, "movs r1, r2", &[0, 1])
    });
    check(A32, 0xe1a0_1312, false, |i| {
        inspect_text(i, true, "mov r1, r2, lsl r3", &[0, 1, 3]);
    });
}

#[test]
fn wide_mul_collision_is_visible() {
    for (w, it, text) in [
        (0xfb02_f101, true, "muleq.w r1, r2, r1"),
        (0xfb01_f102, true, "muleq.w r1, r1, r2"),
        (0xfb03_f102, true, "muleq r1, r3, r2"),
        (0xfb01_f108, true, "muleq r1, r1, r8"),
        (0xfb02_f101, false, "mul r1, r2, r1"),
        (0x4351, true, "muleq r1, r2, r1"),
    ] {
        check(THUMB, w, it, |i| {
            for explicit in [false, true] {
                inspect_text(i, explicit, text, &[0, 1, 2]);
            }
        });
    }
}

#[test]
fn literal_pc_base_and_sign_and_symbol() {
    for (p, w, text) in [
        (A32, 0xe51f_2000, "ldr r2, [pc, #-0]"),
        (A32, 0xe1df_20b0, "ldrh r2, [pc, #0]"),
        (A32, 0xe1cf_20d0, "ldrd r2, r3, [pc, #0]"),
        (THUMB, 0x4904, "ldr r1, [pc, #16]"),
        (THUMB, 0xf85f_1000, "ldr.w r1, [pc, #-0]"),
        (THUMB, 0xe95f_2300, "ldrd r2, r3, [pc, #-0]"),
        (THUMB, 0xf89f_1004, "ldrb.w r1, [pc, #4]"),
        (THUMB, 0xf91f_1004, "ldrsb.w r1, [pc, #-4]"),
        (A32, 0xed9f_5e03, "ldc p14, c5, [pc, #12]"),
        (THUMB, 0xed9f_5e03, "ldc p14, c5, [pc, #12]"),
    ] {
        check(p, w, false, |i| {
            let slot = i.operands().len() - 1;
            let Mem(m) = i.operands[slot] else { panic!() };
            inspect_text(
                i,
                true,
                text,
                if slot == 1 { &[0, 1, 1] } else { &[0, 1, 2, 2] },
            );
            let mut s = String::new();
            let opts = Options {
                no_aliases: true,
                ..Options::default()
            };
            render(
                i,
                &mut Printer::new(
                    &mut s,
                    opts,
                    Some(&mut |query| {
                        assert_eq!(query.kind, ReferenceKind::Memory);
                        assert_eq!(query.address, m.target.unwrap());
                        assert_eq!(usize::from(query.operand), slot);
                        Some(Symbol::new("table"))
                    }),
                    None,
                ),
            )
            .unwrap();
            assert!(s.ends_with(", table"));
        });
    }
    check(A32, 0xee45_3e75, false, |i| {
        inspect_text(i, false, "mcr p14, #2, r3, c5, c5, #3", &[0, 1, 2, 3, 3, 4]);
    });
    check(A32, 0xec9f_5e03, false, |i| {
        inspect_text(i, false, "ldc p14, c5, [pc], {3}", &[0, 1, 2, 3]);
    });
}
