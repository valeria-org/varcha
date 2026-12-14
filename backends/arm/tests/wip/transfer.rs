//! Arm DDI 0597, AArch32 ISA and LLVM MC 21.1.0 examples.
use varcha_arm::{
    transfer::{Address::*, info, table_target},
    *,
};
use varcha_core::{Error, Flow, Instruction, Operand::Mem, Profile, State};

const M: Profile = THUMB.with_options(M_PROFILE);
fn bytes(p: Profile, w: u32) -> [u8; 4] {
    if p.options & BIG_ENDIAN != 0 {
        if p.mode == 16 && w < 65536 {
            (w << 16).to_be_bytes()
        } else {
            w.to_be_bytes()
        }
    } else if p.mode == 16 && w >= 65536 {
        w.rotate_left(16).to_le_bytes()
    } else {
        w.to_le_bytes()
    }
}
fn check(p: Profile, w: u32, text: &str, inspect: impl Fn(&Instruction<'_>)) {
    for order in [0, BIG_ENDIAN] {
        let p = p.with_options(p.options | order);
        let raw = bytes(p, w);
        let n = if p.mode == 16 && w < 65536 { 2 } else { 4 };
        let raw = &raw[..n];
        let (i, next) = decode(
            p,
            raw,
            0x1002 & if p.mode == 16 { !0 } else { !3 },
            State::default(),
            true,
        )
        .unwrap_or_else(|e| panic!("{w:08x} {text} {e:?}"));
        assert_eq!(next, State::default());
        assert_eq!(i.bytes, raw);
        assert!(i.available);
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 4];
            assert_eq!(encode(&i, i.ip, &mut []), Err(Error::Capacity(n)));
            assert_eq!(encode(&i, i.ip, &mut out), Ok(n), "{w:08x} {text}");
            assert_eq!(&out[..n], raw);
        }
        #[cfg(feature = "format")]
        {
            let mut s = String::new();
            format(&i, Default::default(), &mut s).unwrap();
            assert_eq!(s, text, "{w:08x}");
        }
        inspect(&i);
    }
}
#[test]
fn banked_registers_and_pc() {
    check(A32, 0xe8d3_6002, "ldm r3, {r1, sp, lr}^", |i| {
        assert_eq!(i.modifiers, USER_BANK);
        let m = info(i).unwrap();
        assert_eq!((m.gpr_read, m.gpr_written, m.user_written), (8, 0, 0x6002));
        assert_eq!((m.bytes, m.first_offset, m.writeback), (12, 0, 0));
        assert_eq!(i.flow, Flow::Next);
    });
    check(A32, 0xe8c3_8004, "stm r3, {r2, pc}^", |i| {
        let m = info(i).unwrap();
        assert_eq!((m.gpr_read, m.user_read, m.gpr_written), (0x8008, 4, 0));
        assert_eq!(i.flow, Flow::Next);
        assert_eq!(check_move(i), Err(Error::Context));
    });
    check(A32, 0x08f4_8006, "ldmeq r4!, {r1, r2, pc}^", |i| {
        assert_eq!(
            (i.flow, i.effects.read, i.effects.written),
            (Flow::Return, ZF, NZCV)
        );
        assert_eq!((i.effects.reads, i.effects.writes), (1, 3));
        assert_eq!(
            i.modifiers & (WRITEBACK | EXCEPTION_RETURN | USER_BANK | INTERWORK),
            WRITEBACK | EXCEPTION_RETURN
        );
        let m = info(i).unwrap();
        assert_eq!((m.gpr_read, m.gpr_written, m.user_written), (16, 0x8016, 0));
        assert!(m.reads_spsr && m.restores_cpsr);
        assert_eq!((m.addressing, m.writeback), (IncrementAfter, 12));
    });
    check(A32, 0xe8fd_8000, "ldm sp!, {pc}^", |i| {
        assert_eq!(info(i).unwrap().bytes, 4)
    });
    for raw in [
        0xe8f4_0002u32,
        0xe8e4_0002,
        0xe8f4_8010,
        0xe8d4_0000,
        0xe8df_0008,
    ] {
        assert_eq!(
            decode(A32, &raw.to_le_bytes(), 0, State::default(), true).unwrap_err(),
            Error::Invalid
        );
    }
}

#[test]
fn stack_lists_and_base_in_list() {
    for (p, w, name) in [
        (THUMB, 0xb503, "push {r0, r1, lr}"),
        (THUMB, 0xe92d_4003, "push.w {r0, r1, lr}"),
        (A32, 0xe92d_4003, "push {r0, r1, lr}"),
    ] {
        check(p, w, name, |i| {
            assert_eq!(i.modifiers, WRITEBACK);
            let m = info(i).unwrap();
            assert_eq!(
                (m.gpr_read, m.gpr_written, m.addressing),
                (0x6003, 0x2000, DecrementBefore)
            );
            assert_eq!((m.first_offset, m.writeback), (-12, -12));
        });
    }
    check(THUMB, 0xbd06, "pop {r1, r2, pc}", |i| {
        let m = info(i).unwrap();
        assert_eq!(
            (m.gpr_read, m.gpr_written, m.writeback),
            (0x2000, 0xa006, 12)
        );
        assert_eq!(i.flow, Flow::Return);
    });
    check(A32, 0xe8bd_0004, "ldm sp!, {r2}", |_| {});
    check(A32, 0xe92d_0004, "stmdb sp!, {r2}", |_| {});
    for (p, w) in [(A32, 0xe8a3_000a), (THUMB, 0xc30a)] {
        check(p, w, "stm r3!, {r1, r3}", |i| {
            assert_eq!(info(i).unwrap().unknown_store, 8)
        });
    }
    check(A32, 0xe8a3_0018, "stm r3!, {r3, r4}", |i| {
        assert_eq!(info(i).unwrap().unknown_store, 0)
    });
    check(THUMB, 0xcb0a, "ldm r3, {r1, r3}", |i| {
        assert_eq!(info(i).unwrap().writeback, 0)
    });
}

#[test]
fn save_return_state_and_it() {
    for (p, w) in [(A32, 0xf8ed_0513), (THUMB, 0xe9ad_c013)] {
        check(p, w, "srsia sp!, #19", |i| {
            let m = info(i).unwrap();
            assert_eq!(
                (m.banked_sp, m.gpr_read, m.gpr_written, m.writeback),
                (Some(19), 0x4000, 0, 8)
            );
            assert!(m.reads_spsr && !m.restores_cpsr);
            assert_eq!((i.effects.reads, i.effects.writes), (1, 1));
        });
    }
    for (p, w) in [(A32, 0xf8b3_0a00), (THUMB, 0xe9b3_c000)] {
        check(p, w, "rfeia r3!", |i| {
            let m = info(i).unwrap();
            assert_eq!((m.gpr_read, m.gpr_written, m.writeback), (8, 0x8008, 8));
            assert!(!m.reads_spsr && m.restores_cpsr);
            assert_eq!((i.flow, i.effects.written), (Flow::Return, NZCV));
        });
    }
    check(THUMB, 0xe833_c000, "rfedb r3!", |i| {
        assert_eq!(info(i).unwrap().first_offset, -8)
    });
    for (p, w) in [
        (M, 0xe9ad_c013),
        (M, 0xe9b3_c000),
        (A32, 0xf8ed_051a),
        (THUMB, 0xe9ad_c000),
    ] {
        let raw = bytes(p, w);
        let (i, _) = decode(p, &raw, 0, State::default(), true).unwrap();
        assert!(!i.available);
        #[cfg(feature = "encode")]
        assert!(encode(&i, 0, &mut [0; 4]).is_err());
    }
    for w in [0xe9b3_c000, 0xe8bd_8001, 0xe8df_f003, 0xe8d4_f013] {
        let raw = bytes(THUMB, w);
        assert_eq!(
            decode(THUMB, &raw, 0, State { a: 4, b: 0 }, true).unwrap_err(),
            Error::Context
        );
        let (i, end) = decode(THUMB, &raw, 0, State { a: 8, b: 0 }, true).unwrap();
        assert_eq!(end, State::default());
        assert_eq!(condition(&i), Some(0));
        assert_eq!(i.effects.read, ZF);
        assert!(info(&i).is_some() || i.flow == Flow::Indirect);
        assert_eq!(
            decode(
                THUMB.with_options(M_PROFILE | MVE),
                &raw,
                0,
                State { a: 0, b: 8 },
                true
            )
            .unwrap_err(),
            Error::Context
        );
    }
}

#[test]
fn table_branch_and_dynamic_target() {
    check(THUMB, 0xe8df_f003, "tbb [pc, r3]", |i| {
        assert_eq!(i.flow, Flow::Indirect);
        assert_eq!(i.effects.reads, 1);
        assert!(
            matches!(i.operands[0],Mem(m) if m.width==8 && m.base==15 && m.index==3 && m.scale==1)
        );
        assert_eq!(table_target(i, 255), Ok(0x1204));
        assert_eq!(table_target(i, 256), Err(Error::Range));
        assert_eq!(check_move(i), Err(Error::Context));
    });
    check(M, 0xe8d4_f013, "tbh [r4, r3, lsl #1]", |i| {
        assert!(matches!(i.operands[0],Mem(m) if m.width==16 && m.index==3 && m.scale==2));
        assert_eq!(table_target(i, 65535), Ok(0x21004));
    });
    let raw = bytes(THUMB, 0xe8d4_f013);
    let (i, _) = decode(THUMB, &raw, 0xffff_fffe, State::default(), true).unwrap();
    assert_eq!(table_target(&i, 4), Ok(10));
    assert_eq!(
        decode(THUMB, &raw[..2], 0, State::default(), false).unwrap_err(),
        Error::NeedMore(2)
    );
    assert_eq!(
        decode(THUMB, &raw[..3], 0, State::default(), true).unwrap_err(),
        Error::Truncated
    );
}

#[test]
fn pairs_and_unprivileged() {
    check(THUMB, 0xe973_6106, "ldrd r6, r1, [r3, #-24]!", |i| {
        assert_eq!(
            (i.effects.reads, i.effects.writes, i.modifiers),
            (4, 3, WRITEBACK)
        );
        assert_eq!(info(i), None);
    });
    check(THUMB, 0xe862_36ff, "strd r3, r6, [r2], #-1020", |i| {
        assert_eq!(
            (i.effects.reads, i.effects.writes, i.modifiers),
            (3, 4, WRITEBACK | POST_INDEX)
        );
    });
    check(THUMB, 0xe9df_8406, "ldrd r8, r4, 0x101c", |i| {
        assert!(matches!(i.operands[2],Mem(m) if m.width==64 && m.target==Some(0x101c)));
    });
    check(M, 0xf856_1eff, "ldrt r1, [r6, #255]", |i| {
        assert_eq!(i.modifiers, UNPRIVILEGED)
    });
    check(A32, 0xe6b3_1062, "ldrt r1, [r3], r2, rrx", |i| {
        assert_eq!(i.modifiers, UNPRIVILEGED | WRITEBACK | POST_INDEX | INDEXED);
        assert_eq!(i.effects.read, CF);
    });
    check(A32, 0xe034_20b3, "ldrht r2, [r4], -r3", |i| {
        assert_ne!(i.modifiers & SUBTRACT_INDEX, 0)
    });
    check(A32, 0xe6a3_f002, "strt pc, [r3], r2", |i| {
        assert_eq!(check_move(i), Err(Error::Context))
    });
    for (p, w) in [(M, 0xe8dd_f002), (THUMB, 0xe8d4_f00f)] {
        assert!(
            decode(p, &bytes(p, w), 0, State::default(), true).is_err(),
            "{w:08x}"
        );
    }
}

#[test]
fn constrained_wide_operands_remain_visible() {
    for (p, w) in [
        (M, 0xe9c4_d209),
        (M, 0xf854_de04),
        (THUMB, 0xe9d2_3309),
        (THUMB, 0xe9f2_3209),
    ] {
        let b = bytes(p, w);
        let i = decode(p, &b, 0, State::default(), true).unwrap().0;
        assert!(!i.available);
        assert!(thumb_mem::info(&i).unwrap().constrained);
        assert_eq!(i.bytes, b);
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut [0; 4]), Err(Error::Operand));
    }
}

#[test]
fn full_mask_membership() {
    // All list fields for fixed base R3. S=1 with bit 15 clear selects
    // the User bank. Setting bit 15 instead requests an exception return.
    for (p, top) in [
        (A32, 0xe8c3_0000u32),
        (A32, 0xe8d3_0000),
        (A32, 0xe8f3_0000),
        (THUMB, 0xe8a3_0000),
        (THUMB, 0xe8b3_0000),
    ] {
        let mut count = 0;
        for mask in 0u32..=65535 {
            let raw = bytes(p, top | mask);
            let actual = decode(p, &raw, 0, State::default(), true);
            let wb = top & 1 << 21 != 0;
            let load = top & 1 << 20 != 0;
            let valid = if p == A32 {
                mask != 0 && (!wb || mask & 0x8008 == 0x8000)
            } else {
                mask.count_ones() >= 2
                    && mask & 0x2008 == 0
                    && (mask & 0x8000 == 0 || load && mask & 0x4000 == 0)
            };
            assert_eq!(actual.is_ok(), valid, "{top:08x} {mask:04x}");
            let Ok((i, _)) = actual else {
                continue;
            };
            let details = info(&i).unwrap();
            assert_eq!(details.bytes, u8::try_from(mask.count_ones() * 4).unwrap());
            assert_eq!(
                details.restores_cpsr,
                p == A32 && load && mask & 0x8000 != 0
            );
            assert_eq!(details.load, load);
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 4];
                encode(&i, 0, &mut out).unwrap();
                assert_eq!(out, raw);
            }
            count += 1;
        }
        let expected = match top {
            0xe8f3_0000 => 16384,
            // 13 free ordinary bits, including LR but excluding PC.
            0xe8a3_0000 => 8192 - 14,
            // 12 ordinary bits, LR or PC or neither.
            0xe8b3_0000 => 3 * 4096 - 15,
            _ => 65535,
        };
        assert_eq!(count, expected);
    }
}

#[cfg(feature = "encode")]
#[test]
fn exact_edits_and_movement() {
    use varcha_core::Operand::{Imm, Reg};
    let mut out = [0xcc; 4];
    let raw = bytes(THUMB, 0xe9df_8406);
    let (mut pair, _) = decode(THUMB, &raw, 0x1002, State::default(), true).unwrap();
    assert_eq!(encode(&pair, 0x1020, &mut out), Ok(4));
    assert_eq!(out, bytes(THUMB, 0xe95f_8402));
    assert_eq!(encode(&pair, 0x4000, &mut []), Err(Error::Range));
    pair.operands[1] = Reg(8);
    assert_eq!(encode(&pair, 0x1002, &mut out), Err(Error::Operand));
    pair.operands[1] = Reg(11);
    assert_eq!(encode(&pair, 0x1002, &mut out), Ok(4));
    assert_eq!(out, bytes(THUMB, 0xe9df_8b06));
    let Mem(m) = &mut pair.operands[2] else {
        panic!()
    };
    m.target = Some(0x101e);
    assert_eq!(encode(&pair, 0x1002, &mut out), Err(Error::Alignment));
    let raw = bytes(THUMB, 0xe953_8400);
    let (mut zero, _) = decode(THUMB, &raw, 0, State::default(), true).unwrap();
    assert_eq!(encode(&zero, 0, &mut out), Ok(4));
    assert_eq!(out, raw);
    zero.bytes = &[];
    assert_eq!(encode(&zero, 0, &mut out), Ok(4));
    assert_eq!(out, bytes(THUMB, 0xe9d3_8400));

    let raw = bytes(A32, 0xe8d3_6002);
    let (mut user, _) = decode(A32, &raw, 0, State::default(), true).unwrap();
    user.operands[1] = Imm(0x8002);
    assert_eq!(encode(&user, 0, &mut out), Err(Error::Operand));
    user.operands[1] = Imm(0x10002);
    assert_eq!(encode(&user, 0, &mut out), Err(Error::Range));
    user.operands[1] = Imm(0x4002);
    encode(&user, 0, &mut out).unwrap();
    assert_eq!(out, bytes(A32, 0xe8d3_4002));

    let mut group = [0xaa; 6];
    let (it, state) = decode(THUMB, &[8, 0xbf], 0, State::default(), true).unwrap();
    let raw = bytes(THUMB, 0xe9b3_c000);
    let (ret, _) = decode(THUMB, &raw, 2, state, true).unwrap();
    assert_eq!(encode(&ret, 10, &mut []), Err(Error::Context));
    assert_eq!(encode_group(&[it, ret], 8, &mut group), Ok(6));
    assert_eq!(group, [8, 0xbf, 0xb3, 0xe9, 0, 0xc0]);
    let raw = bytes(THUMB, 0xe8d4_f012);
    let (table, _) = decode(THUMB, &raw, 2, state, true).unwrap();
    assert_eq!(
        encode_group(&[it, table], 8, &mut group),
        Err(Error::Context)
    );
    assert_eq!(group, [8, 0xbf, 0xb3, 0xe9, 0, 0xc0]);
}

#[cfg(feature = "asm")]
#[test]
fn typed_selection_and_rejections() {
    use transfer::{Index, ListOp, Offset, Op, Width};
    let list = |width| Op::List {
        op: ListOp::Store,
        address: DecrementBefore,
        base: 13,
        registers: 0x4002,
        writeback: true,
        width,
    };
    let t = |op: Op| {
        op.assemble_thumb(THUMB, 0, State::default())
            .map(|pair| pair.0)
    };
    assert_eq!(t(list(Width::Auto)).unwrap().advance, 2);
    assert_eq!(t(list(Width::Wide)).unwrap().advance, 4);
    let invalid = Op::List {
        op: ListOp::LoadUser,
        address: IncrementAfter,
        base: 4,
        registers: 0x8002,
        writeback: false,
        width: Width::Auto,
    };
    assert!(invalid.assemble(A32, 0, Condition32::Al).is_err());
    assert!(t(invalid).is_err());
    let ret = Op::Rfe {
        address: DecrementBefore,
        base: 14,
        writeback: false,
    };
    assert!(ret.assemble(A32, 0, Condition32::Ne).is_err());
    let i = ret.assemble(A32, 0, Condition32::Al).unwrap();
    assert!(recondition(&i, Condition32::Eq).is_err());
    let pair = |offset| Op::Pair {
        load: true,
        first: 2,
        second: 6,
        base: 4,
        index: Index::Offset,
        offset: Offset::Immediate(offset),
    };
    assert_eq!(t(pair(2)).unwrap_err(), Error::Alignment);
    assert_eq!(t(pair(-1024)).unwrap_err(), Error::Range);
    assert_eq!(
        pair(4).assemble(A32, 0, Condition32::Al).unwrap_err(),
        Error::Operand
    );
    let literal = Op::PairLiteral {
        first: 2,
        second: 3,
        target: 0x1020,
    };
    for (p, i, word) in [
        (
            A32,
            literal.assemble(A32, 0x1000, Condition32::Al).unwrap(),
            0xe1cf_21d8,
        ),
        (
            THUMB,
            literal
                .assemble_thumb(THUMB, 0x1002, State::default())
                .unwrap()
                .0,
            0xe9df_2307,
        ),
    ] {
        let mut out = [0; 4];
        encode(&i, i.ip, &mut out).unwrap();
        assert_eq!(out, bytes(p, word));
    }
}

#[cfg(feature = "format")]
#[test]
fn explicit_stack_base_and_operand_slots() {
    use varcha_core::printing::{Options, Printer, Role};
    for (p, w, expected) in [
        (A32, 0xe92d_4003, "stmdb sp!, {r0, r1, lr}"),
        (THUMB, 0xe8bd_8003, "ldm.w sp!, {r0, r1, pc}"),
    ] {
        let raw = bytes(p, w);
        let (i, _) = decode(p, &raw, 0, State::default(), true).unwrap();
        let mut text = String::new();
        let mut slots = Vec::new();
        let mut observe = |part: varcha_core::printing::Part| {
            if part.role == Role::Register {
                slots.push(part.operand);
            }
        };
        let opts = Options {
            no_aliases: true,
            ..Default::default()
        };
        render(
            &i,
            &mut Printer::new(&mut text, opts, None, Some(&mut observe)),
        )
        .unwrap();
        assert_eq!(text, expected);
        assert_eq!(slots, [None, Some(0), Some(0), Some(0)]);
    }
}
