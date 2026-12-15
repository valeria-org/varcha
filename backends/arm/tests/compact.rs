//! Explicit checks independent of the archived decoder.
#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use varcha_arm::*;
use varcha_core::{
    Error, Flow,
    Operand::{self, Imm, Reg, Target},
    Profile, State,
};

#[test]
fn a64_view_borrows_a_single_word_at_any_host_alignment() {
    let decoder = CompactDecoder::new(A64).unwrap();
    let mut buffer = [0; 11];
    let word = 0x9100_43ffu32.to_le_bytes(); // add sp, sp, #16
    for start in 0..4 {
        buffer[start..start + 4].copy_from_slice(&word);
        let source = &buffer[start..];
        let (view, next) = decoder.read(source, 0x40, State::default(), false).unwrap();
        assert_eq!(view.bytes(), word);
        assert_eq!(view.bytes().as_ptr(), source.as_ptr());
        assert_eq!(view.expand().bytes.as_ptr(), source.as_ptr());
        assert_eq!(view.state(), next);
        assert_eq!(
            decoder.scan(source, 0x40, next, start, true),
            Ok((view.summary(start), next))
        );
        for len in 0..4 {
            for last in [true, false] {
                let b = &source[..len];
                let error = decode(A64, b, 0x40, next, last).unwrap_err();
                assert_eq!(decoder.read(b, 0x40, next, last), Err(error));
                assert_eq!(decoder.scan(b, 0x40, next, start, last), Err(error));
            }
        }
    }
}

#[test]
fn a64_layouts_and_wrapping_targets() {
    let d = CompactDecoder::new(A64).unwrap();
    let ip = u64::MAX - 3;
    let rows: &[(u32, &str, Flow, &[Operand])] = &[
        (0x1400_0001, "b", Flow::Branch, &[Target(0)]),
        (0x9400_0002, "bl", Flow::Call, &[Target(4)]),
        (0x54ff_ffe1, "b", Flow::Conditional, &[Target(ip - 4)]),
        (0xb400_0040, "cbz", Flow::Conditional, &[Reg(32), Target(4)]),
        (0xd65f_03c0, "ret", Flow::Return, &[Reg(62)]),
        (
            0x9000_0001,
            "adrp",
            Flow::Next,
            &[Reg(33), Target(ip & !4095)],
        ),
        (
            0x9100_43ff,
            "add",
            Flow::Next,
            &[Reg(SP), Reg(SP), Imm(16), Imm(0)],
        ),
        (
            0xaa01_03e0,
            "orr",
            Flow::Next,
            &[Reg(32), Reg(XZR), Reg(33), Imm(0), Imm(0)],
        ),
        (0xd280_0020, "movz", Flow::Next, &[Reg(32), Imm(1), Imm(0)]),
        (
            0x9240_1c20,
            "and",
            Flow::Next,
            &[Reg(32), Reg(33), Imm(255)],
        ),
    ];
    for &(w, name, flow, args) in rows {
        let bytes = w.to_le_bytes();
        let (i, next) = d.read(&bytes, ip, State::default(), false).unwrap();
        assert_eq!(
            (i.mnemonic(), i.flow(), i.is_available()),
            (name, flow, true)
        );
        assert_eq!(i.expand().operands(), args);
        assert_eq!(i.operands()[..args.len()], *args);
        assert_eq!(i.bytes().as_ptr(), bytes.as_ptr());
        assert_eq!(
            d.scan(&bytes, ip, State::default(), 33, true),
            Ok((i.summary(33), next))
        );
        assert_eq!(
            i.expand(),
            decode(A64, &bytes, ip, State::default(), true).unwrap().0
        );
    }
}

#[test]
fn a64_conditional_data() {
    let reader = CompactDecoder::new(A64).unwrap();
    let state = State::default();
    for (op, name, select, immediate) in [
        (0x1a80_0000u32, "csel", true, false),
        (0x1a80_0400, "csinc", true, false),
        (0x5a80_0000, "csinv", true, false),
        (0x5a80_0400, "csneg", true, false),
        (0x3a40_0000, "ccmn", false, false),
        (0x3a40_0800, "ccmn", false, true),
        (0x7a40_0000, "ccmp", false, false),
        (0x7a40_0800, "ccmp", false, true),
    ] {
        for width in [0u32, 1] {
            let code = op | width << 31;
            let reg = |id: u32| Reg((width * 32 + id) as u16);
            for cc in 0u8..16 {
                for (d, n, m) in [(7, 2, 19), (0, 31, 31), (31, 0, 31), (15, 31, 3)] {
                    let d = if select { d } else { d & 15 };
                    let bytes = (code | m << 16 | u32::from(cc) << 12 | n << 5 | d).to_le_bytes();
                    let ops = if select {
                        [reg(d), reg(n), reg(m)]
                    } else {
                        [
                            reg(n),
                            if immediate { Imm(m.into()) } else { reg(m) },
                            Imm(d.into()),
                        ]
                    };
                    let (v, next) = reader.read(&bytes, 4, state, true).unwrap();
                    assert_eq!((v.mnemonic(), v.code(), v.flow()), (name, code, Flow::Next));
                    assert_eq!(v.operands()[..3], ops);
                    assert_eq!(next, state);
                    assert_eq!(
                        reader.scan(&bytes, 4, state, 5, false),
                        Ok((v.summary(5), state))
                    );
                    let i = v.expand();
                    assert_eq!(condition(&i), Some(cc));
                    assert_eq!(i.operands(), ops);
                    assert_eq!(i.effects.written, if select { 0 } else { NZCV });
                    assert_eq!(
                        i.effects.read,
                        [ZF, CF, NF, VF, CF | ZF, NF | VF, NF | ZF | VF, 0][usize::from(cc / 2)]
                    );
                    let form = integer::Form::of(&i).unwrap();
                    assert!(form.conditional());
                    assert_eq!((form.mnemonic(), form.code()), (name, code));
                    #[cfg(feature = "asm")]
                    {
                        let rebuilt = form.assemble(A64, 4, &ops, Some(cc)).unwrap();
                        let mut out = [0; 4];
                        assert_eq!(encode(&rebuilt, 4, &mut out), Ok(4));
                        assert_eq!(out, bytes);
                    }
                    // With NZCV = 0 the following conditions hold, including AL and NV.
                    let pass = matches!(cc, 1 | 3 | 5 | 7 | 9 | 10 | 12 | 14 | 15);
                    let info = scalar64::info_with_nzcv(&i, 0).unwrap();
                    assert_eq!(info.condition_passed, Some(pass));
                    assert!(!info.pc_read());
                    let bit = |id: u32| if id == 31 { 0 } else { 1u32 << id };
                    if select {
                        assert_eq!(info.gpr_read(), bit(if pass { n } else { m }));
                        assert_eq!(info.gpr_written(), bit(d));
                    } else if pass {
                        assert_eq!(info.gpr_read(), bit(n) | if immediate { 0 } else { bit(m) });
                        assert_eq!(info.effects.written, NZCV);
                    } else {
                        assert_eq!(info.gpr_read(), 0);
                        assert_eq!((info.effects.set, info.effects.cleared), (d, NZCV ^ d));
                    }
                }
            }
        }
    }
}

#[test]
fn reserved_unavailable_and_memory() {
    let d = CompactDecoder::new(A64).unwrap();
    let s = State::default();
    for w in [
        0x1200_fc00u32,
        0x52c0_0000,
        0x0bc0_0000,
        0x0b00_8000,
        0x3300_8000,
    ] {
        assert_eq!(
            d.read(&w.to_le_bytes(), 0, s, true),
            Err(Error::Invalid),
            "{w:08x}"
        );
        assert_eq!(d.scan(&w.to_le_bytes(), 0, s, 1, true), Err(Error::Invalid));
    }
    for w in [0x5400_0010u32, 0xa940_03e0, 0xf840_8c00] {
        let b = w.to_le_bytes();
        let (i, _) = d.read(&b, 0, s, true).unwrap();
        assert!(!i.is_available());
        assert!(!i.expand().available);
        assert!(!d.scan(&b, 0, s, 0, true).unwrap().0.available);
    }
    let h = CompactDecoder::new(A64.with_options(HBC)).unwrap();
    let b = 0x5400_0010u32.to_le_bytes();
    assert!(h.read(&b, 0, s, true).unwrap().0.is_available());
    let b = 0xa9bf_7bfdu32.to_le_bytes();
    let (i, _) = d.read(&b, 0, s, true).unwrap();
    assert_eq!((i.mnemonic(), i.modifiers()), ("stp", WRITEBACK));
    let Operand::Mem(m) = i.operands()[2] else {
        panic!("missing stack address")
    };
    assert_eq!((m.base, m.displacement, m.width), (SP, -16, 64));
}

#[test]
fn fp_transfer_layouts_availability_and_access() {
    use FpView::*;
    let ip = u64::MAX - 3;
    let state = State::default();
    for options in [0, NO_ASIMD, NO_FP] {
        let d = CompactDecoder::new(A64.with_options(options)).unwrap();
        // LLVM MC 21.1.0 words. Q-register memory operations require FP
        // even on profiles with Advanced SIMD arithmetic disabled.
        for (word, name, view, rt, pair, mods, base, disp, width, access) in [
            (0x9c00_003fu32, "ldr", Q, 31, None, 0, PC, 0, 128, (2, 1)),
            (0xfc71_dbf0, "ldr", D, 16, None, INDEXED, SP, 0, 64, (2, 1)),
            (0x3dbf_fc32, "str", Q, 18, None, 0, 33, 65520, 128, (1, 2)),
            (0x7c50_018e, "ldur", H, 14, None, 0, 44, -256, 16, (2, 1)),
            (0x3c0f_f0c5, "stur", B, 5, None, 0, 38, 255, 8, (1, 2)),
            (
                0xacc1_0be1,
                "ldp",
                Q,
                1,
                Some(2),
                WRITEBACK | POST_INDEX,
                SP,
                32,
                128,
                (4, 3),
            ),
            (0x2c20_7f23, "stnp", S, 3, Some(31), 0, 57, -256, 32, (3, 4)),
            (
                0x3c9f_0feb,
                "str",
                Q,
                11,
                None,
                WRITEBACK,
                SP,
                -16,
                128,
                (1, 2),
            ),
        ] {
            let b = word.to_le_bytes();
            let (v, next) = d.read(&b, ip, state, true).unwrap();
            assert_eq!(v.is_available(), options != NO_FP);
            assert_eq!((v.mnemonic(), v.modifiers()), (name, mods));
            assert_eq!(d.scan(&b, ip, state, 33, false), Ok((v.summary(33), next)));
            let ops = v.operands();
            assert_eq!(ops[0], Reg(view.reg(rt).unwrap()));
            if let Some(rt2) = pair {
                assert_eq!(ops[1], Reg(view.reg(rt2).unwrap()));
            }
            let Operand::Mem(mem) = ops[1 + usize::from(pair.is_some())] else {
                panic!("expected transfer address");
            };
            assert_eq!((mem.base, mem.displacement, mem.width), (base, disp, width));
            assert_eq!(mem.target, (base == PC).then_some(0));
            if mods == INDEXED {
                assert_eq!((mem.index, mem.scale), (17, 8));
            }
            let i = v.expand();
            assert_eq!((i.effects.reads, i.effects.writes), access);
            assert_eq!(i.operands, ops);
        }
        let b = 0xacc1_07e1u32.to_le_bytes(); // LDP Q1, Q1, [SP], #32
        let v = d.read(&b, ip, state, true).unwrap().0;
        assert!(!v.is_available());
        assert_eq!(v.operands()[..2], [Reg(Q.reg(1).unwrap()); 2]);
        for w in [0xdc00_0000u32, 0x7d80_0000, 0x3c20_0800, 0x3c00_0800] {
            let b = w.to_le_bytes();
            assert_eq!(d.read(&b, ip, state, true), Err(Error::Invalid));
            assert_eq!(d.scan(&b, ip, state, 0, false), Err(Error::Invalid));
        }
    }
}

#[test]
fn fp_transfer_is_outside_scalar_analysis_even_during_an_edit() {
    let b = 0x9c00_003fu32.to_le_bytes(); // LDR Q31, #4
    let mut i = decode(A64, &b, 0, State::default(), true).unwrap().0;
    assert_eq!(scalar64::info(&i), None);
    i.operands[0] = Reg(0);
    assert_eq!(scalar64::info(&i), None);
    assert_eq!(scalar64::info_with_nzcv(&i, 0), None);
}

#[test]
fn indexed_integer_width_scale_and_range_hint() {
    let state = State::default();
    let reader = CompactDecoder::new(A64).unwrap();
    // LDRSB X4, [SP, W17, UXTW], STR WZR, [X30, XZR, LSL #2],
    // LDRSH W9, [X0, W3, SXTW #1], PRFM #23, [SP, X0, SXTX #3].
    for (word, name, data, base, index, shift, width) in [
        (0x38b14be4u32, "ldrsb", Reg(36), SP, 17, 1, 8),
        (0xb83f7bdf, "str", Reg(WZR), 62, XZR, 4, 32),
        (0x78e3d809, "ldrsh", Reg(9), 32, 3, 2, 16),
        (0xf8a0fbf7, "prfm", Imm(23), SP, 32, 8, 0),
    ] {
        let bytes = word.to_le_bytes();
        let (v, next) = reader.read(&bytes, 4, state, true).unwrap();
        assert_eq!((v.mnemonic(), v.modifiers()), (name, INDEXED));
        let operands = v.operands();
        assert_eq!(operands[0], data);
        let Operand::Mem(m) = operands[1] else {
            panic!("missing indexed address")
        };
        assert_eq!(
            (m.base, m.index, m.scale, m.width),
            (base, index, shift, width)
        );
        assert_eq!(operands[2..], [Operand::None; 3]);
        assert_eq!(v.expand().operands, operands);
        assert_eq!(
            reader.scan(&bytes, 4, state, 23, false),
            Ok((v.summary(23), next))
        );
    }
    // A shifted byte index has a distinct code even with an effective scale of 1.
    let a = 0x38b14be4u32.to_le_bytes();
    let b = 0x38b15be4u32.to_le_bytes();
    let a = reader.read(&a, 0, state, true).unwrap().0;
    let b = reader.read(&b, 0, state, true).unwrap().0;
    assert_eq!(a.operands(), b.operands());
    assert_eq!(a.code() ^ b.code(), 1 << 12);
    for extension in [0, ext::RPRFM] {
        let reader = CompactDecoder::new(A64.with_extensions(extension)).unwrap();
        let b = 0xf8a0fbf8u32.to_le_bytes();
        let v = reader.read(&b, 0, state, true).unwrap().0;
        assert_eq!((v.mnemonic(), v.code()), ("rprfm", load::Op::RPRFM.code()));
        assert_eq!(&v.operands()[..2], &[Imm(56), Reg(32)]);
        assert_eq!(v.expand().effects.reads, if extension == 0 { 0 } else { 2 });
        for w in [0xf8a0bbf8u32, 0xb8e04800, 0xf8e04800] {
            let b = w.to_le_bytes();
            assert_eq!(reader.read(&b, 0, state, true), Err(Error::Invalid));
            assert_eq!(reader.scan(&b, 0, state, 1, false), Err(Error::Invalid));
        }
    }
}

#[cfg(feature = "wip-arm32")]
fn thumb_bytes(p: Profile, w: u32) -> [u8; 4] {
    if p.options & BIG_ENDIAN != 0 {
        w.to_be_bytes()
    } else {
        w.rotate_left(16).to_le_bytes()
    }
}

#[cfg(feature = "wip-arm32")]
#[test]
fn saved_state_survives_later_reads() {
    for big in [0, BIG_ENDIAN] {
        let p = THUMB.with_options(M_PROFILE | MVE | big);
        let d = CompactDecoder::new(p).unwrap();
        let pair = thumb_bytes(p, 0xbf18_2001);
        let (_, it) = d.read(&pair, 0, State::default(), true).unwrap();
        assert_eq!(it, State { a: 0x18, b: 0 });
        let (slot, after) = d.read(&pair[2..], 2, it, false).unwrap();
        assert_eq!(after, State::default());
        let vector = thumb_bytes(p, 0xef22_0844);
        let vpt = State { a: 0, b: 8 };
        let (v, after) = d.read(&vector, 4, vpt, false).unwrap();
        assert_eq!(after, State::default());
        assert_eq!(d.scan(&vector, 4, vpt, 2, true), Ok((v.summary(2), after)));
        assert_eq!(v.state(), vpt);
        assert_eq!(predicate_state(&v.expand()), vpt);
        assert_eq!(slot.state(), it);
        assert_eq!(condition(&slot.expand()), Some(1));
        assert_eq!(predicate_state(&slot.expand()), it);
        assert_eq!(slot.len(), 2);
        let both = State { a: 8, b: 8 };
        assert_eq!(d.read(&vector, 4, both, true), Err(Error::Context));
    }
}

#[test]
fn error_order_and_mixed_endian_words() {
    #[cfg(feature = "wip-arm32")]
    for p in [A32, A32.with_options(BIG_ENDIAN)] {
        let d = CompactDecoder::new(p).unwrap();
        let word = 0xeaff_fffeu32;
        let bytes = if p.options == 0 {
            word.to_le_bytes()
        } else {
            word.to_be_bytes()
        };
        let (b, _) = d.read(&bytes, 0xffff_fffc, State::default(), true).unwrap();
        assert_eq!(b.operands()[0], Target(0xffff_fffc));
        assert_eq!(
            d.read(&[], 1, State { a: 1, b: 0 }, false),
            Err(Error::Alignment)
        );
        assert_eq!(
            d.read(&[], 1 << 32, State::default(), false),
            Err(Error::Range)
        );
        assert_eq!(
            d.read(&[], 0, State { a: 8, b: 0 }, false),
            Err(Error::Context)
        );
    }
    assert!(matches!(
        CompactDecoder::new(A64.with_options(BIG_ENDIAN)),
        Err(Error::Profile)
    ));
    #[cfg(feature = "wip-arm32")]
    {
        let t = CompactDecoder::new(THUMB).unwrap();
        let bytes = [0, 0xf0, 0];
        assert_eq!(
            t.read(&bytes, 0, State::default(), false),
            Err(Error::NeedMore(1))
        );
        assert_eq!(
            t.scan(&bytes, 0, State::default(), 0, true),
            Err(Error::Truncated)
        );
    }
}

#[test]
fn storage_budget() {
    assert!(core::mem::size_of::<CompactInstruction<'_>>() <= 40);
    assert_eq!(
        core::mem::size_of::<CompactDecoder>(),
        core::mem::size_of::<Profile>()
    );
}
