//! Frozen LLVM 21.1 examples, Arm alias rules and address relocation.
use varcha_arm::{
    prefetch::{self, Address::*, Hint::*, Op},
    *,
};
use varcha_core::{
    Error, Flow, Memory,
    Operand::{Imm, Mem},
    Profile, State,
};

fn profiles() -> [Profile; 4] {
    [
        A32,
        THUMB,
        A32.with_options(BIG_ENDIAN),
        THUMB.with_options(BIG_ENDIAN),
    ]
}
fn raw(p: Profile, w: u32) -> [u8; 4] {
    if p.options & BIG_ENDIAN != 0 {
        w.to_be_bytes()
    } else if p.mode == 16 {
        w.rotate_left(16).to_le_bytes()
    } else {
        w.to_le_bytes()
    }
}

#[cfg(feature = "format")]
fn text(i: &varcha_core::Instruction<'_>, explicit: bool) -> String {
    use varcha_core::printing::{Options, Printer};
    let mut out = String::new();
    let options = Options {
        no_aliases: explicit,
        ..Options::default()
    };
    render(i, &mut Printer::new(&mut out, options, None, None)).unwrap();
    out
}

#[test]
fn three_hints_and_all_address_roles() {
    for p in profiles() {
        let t = p.mode == 16;
        let ip = if t { 0x1002 } else { 0x1000 };
        for (arm, thumb, hint, address, read, _name) in [
            (
                0xf552_f020,
                0xf812_fc20,
                Pld,
                Immediate {
                    base: 2,
                    displacement: -32,
                },
                4,
                "pld [r2, #-32]",
            ),
            (
                0xf5d2_f420,
                0xf892_f420,
                Pld,
                Immediate {
                    base: 2,
                    displacement: 1056,
                },
                4,
                "pld [r2, #1056]",
            ),
            (
                0xf592_f420,
                0xf8b2_f420,
                Pldw,
                Immediate {
                    base: 2,
                    displacement: 1056,
                },
                4,
                "pldw [r2, #1056]",
            ),
            (
                0xf452_f020,
                0xf912_fc20,
                Pli,
                Immediate {
                    base: 2,
                    displacement: -32,
                },
                4,
                "pli [r2, #-32]",
            ),
            (
                0xf4d2_f420,
                0xf992_f420,
                Pli,
                Immediate {
                    base: 2,
                    displacement: 1056,
                },
                4,
                "pli [r2, #1056]",
            ),
            (
                0xf55f_f420,
                0xf81f_f420,
                Pld,
                Literal {
                    target: if t { 0xbe4 } else { 0xbe8 },
                },
                1 << 15,
                "pld [pc, #-1056]",
            ),
            (
                0xf45f_f020,
                0xf91f_f020,
                Pli,
                Literal {
                    target: if t { 0xfe4 } else { 0xfe8 },
                },
                1 << 15,
                "pli [pc, #-32]",
            ),
            (
                0xf7d2_f100,
                0xf812_f020,
                Pld,
                Register {
                    base: 2,
                    index: 0,
                    subtract: false,
                    shift: Shift32::Lsl,
                    amount: 2,
                },
                5,
                "pld [r2, r0, lsl #2]",
            ),
            (
                0xf792_f100,
                0xf832_f020,
                Pldw,
                Register {
                    base: 2,
                    index: 0,
                    subtract: false,
                    shift: Shift32::Lsl,
                    amount: 2,
                },
                5,
                "pldw [r2, r0, lsl #2]",
            ),
            (
                0xf6d2_f100,
                0xf912_f020,
                Pli,
                Register {
                    base: 2,
                    index: 0,
                    subtract: false,
                    shift: Shift32::Lsl,
                    amount: 2,
                },
                5,
                "pli [r2, r0, lsl #2]",
            ),
        ] {
            let bytes = raw(p, if t { thumb } else { arm });
            let (i, next) = decode(p, &bytes, ip, State::default(), true).unwrap();
            let op = Op { hint, address };
            assert_eq!(next, State::default());
            assert_eq!((i.flow, i.advance), (Flow::Next, 4));
            assert_eq!(op.code(p), Some(i.code));
            assert_eq!(
                prefetch::info(&i),
                Some(prefetch::Info {
                    op,
                    gpr_read: read,
                    negative_zero: false
                })
            );
            assert_eq!(
                (
                    i.effects.reads,
                    i.effects.writes,
                    i.effects.read,
                    i.effects.written
                ),
                (0, 0, 0, 0)
            );
            assert!(matches!(
                i.operands[0],
                Mem(Memory {
                    width: 0,
                    scale: 0,
                    ..
                })
            ));
            if matches!(address, Register { .. }) {
                assert_ne!(i.modifiers & INDEXED, 0);
                assert_eq!(&i.operands[1..3], &[Imm(0), Imm(2)]);
            }
            #[cfg(feature = "format")]
            assert_eq!(text(&i, false), _name);
            #[cfg(feature = "asm")]
            {
                let built = op.assemble(p, ip).unwrap();
                assert_eq!((built.operands, built.modifiers), (i.operands, i.modifiers));
                let mut out = [0; 4];
                encode(&built, ip, &mut out).unwrap();
                assert_eq!(out, bytes);
            }
            for len in 0..4 {
                assert!(decode(p, &bytes[..len], ip, State::default(), true).is_err());
            }
        }
    }
}

#[test]
fn shifter_carry_pc_and_m_profile() {
    for (word, _name, c) in [
        (0xf652_f060, "pli [r2, -r0, rrx]", CF),
        (0xf752_f060, "pld [r2, -r0, rrx]", CF),
        (0xf712_f060, "pldw [r2, -r0, rrx]", CF),
        (0xf712_f420, "pldw [r2, -r0, lsr #8]", 0),
        (0xf752_f040, "pld [r2, -r0, asr #32]", 0),
        (0xf652_f020, "pli [r2, -r0, lsr #32]", 0),
    ] {
        let bytes = raw(A32, word);
        let (i, _) = decode(A32, &bytes, 0, State::default(), true).unwrap();
        assert_eq!(i.effects.read, c);
        assert_ne!(i.modifiers & SUBTRACT_INDEX, 0);
        #[cfg(feature = "format")]
        assert_eq!(text(&i, false), _name);
        #[cfg(feature = "asm")]
        assert_eq!(recondition(&i, Condition32::Ne), Err(Error::Operand));
    }
    for word in [0xf75f_f001, 0xf65f_f001] {
        let bytes = raw(A32, word);
        let (i, _) = decode(A32, &bytes, 0, State::default(), true).unwrap();
        assert_eq!(prefetch::info(&i).unwrap().gpr_read, 0x8002);
        assert_eq!(check_move(&i), Err(Error::Context));
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 4, &mut [0; 4]), Err(Error::Context));
    }
    let m = THUMB.with_options(M_PROFILE);
    for (p, w) in [
        (A32, 0xf71f_f001),
        (A32, 0xf710_f00f),
        (A32, 0xf51f_f000),
        (THUMB, 0xf83f_f020),
        (THUMB, 0xf812_f00f),
        (THUMB, 0xf812_f800),
        (m, 0xf910_f00d),
    ] {
        assert_eq!(
            decode(p, &raw(p, w), 0, State::default(), true),
            Err(Error::Invalid),
            "{w:08x}"
        );
    }
    assert!(decode(THUMB, &raw(THUMB, 0xf910_f00d), 0, State::default(), true).is_ok());
    // Rt != 15 is a real load and retains its width and read effect.
    for w in [0xf892_1420, 0xf8b2_1420, 0xf992_1420] {
        let bytes = raw(THUMB, w);
        let (i, _) = decode(THUMB, &bytes, 0, State::default(), true).unwrap();
        assert_eq!(prefetch::info(&i), None);
        assert_ne!(i.effects.reads, 0);
    }
}

#[test]
fn hints_are_it_members() {
    let (prefix, s) = decode(THUMB, &[0x0c, 0xbf], 0x1000, State::default(), true).unwrap();
    let (a, t) = decode(THUMB, &[0x1f, 0xf8, 0x20, 0xf0], 0x1002, s, true).unwrap();
    let (b, next) = decode(THUMB, &[0x32, 0xf8, 0x20, 0xf0], 0x1006, t, true).unwrap();
    assert_eq!(
        (condition(&a), condition(&b), next),
        (Some(0), Some(1), State::default())
    );
    assert_eq!((a.effects.read, b.effects.read), (ZF, ZF));
    assert_eq!(check_move(&a), Err(Error::Context));
    assert_eq!(
        decode(
            THUMB.with_options(M_PROFILE | MVE),
            a.bytes,
            a.ip,
            State { a: 0, b: 8 },
            true
        ),
        Err(Error::Context)
    );
    #[cfg(feature = "format")]
    {
        assert_eq!(text(&a, false), "pldeq [pc, #-32]");
        assert_eq!(text(&b, false), "pldwne [r2, r0, lsl #2]");
    }
    #[cfg(feature = "asm")]
    {
        let built = Op::of(&a).unwrap().assemble_thumb(THUMB, a.ip, s).unwrap();
        assert_eq!(built.modifiers, a.modifiers);
        assert_eq!(built.operands, a.operands);
    }
    assert_eq!(prefix.advance, 2);
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 10];
        assert_eq!(encode_group(&[prefix, a, b], 0x1002, &mut out), Ok(10));
        assert_eq!(
            out,
            [0x0c, 0xbf, 0x1f, 0xf8, 0x24, 0xf0, 0x32, 0xf8, 0x20, 0xf0]
        );
        assert_eq!(
            encode_group(&[prefix, a], 0x1002, &mut out),
            Err(Error::Context)
        );
    }
}

#[test]
#[cfg(feature = "encode")]
fn decoded_minus_zero_literal_wrap_and_range() {
    for p in profiles() {
        let t = p.mode == 16;
        let ip = if t { 0xffff_fffe } else { 0xffff_fff8 };
        for (arm, thumb, _name) in [
            (0xf55f_f000, 0xf81f_f000, "pld [pc, #-0]"),
            (0xf45f_f000, 0xf91f_f000, "pli [pc, #-0]"),
            (0xf512_f000, 0xf832_fc00, "pldw [r2, #-0]"),
        ] {
            let bytes = raw(p, if t { thumb } else { arm });
            let (mut i, _) = decode(p, &bytes, ip, State::default(), true).unwrap();
            let info = prefetch::info(&i).unwrap();
            assert!(info.negative_zero);
            #[cfg(feature = "format")]
            assert_eq!(text(&i, false), _name);
            let mut out = [0; 4];
            encode(&i, ip, &mut out).unwrap();
            assert_eq!(out, bytes);
            #[cfg(feature = "asm")]
            {
                let fresh = info.op.assemble(p, ip).unwrap();
                assert!(!prefetch::info(&fresh).unwrap().negative_zero);
                assert_eq!(fresh.operands, i.operands);
                encode(&fresh, ip, &mut out).unwrap();
                assert_ne!(out, bytes);
            }
            if info.op.hint == Pldw {
                continue;
            }
            assert_eq!(info.op.address, Literal { target: 0 });
            let dest = if t { 0x0ffa } else { 0x0ff4 };
            assert_eq!(encode(&i, dest, &mut []), Err(Error::Capacity(4)));
            encode(&i, dest, &mut out).unwrap();
            let (moved, _) = decode(p, &out, dest, State::default(), true).unwrap();
            assert_eq!(Op::of(&moved), Some(info.op));
            assert_eq!(encode(&i, dest + 4, &mut []), Err(Error::Range));
            let Mem(ref mut m) = i.operands[0] else {
                panic!()
            };
            m.target = Some(4095);
            encode(&i, ip, &mut out).unwrap();
            assert_eq!(out, raw(p, if t { thumb } else { arm } | 0x0080_0fff));
            let Mem(ref mut m) = i.operands[0] else {
                panic!()
            };
            m.target = Some(1u64 << 32);
            assert_eq!(encode(&i, ip, &mut out), Err(Error::Range));
        }
    }
}

#[test]
#[cfg(feature = "asm")]
fn checked_edits_and_address_legality() {
    for p in profiles() {
        let t = p.mode == 16;
        let immediate = |base, displacement| {
            Op {
                hint: Pldw,
                address: Immediate { base, displacement },
            }
            .assemble(p, 0)
        };
        let reg = |base, index, subtract, shift, amount| {
            Op {
                hint: Pldw,
                address: Register {
                    base,
                    index,
                    subtract,
                    shift,
                    amount,
                },
            }
            .assemble(p, 0)
        };
        for bad in [
            immediate(15, 0),
            immediate(2, 4096),
            immediate(1, if t { -256 } else { -4096 }),
            reg(15, 3, false, Shift32::Lsl, 0),
            reg(0, 15, false, Shift32::Lsl, 0),
            reg(0, 2, false, Shift32::Lsl, if t { 4 } else { 32 }),
            reg(4, 3, false, Shift32::Lsr, 0),
            Op {
                hint: Pldw,
                address: Literal { target: 0 },
            }
            .assemble(p, 0),
        ] {
            assert!(bad.is_err());
        }
        if t {
            assert!(reg(4, 1, true, Shift32::Lsl, 0).is_err());
            assert!(reg(4, 1, false, Shift32::Ror, 0).is_err());
        }
        let mut i = immediate(0, 4095).unwrap();
        let Mem(ref mut m) = i.operands[0] else {
            panic!()
        };
        m.displacement = if t { -255 } else { -4095 };
        m.base = 14;
        let mut out = [0; 4];
        encode(&i, 0, &mut out).unwrap();
        assert_eq!(out, raw(p, if t { 0xf83e_fcff } else { 0xf51e_ffff }));
        let saved = out;
        let Mem(m) = i.operands[0] else { panic!() };
        for bad in [
            Memory { width: 8, ..m },
            Memory { scale: 2, ..m },
            Memory {
                target: Some(1),
                ..m
            },
            Memory {
                base: u16::MAX,
                ..m
            },
            Memory { index: 4, ..m },
        ] {
            i.operands[0] = Mem(bad);
            assert_eq!(prefetch::info(&i), None);
            assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
            assert_eq!(out, saved);
        }
        let mut i = reg(0, 1, false, Shift32::Lsl, 3).unwrap();
        i.operands[2] = Imm(u64::MAX);
        assert!(encode(&i, 0, &mut out).is_err());
        assert_eq!(out, saved);
    }
}

#[test]
#[cfg(all(feature = "format", feature = "asm"))]
fn preferred_adr_and_explicit_pc_arithmetic() {
    use varcha_core::Operand::{Reg, Target as To};
    for p in profiles() {
        let t = p.mode == 16;
        let ip = if t { 0x1002 } else { 0x1000 };
        for (a, w, arm_alias, thumb_alias, arm_explicit, thumb_explicit) in [
            (
                0xe28f_100c,
                0xf20f_010c,
                "adr r1, 0x1014",
                "adr.w r1, 0x1010",
                "add r1, pc, #12",
                "addw r1, pc, #12",
            ),
            (
                0xe24f_100c,
                0xf2af_010c,
                "adr r1, 0xffc",
                "adr.w r1, 0xff8",
                "sub r1, pc, #12",
                "subw r1, pc, #12",
            ),
            (
                0xe24f_1000,
                0xf2af_0100,
                "sub r1, pc, #0",
                "subw r1, pc, #0",
                "sub r1, pc, #0",
                "subw r1, pc, #0",
            ),
        ] {
            let bytes = raw(p, if t { w } else { a });
            let (i, _) = decode(p, &bytes, ip, State::default(), true).unwrap();
            assert_eq!(text(&i, false), if t { thumb_alias } else { arm_alias });
            assert_eq!(
                text(&i, true),
                if t { thumb_explicit } else { arm_explicit }
            );
            let To(target) = i.operands[1] else { panic!() };
            let built = if t {
                thumb_imm::assemble(
                    p,
                    ip,
                    State::default(),
                    thumb_imm::Op::Adr,
                    &[Reg(1), To(target)],
                )
                .unwrap()
            } else {
                adr32(p, ip, Condition32::Al, 1, target as u32).unwrap()
            };
            assert_eq!(built.operands, i.operands);
            let mut out = [0; 4];
            encode(&i, ip, &mut out).unwrap();
            assert_eq!(out, bytes);
            encode(&i, ip + 16, &mut out).unwrap();
            let (moved, _) = decode(p, &out, ip + 16, State::default(), true).unwrap();
            assert_eq!(moved.operands, i.operands);
        }
    }
    let bytes = 0x924f_2492u32.to_le_bytes();
    let (a, _) = decode(A32, &bytes, 0, State::default(), true).unwrap();
    assert_eq!(text(&a, true), "subls r2, pc, #2449473536");
    assert_eq!(a.effects.read, CF | ZF);
    assert_eq!(adr32(THUMB, 0, Condition32::Al, 2, 8), Err(Error::Profile));
    assert_eq!(adr32(A32, 0, Condition32::Al, 15, 8), Err(Error::Operand));
    assert_eq!(
        adr32(A32, 0, Condition32::Al, 1, 0x2356_7890),
        Err(Error::Range)
    );
    let i = adr32(A32, 0xffff_fffc, Condition32::Ne, 2, 0xffff_fff8).unwrap();
    assert_eq!(text(&i, true), "subne r2, pc, #12");
    let bytes = 0xe24f_1104u32.to_le_bytes();
    let (i, _) = decode(A32, &bytes, 0, State::default(), true).unwrap();
    assert_eq!(text(&i, true), "sub r1, pc, #4, #2");
    let mut out = [0; 4];
    encode(&i, 0, &mut out).unwrap();
    assert_eq!(out, bytes);
}

#[test]
#[cfg(feature = "asm")]
fn all_immediate_fields_including_literal_collisions() {
    let mut count = 0usize;
    for order in [0, BIG_ENDIAN] {
        for p in [
            A32.with_options(order),
            THUMB.with_options(order),
            THUMB.with_options(order | M_PROFILE),
        ] {
            let thumb = p.mode == 16;
            let ip = if thumb { 0x1002 } else { 0x1000 };
            let pc: u32 = if thumb { 0x1004 } else { 0x1008 };
            for (hint, arm, t32) in [
                (Pld, 0xf550_f000, 0xf810_f000),
                (Pldw, 0xf510_f000, 0xf830_f000),
                (Pli, 0xf450_f000, 0xf910_f000),
            ] {
                for base in [2u8, 15] {
                    if base == 15 && hint == Pldw {
                        continue;
                    }
                    for subtract in [false, true] {
                        let narrow = thumb && subtract && base != 15;
                        let max = if narrow { 255 } else { 4095 };
                        for imm in 0..=max {
                            let w = if thumb { t32 } else { arm }
                                | u32::from(base) << 16
                                | u32::from(!subtract) << 23
                                | if narrow { 0xc00 } else { 0 }
                                | imm;
                            let bytes = raw(p, w);
                            let (i, _) = decode(p, &bytes, ip, State::default(), true).unwrap();
                            let delta = if subtract { -(imm as i16) } else { imm as i16 };
                            let address = if base == 15 {
                                Literal {
                                    target: pc.wrapping_add_signed(i32::from(delta)),
                                }
                            } else {
                                Immediate {
                                    base,
                                    displacement: delta,
                                }
                            };
                            let op = Op { hint, address };
                            let info = prefetch::info(&i).unwrap();
                            assert_eq!(info.op, op);
                            assert_eq!(info.negative_zero, subtract && imm == 0);
                            let mut out = [0; 4];
                            encode(&i, ip, &mut out).unwrap();
                            assert_eq!(out, bytes);
                            let typed = op.assemble(p, ip).unwrap();
                            encode(&typed, ip, &mut out).unwrap();
                            assert_eq!(out != bytes, info.negative_zero);
                            count += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(count, 199_680);
}

#[test]
#[cfg(feature = "asm")]
fn adr_all_rotations_and_thumb_payloads() {
    use varcha_core::Operand::{Reg, Target as To};
    for p in profiles() {
        let t = p.mode == 16;
        let ip = if t { 0x1002 } else { 0x1000 };
        let pc: u32 = if t { 0x1004 } else { 0x1008 };
        for subtract in [true, false] {
            for imm in 0..=4095u32 {
                let (w, value) = if t {
                    let base = if subtract { 0xf2af_0100 } else { 0xf20f_0100 };
                    (
                        base | (imm & 2048) << 15 | (imm & 1792) << 4 | imm & 255,
                        imm,
                    )
                } else {
                    let base = if subtract { 0xe24f_1000 } else { 0xe28f_1000 };
                    (base | imm, (imm & 255).rotate_right(imm >> 8 << 1))
                };
                let bytes = raw(p, w);
                let (i, _) = decode(p, &bytes, ip, State::default(), true).unwrap();
                let target = if subtract {
                    pc.wrapping_sub(value)
                } else {
                    pc.wrapping_add(value)
                };
                let ops = [Reg(1), To(target.into())];
                assert_eq!(i.operands(), ops);
                let mut out = [0; 4];
                encode(&i, ip, &mut out).unwrap();
                assert_eq!(out, bytes);
                let typed = if t {
                    thumb_imm::assemble(p, ip, State::default(), thumb_imm::Op::Adr, &ops).unwrap()
                } else {
                    adr32(p, ip, Condition32::Al, 1, target).unwrap()
                };
                assert_eq!(typed.operands, i.operands);
            }
        }
    }
}
