//! Frozen LLVM MC examples and architectural boundary checks for VLDn/VSTn.
use varcha_arm::{
    structure::{self, Kind::*, Op, Update},
    *,
};
use varcha_core::{
    Error, Flow, Memory,
    Operand::{self, Imm, Mem, Reg},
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
    let t = if p.mode == 16 {
        0xf900_0000 | (w & 0x00ff_ffff)
    } else {
        w
    };
    if p.options & BIG_ENDIAN != 0 {
        t.to_be_bytes()
    } else if p.mode == 16 {
        t.rotate_left(16).to_le_bytes()
    } else {
        t.to_le_bytes()
    }
}

#[test]
fn lists_offsets_and_physical_registers() {
    use Update::{Immediate, Register};
    for p in profiles() {
        for (word, op, _text, bytes, vector_read, vector_written, gpr_read, gpr_written) in [
            (
                0xf421835d,
                Op::multiple(true, 2, 16, 4, 1, 64, Immediate),
                "vld2.16 {d8, d9, d10, d11}, [r1:64]!",
                32,
                0,
                0xf00,
                2,
                2,
            ),
            (
                0xf4010acd,
                Op::multiple(false, 1, 64, 2, 1, 0, Immediate),
                "vst1.64 {d0, d1}, [r1]!",
                16,
                3,
                0,
                2,
                2,
            ),
            (
                0xf40e190e,
                Op::multiple(false, 2, 8, 2, 2, 0, Register),
                "vst2.8 {d1, d3}, [lr], lr",
                16,
                10,
                0,
                1 << 14,
                1 << 14,
            ),
            (
                0xf42e69ae,
                Op::multiple(true, 2, 32, 2, 2, 128, Register),
                "vld2.32 {d6, d8}, [lr:128], lr",
                16,
                0,
                0x140,
                1 << 14,
                1 << 14,
            ),
            (
                0xf4a18be0,
                Op::lane(true, 4, 32, 2, 128, Register),
                "vld4.32 {d8[1], d10[1], d12[1], d14[1]}, [r1:128], r0",
                16,
                0x5500,
                0x5500,
                3,
                2,
            ),
            (
                0xf4cd96ee,
                Op::lane(false, 3, 16, 2, 0, Register),
                "vst3.16 {d25[3], d27[3], d29[3]}, [sp], lr",
                6,
                0x2a000000,
                0,
                0x6000,
                0x2000,
            ),
            (
                0xf4a0083d,
                Op::lane(true, 1, 32, 1, 32, Immediate),
                "vld1.32 {d0[0]}, [r0:32]!",
                4,
                1,
                1,
                1,
                1,
            ),
            (
                0xf4a18fff,
                Op::replicate(4, 32, 4, 2, 128, Update::None),
                "vld4.32 {d8[], d10[], d12[], d14[]}, [r1:128]",
                16,
                0,
                0x5500,
                2,
                0,
            ),
            (
                0xf4a18c7d,
                Op::replicate(1, 16, 2, 1, 16, Immediate),
                "vld1.16 {d8[], d9[]}, [r1:16]!",
                2,
                0,
                0x300,
                2,
                2,
            ),
            (
                0xf4a11d6f,
                Op::replicate(2, 16, 2, 2, 0, Update::None),
                "vld2.16 {d1[], d3[]}, [r1]",
                4,
                0,
                10,
                2,
                0,
            ),
        ] {
            let op = op.unwrap();
            let raw = raw(p, word);
            let (i, state) = decode(p, &raw, 0, State::default(), true).unwrap();
            assert!(i.available);
            assert_eq!(i.flow, Flow::Next);
            assert_eq!(state, State::default());
            assert_eq!(Op::of(&i), Some(op));
            assert_eq!(i.code, op.code(p));
            assert_eq!(Op::from_code(op.code(THUMB)), Some(op));
            assert_eq!(Op::from_code(op.code(A32)), Some(op));
            let m = structure::info(&i).unwrap();
            assert_eq!(m.register_mask, vector_read | vector_written);
            assert_eq!(m.transfer_bytes, bytes);
            let list = simd::effects(&i).unwrap();
            assert_eq!(
                list,
                simd::Effects {
                    vector_read,
                    vector_written,
                    gpr_read,
                    gpr_written
                }
            );
            assert_eq!(
                i.effects.reads,
                if m.load {
                    if m.kind == Lane { 5 } else { 4 }
                } else {
                    1
                }
            );
            assert_eq!(i.effects.writes, if m.load { 1 } else { 4 });
            let Mem(mem) = i.operands[2] else { panic!() };
            assert_eq!(mem.width, 8 * u16::from(bytes));
            assert_eq!(
                op.memory(
                    mem.base as u8,
                    (m.update == Register).then_some((word & 15) as u8)
                ),
                Ok(mem)
            );
            assert_eq!(
                mem.displacement,
                if m.update == Immediate {
                    bytes.into()
                } else {
                    0
                }
            );
            assert_eq!(mem.scale, u8::from(m.update == Register));
            assert_eq!(
                i.modifiers,
                match m.update {
                    Update::None => 0,
                    Immediate => WRITEBACK | POST_INDEX,
                    Register => WRITEBACK | POST_INDEX | INDEXED,
                }
            );
            assert_eq!(i.operands().len(), if m.kind == Lane { 4 } else { 3 });
            assert_eq!(check_move(&i), Ok(()));
            assert!(neon::Op::of(&i).is_none());
            #[cfg(feature = "format")]
            {
                let mut out = String::new();
                format(&i, Default::default(), &mut out).unwrap();
                assert_eq!(out, _text);
            }
            #[cfg(feature = "encode")]
            {
                let mut dst = [0; 4];
                assert_eq!(encode(&i, 0, &mut []), Err(Error::Capacity(4)));
                assert_eq!(encode(&i, 0xfffc, &mut dst), Ok(4));
                assert_eq!(dst, raw);
            }
            for n in 0..4 {
                assert!(matches!(
                    decode(p, &raw[..n], 0, State::default(), false),
                    Err(Error::NeedMore(_))
                ));
                assert_eq!(
                    decode(p, &raw[..n], 0, State::default(), true),
                    Err(Error::Truncated)
                );
            }
        }
    }
}

fn first_registers(op: Op, mut expected: structure::Info) {
    let mask = (0..expected.registers).fold(0u64, |m, r| m | 1u64 << (r * expected.stride));
    let lane = expected.kind == Lane;
    for first in 0..32 {
        let physical = mask << first;
        for p in [A32, THUMB] {
            let word = op.code(A32) | (first & 15) << 12 | (first & 16) << 18;
            let bytes = raw(p, word);
            let decoded = decode(p, &bytes, 0, State::default(), true);
            if physical > u64::from(u32::MAX) {
                assert_eq!(decoded, Err(Error::Invalid));
                continue;
            }
            let i = decoded.unwrap().0;
            expected.register_mask = physical as u32;
            assert_eq!(structure::info(&i), Some(expected));
            let backing = simd::effects(&i).unwrap();
            assert_eq!(
                backing.vector_written,
                if expected.load { physical as u32 } else { 0 }
            );
            assert_eq!(
                backing.vector_read,
                if !expected.load || lane {
                    physical as u32
                } else {
                    0
                }
            );
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 4];
                assert_eq!(encode(&i, 0, &mut out), Ok(4));
                assert_eq!(out, bytes);
            }
        }
    }
}

fn candidates(mut check: impl FnMut(Op, structure::Info)) {
    for update in [Update::None, Update::Immediate, Update::Register] {
        for load in [false, true] {
            for fields in 1..=4 {
                for bits in [8, 16, 32, 64] {
                    for stride in [1, 2] {
                        for align in [0, 16, 32, 64, 128, 256] {
                            let mut emit = |kind, registers, op| {
                                let transfer_bytes = if kind == Multiple {
                                    registers * 8
                                } else {
                                    fields * (bits / 8)
                                };
                                check(
                                    op,
                                    structure::Info {
                                        kind,
                                        update,
                                        load,
                                        fields,
                                        element_bits: bits,
                                        registers,
                                        stride,
                                        alignment_bits: align,
                                        transfer_bytes,
                                        register_mask: 0,
                                    },
                                );
                            };
                            if let Ok(op) = Op::lane(load, fields, bits, stride, align, update) {
                                emit(Lane, fields, op)
                            }
                            for count in 1..=4 {
                                if let Ok(op) =
                                    Op::multiple(load, fields, bits, count, stride, align, update)
                                {
                                    emit(Multiple, count, op)
                                }
                                if load
                                    && let Ok(op) =
                                        Op::replicate(fields, bits, count, stride, align, update)
                                {
                                    emit(Replicate, count, op)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
#[test]
fn all_typed_selectors_and_all_first_registers() {
    let mut keys = std::collections::BTreeSet::new();
    let mut shapes = [0usize; 3];
    candidates(|op, expected| {
        assert!(keys.insert(op.code(A32)));
        shapes[expected.kind as usize] += 1;
        first_registers(op, expected)
    });
    assert_eq!(keys.len(), 978);
    assert_eq!(shapes, [660, 192, 126]);
}

#[test]
fn it_members_move_as_a_group() {
    let prefix = [0x18, 0xbf];
    let (_it, state) = decode(THUMB, &prefix, 0, State::default(), true).unwrap();
    let raw = [0x8d, 0xf9, 0x10, 0x03];
    let (i, next) = decode(THUMB, &raw, 2, state, true).unwrap();
    assert_eq!(next, State::default());
    assert_eq!(condition(&i), Some(1));
    assert_eq!(i.effects.read, ZF);
    assert_eq!(
        i.modifiers & (WRITEBACK | POST_INDEX | INDEXED),
        WRITEBACK | POST_INDEX | INDEXED
    );
    assert_eq!(check_move(&i), Err(Error::Context));
    assert_eq!(
        Op::of(&i),
        Some(Op::lane(false, 4, 8, 1, 32, Update::Register).unwrap())
    );
    #[cfg(feature = "format")]
    {
        let mut text = String::new();
        format(&i, Default::default(), &mut text).unwrap();
        assert_eq!(text, "vst4ne.8 {d0[0], d1[0], d2[0], d3[0]}, [sp:32], r0");
    }
    #[cfg(feature = "asm")]
    {
        let copy =
            structure::assemble_thumb(THUMB, 2, state, Op::of(&i).unwrap(), i.operands()).unwrap();
        assert_eq!(i.effects, copy.effects);
        assert_eq!(i.modifiers, copy.modifiers);
        let mut dst = [0; 6];
        assert_eq!(encode_group(&[_it, copy], 128, &mut dst), Ok(6));
        assert_eq!(dst, [0x18, 0xbf, 0x8d, 0xf9, 0x10, 0x03]);
    }
}

#[test]
fn selector_restrictions() {
    use Update::Immediate;
    for op in [
        Op::multiple(true, 1, 16, 2, 2, 0, Immediate),
        Op::multiple(false, 2, 32, 4, 2, 128, Immediate),
        Op::multiple(true, 4, 8, 2, 1, 256, Immediate),
        Op::multiple(true, 3, 16, 3, 1, 128, Immediate),
        Op::lane(true, 1, 0, 1, 0, Immediate),
        Op::lane(true, 0, 8, 1, 0, Immediate),
        Op::lane(false, 2, 8, 2, 0, Immediate),
        Op::lane(false, 1, 16, 2, 0, Immediate),
        Op::lane(false, 1, 32, 1, 16, Immediate),
        Op::lane(false, 1, 64, 1, 0, Immediate),
        Op::replicate(1, 8, 2, 1, 8, Immediate),
        Op::replicate(2, 32, 4, 1, 0, Immediate),
        Op::replicate(3, 8, 3, 2, 16, Immediate),
        Op::replicate(4, 64, 4, 1, 128, Immediate),
        Op::replicate(255, 255, 255, 255, 65535, Immediate),
    ] {
        assert_eq!(op, Err(Error::Operand))
    }
    let reg = Op::lane(true, 4, 32, 2, 128, Update::Register).unwrap();
    assert_eq!(reg.code(A32), 0xf4a00b60);
    assert_eq!(reg.code(THUMB), 0xf9a00b60);
    for idx in [None, Some(13), Some(15), Some(255)] {
        assert_eq!(reg.memory(1, idx), Err(Error::Operand));
    }
    assert_eq!(reg.memory(15, Some(0)), Err(Error::Operand));
    let fixed = Op::replicate(1, 16, 2, 1, 16, Immediate).unwrap();
    assert_eq!(fixed.memory(1, Some(0)), Err(Error::Operand));
    assert_eq!(fixed.code(A32), 0xf4a00c7d);
    let multi = Op::multiple(true, 2, 16, 4, 1, 64, Immediate).unwrap();
    assert_eq!(multi.code(A32), 0xf420035d);
}

#[cfg(feature = "asm")]
#[test]
fn typed_reconstruction_and_editing() {
    for p in profiles() {
        let op = Op::lane(true, 4, 32, 2, 128, Update::Register).unwrap();
        let mem = op.memory(1, Some(0)).unwrap();
        assert_eq!(
            mem,
            Memory {
                base: 1,
                index: 0,
                scale: 1,
                width: 128,
                ..Default::default()
            }
        );
        let d = Reg(FpView::D.reg(8).unwrap());
        let ops = [d, Imm(4), Mem(mem), Imm(1)];
        let i = structure::assemble(p, 0, op, &ops).unwrap();
        let original = raw(p, 0xf4a18be0);
        let mut dst = [0; 4];
        assert_eq!(encode(&i, 0, &mut dst), Ok(4));
        assert_eq!(dst, original);
        // Keep the address mode and element width while changing D start,
        // lane, base and post-index to the maximum supported values.
        let mut edit = decode(p, &original, 0, State::default(), true).unwrap().0;
        edit.operands[0] = Reg(313);
        edit.operands[2] = Mem(op.memory(14, Some(14)).unwrap());
        edit.operands[3] = Imm(0);
        assert_eq!(encode(&edit, 4, &mut dst), Ok(4));
        assert_eq!(dst, raw(p, 0xf4ee9b6e));
        assert_eq!(structure::info(&edit).unwrap().register_mask, 0xaa00_0000);
        for (n, bad) in [
            (0, Reg(314)),
            (0, Reg(161)),
            (1, Imm(3)),
            (1, Imm(u64::MAX)),
            (2, Mem(Memory { base: 15, ..mem })),
            (2, Mem(Memory { index: 13, ..mem })),
            (2, Mem(Memory { index: 15, ..mem })),
            (2, Mem(Memory { width: 32, ..mem })),
            (2, Mem(Memory { scale: 0, ..mem })),
            (
                2,
                Mem(Memory {
                    displacement: 16,
                    ..mem
                }),
            ),
            (
                2,
                Mem(Memory {
                    target: Some(0),
                    ..mem
                }),
            ),
            (3, Imm(2)),
            (3, Imm(u64::MAX)),
            (4, Imm(0)),
        ] {
            let mut j = i;
            j.operands[n] = bad;
            let mut out = [0xcc; 4];
            assert_eq!(structure::info(&j), None);
            assert_eq!(simd::effects(&j), None);
            assert!(structure::assemble(p, 0, op, j.operands()).is_err());
            assert!(encode(&j, 0, &mut out).is_err());
            assert_eq!(out, [0xcc; 4]);
        }
        let mut j = i;
        j.modifiers ^= INDEXED;
        assert_eq!(structure::info(&j), None);
        assert_eq!(encode(&j, 0, &mut dst), Err(Error::Operand));
    }
}

#[cfg(feature = "format")]
#[test]
fn operand_links_follow_lists_lanes_and_post_index() {
    use varcha_core::printing::{Printer, Role};
    for (word, slots) in [
        (0xf4a18be0, &[0, 3, 1, 3, 1, 3, 1, 3, 2, 2, 2][..]),
        (0xf421835d, &[0, 1, 1, 1, 2, 2]),
        (0xf4a18fff, &[0, 1, 1, 1, 2, 2]),
        (0xf3bc5be5, &[0, 1, 2, 2, 2, 3]), // VTBX table
        (0xf3d402ef, &[0, 1, 2, 3]),       // VMLAL by lane
        (0xee320a20, &[0, 1, 2]),          // scalar VFP
        (0xecb10b08, &[0, 1, 2, 2, 2]),    // VLDMIA list
    ] {
        let bytes = raw(A32, word);
        let i = decode(A32, &bytes, 0, State::default(), true).unwrap().0;
        let mut out = String::new();
        let mut observed = Vec::new();
        render(
            &i,
            &mut Printer::new(
                &mut out,
                Default::default(),
                None,
                Some(&mut |part| {
                    if matches!(part.role, Role::Register | Role::Index | Role::Immediate) {
                        observed.push(part.operand.unwrap());
                    }
                }),
            ),
        )
        .unwrap();
        assert_eq!(observed, slots, "{out}");
    }
}

#[test]
fn boundaries_and_profile_gates() {
    for p in profiles() {
        for word in [
            0xf42f070f, // PC base
            0xf4210b0f, // reserved multiple type
            0xf42104cf, // 64-bit, three fields
            0xf421062f, // 128-bit alignment with three D registers
            0xf421083f, // 256-bit alignment with two D registers
            0xf4a1001f, // VLD1.8 lane with alignment bit
            0xf4a1042f, // VLD1.16 lane with stride bit
            0xf4a1081f, // VLD1.32 partial alignment encoding
            0xf4a1092f, // VLD2.32 lane with reserved bit
            0xf4a10a1f, // VLD3.32 lane with alignment bit
            0xf4a10b3f, // VLD4.32 lane with alignment 11
            0xf4a10c1f, // VLD1.8 replicate with explicit alignment
            0xf4a10fcf, // VLD4 special size needs alignment flag
            0xf4810c0f, // replication is load-only
            0xf461a10f, // D26,D28,D30,D32
            0xf4e1fc2f, // D31,D32
            0xf4e1c66f, // D28[1],D30[1],D32[1]
        ] {
            assert_eq!(
                decode(p, &raw(p, word), 0, State::default(), true),
                Err(Error::Invalid),
                "{word:08x}"
            );
        }
        for word in [0xf421835d, 0xf4a18be0, 0xf4a18fff, 0xf4cd96ee] {
            let bytes = raw(p, word);
            let i = decode(p, &bytes, 0, State::default(), true).unwrap().0;
            for options in [NO_FP, NO_ASIMD] {
                let q = p.with_options(p.options | options);
                let u = decode(q, &bytes, 0, State::default(), true).unwrap().0;
                assert!(!u.available);
                assert_eq!(structure::info(&u), structure::info(&i));
                assert_eq!(simd::effects(&u), simd::effects(&i));
                #[cfg(feature = "encode")]
                {
                    let mut dst = [0xcc; 4];
                    assert_eq!(encode(&u, 0, &mut dst), Err(Error::Profile));
                    assert_eq!(dst, [0xcc; 4]);
                }
                #[cfg(feature = "asm")]
                assert_eq!(
                    structure::assemble(q, 0, Op::of(&u).unwrap(), u.operands()),
                    Err(Error::Profile)
                );
            }
            if p.mode == 16 {
                for bits in [M_PROFILE, M_PROFILE | MVE, M_PROFILE | M_FP64] {
                    let q = p.with_options(p.options | bits);
                    assert!(decode(q, &bytes, 0, State::default(), true).is_err());
                    #[cfg(feature = "asm")]
                    assert_eq!(
                        structure::assemble(q, 0, Op::of(&i).unwrap(), i.operands()),
                        Err(Error::Profile)
                    );
                }
            }
        }
    }
    // Bit 20 belongs to signed loads in the Thumb F9 space.
    let bytes = [0x91, 0xf9, 0x00, 0x20];
    let i = decode(THUMB, &bytes, 0, State::default(), true).unwrap().0;
    assert_eq!(i.mnemonic, "ldrsb.w");
    assert_eq!(structure::info(&i), None);
    assert_eq!(Op::from_code(0xf9100000), None);
    assert_eq!(Op::from_code(0xf4a00be0), None); // lane is an operand
    assert_eq!(Op::from_code(0xf4a00b61), None); // Rm is an operand
}

#[test]
fn all_base_and_update_registers() {
    for p in [A32, THUMB] {
        for rn in 0..16 {
            for rm in 0..16 {
                let bytes = raw(p, 0xf4e00e20 | rn << 16 | rm);
                let d = decode(p, &bytes, 0, State::default(), true);
                if rn == 15 {
                    assert_eq!(d, Err(Error::Invalid));
                    continue;
                }
                let i = d.unwrap().0;
                let [Reg(304), Imm(3), Mem(m), Operand::None, Operand::None] = i.operands else {
                    panic!()
                };
                let (index, scale, displacement) = match rm {
                    15 => (0, 0, 0),
                    13 => (0, 0, 3),
                    _ => (rm as u16, 1, 0),
                };
                assert_eq!(
                    m,
                    Memory {
                        base: rn as u16,
                        index,
                        scale,
                        displacement,
                        width: 24,
                        target: None
                    }
                );
                let e = simd::effects(&i).unwrap();
                assert_eq!(e.gpr_read, 1 << rn | if scale == 0 { 0 } else { 1 << rm });
                assert_eq!(e.gpr_written, if rm == 15 { 0 } else { 1 << rn });
                #[cfg(feature = "encode")]
                {
                    let mut dst = [0; 4];
                    assert_eq!(encode(&i, 0, &mut dst), Ok(4));
                    assert_eq!(dst, bytes);
                }
            }
        }
    }
}
