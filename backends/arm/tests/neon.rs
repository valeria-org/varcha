//! LLVM MC 21.1.0 examples and AArch32 operand legality checks.
use varcha_arm::{
    neon::{self, FPSCR_QC, Integer, Op, View::*},
    *,
};
use varcha_core::{
    Error,
    Operand::{Imm, Reg},
    Profile, State,
};

const FULL: u64 = FP16 | BF16 | RDM | DOTPROD | FCMA | I8MM | FHM;
fn profiles() -> [Profile; 4] {
    [
        A32,
        THUMB,
        A32.with_options(BIG_ENDIAN),
        THUMB.with_options(BIG_ENDIAN),
    ]
}
fn raw(p: Profile, w: u32) -> [u8; 4] {
    let t = if p.mode == 16 && matches!(w >> 24, 0xf2 | 0xf3) {
        0xef00_0000 | (w & 0xff_ffff) | (w & 0x100_0000) << 4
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
fn arithmetic_and_register_aliases() {
    for p in profiles() {
        let p = p.with_options(p.options | FULL);
        for (word, _text, feature, read, write) in [
            (0xf22e6860, "vadd.i32 q3, q7, q8", 0, 6, 1),
            (0xf22631b6, "vmov d3, d22", 0, 6, 1),
            (0xf39eae6a, "vqrdmlah.s16 q5, q7, d2[3]", RDM, 7, 1),
            (0xf3e01870, "vqrshrun.s64 d17, q8, #32", 0, 2, 1),
            (0xf3d402ef, "vmlal.u16 q8, d20, d7[3]", 0, 7, 1),
            (0xf3b26320, "vshll.i8 q3, d16, #8", 0, 2, 1),
            (0xf28f6a30, "vshll.s8 q3, d16, #7", 0, 2, 1),
            (0xf2886a30, "vmovl.s8 q3, d16", 0, 2, 1),
            (0xf2872f54, "vmov.f32 q1, #1.25", 0, 0, 1),
            (0xf3852e73, "vmov.i64 q1, #0xffff00ff0000ffff", 0, 0, 1),
            (0xf31b4426, "vshl.u16 d4, d22, d11", 0, 6, 1),
            (0xf3ffac4b, "vdup.8 q13, d11[7]", 0, 2, 1),
            (0xf2f6afc2, "vext.8 q13, q11, q1, #15", 0, 6, 1),
            (0xf3bc5be5, "vtbx.8 d5, {d28, d29, d30, d31}, d21", 0, 11, 1),
            (0xf3b64187, "vzip.16 d4, d7", 0, 3, 3),
            (0xf3b64184, "vzip.16 d4, d4", 0, 3, 3),
            (0xf2b00d5e, "vcvt.s16.f16 q0, q7, #16", FP16, 2, 1),
            (0xfe5f68bc, "vfmsl.f16 d22, s31, s9[1]", FHM, 7, 1),
            (
                0xfe3e686e,
                "vcmla.f16 q3, q7, d14[1], #270",
                FCMA | FP16,
                7,
                1,
            ),
            (0xfd98582b, "vcadd.f32 d5, d8, d27, #270", FCMA, 6, 1),
            (0xfea8582b, "vcmla.f32 d5, d8, d27[0], #180", FCMA, 7, 1),
            (0xfe3ec87e, "vfmat.bf16 q6, q7, d6[3]", BF16, 7, 1),
            (0xfc002ce2, "vmmla.bf16 q1, q8, q9", BF16, 7, 1),
            (0xfe297d2b, "vsdot.s8 d7, d9, d11[1]", DOTPROD, 7, 1),
            (0xfce82de6, "vusdot.s8 q9, q12, q11", I8MM, 7, 1),
            (0xf3062f58, "vmaxnm.f32 q1, q3, q4", 0, 6, 1),
            (0xf3b61644, "vcvt.bf16.f32 d1, q2", BF16, 2, 1),
            (0xf3b5770e, "vabs.f16 d7, d14", FP16, 2, 1),
        ] {
            let bytes = raw(p, word);
            let i = decode(p, &bytes, 0, State::default(), true).unwrap().0;
            let op = Op::of(&i).unwrap();
            assert!(i.available);
            assert_eq!(op.options(), feature);
            assert_eq!(op.spelling().0, i.mnemonic);
            assert_eq!(Op::from_code(i.code), Some(op));
            assert_eq!((i.effects.reads, i.effects.writes), (read, write));
            let e = simd::effects(&i).unwrap();
            let masks = (e.vector_read, e.vector_written);
            assert_eq!(
                neon::undefined_registers(&i),
                Some(if word == 0xf3b64184 { 16 } else { 0 })
            );
            match word {
                0xf22e6860 => {
                    assert_eq!(Integer::Add.op(Q, 32), Ok(op));
                    assert_eq!(masks, (0x3c000, 0xc0));
                }
                0xf39eae6a | 0xf3e01870 => {
                    assert_eq!((i.effects.read, i.effects.written), (FPSCR_QC, FPSCR_QC))
                }
                0xf2872f54 => assert_eq!(fp_immediate(&i), Some(1.25)),
                0xf3852e73 => assert_eq!(i.operands[1], Imm(0xffff00ff0000ffff)),
                0xf3bc5be5 => assert_eq!(masks, (0xf0200020, 0x20)),
                0xf3b64187 => assert_eq!(masks, (0x90, 0x90)),
                0xfe5f68bc => assert_eq!(masks, ((1 << 22) | (1 << 15) | (1 << 4), 1 << 22)),
                0xfe3ec87e => assert_eq!(i.effects.written, vfp::FPSCR_EXCEPTIONS),
                0xfc002ce2 | 0xf3b5770e => assert_eq!(i.effects.written, 0),
                _ => {}
            }
            #[cfg(feature = "format")]
            {
                let mut text = String::new();
                format(&i, Default::default(), &mut text).unwrap();
                assert_eq!(text, _text);
            }
            for n in 0..4 {
                assert!(matches!(
                    decode(p, &bytes[..n], 0, State::default(), false),
                    Err(Error::NeedMore(_))
                ));
                assert_eq!(
                    decode(p, &bytes[..n], 0, State::default(), true),
                    Err(Error::Truncated)
                );
            }
            let enabled = p.with_options(p.options & BIG_ENDIAN | feature);
            let supported = decode(enabled, &bytes, 0, State::default(), true)
                .unwrap()
                .0;
            assert!(supported.available);
            for option in [NO_FP, NO_ASIMD, FP16, BF16, FCMA, RDM, FHM, I8MM, DOTPROD] {
                let disabled = if matches!(option, NO_FP | NO_ASIMD) {
                    p.with_options(p.options & BIG_ENDIAN | option)
                } else if feature & option != 0 {
                    enabled.with_options(enabled.options & !option)
                } else {
                    continue;
                };
                let restricted = decode(disabled, &bytes, 0, State::default(), true)
                    .unwrap()
                    .0;
                assert!(!restricted.available);
                assert_eq!(Op::of(&restricted), Some(op));
                assert_eq!(restricted.operands, i.operands);
                assert_eq!(restricted.effects, i.effects);
                #[cfg(feature = "encode")]
                {
                    let mut dst = [0xcc; 4];
                    assert_eq!(encode(&restricted, 0, &mut dst), Err(Error::Profile));
                    assert_eq!(dst, [0xcc; 4]);
                }
                #[cfg(feature = "asm")]
                assert_eq!(
                    neon::assemble(disabled, 0, op, i.operands()),
                    Err(Error::Profile)
                );
            }
        }
        let status = raw(p, 0xeee17a10);
        let write = decode(p, &status, 0, State::default(), true).unwrap().0;
        assert_ne!(write.effects.written & FPSCR_QC, 0);
        let status = raw(p, 0xeef18a10);
        let read = decode(p, &status, 0, State::default(), true).unwrap().0;
        assert_ne!(read.effects.read & FPSCR_QC, 0);
    }
}

#[test]
fn reserved_and_unpredictable_fields() {
    for p in profiles() {
        let p = p.with_options(p.options | FULL);
        for w in [
            0xf22f6860, 0xf22e7860, 0xf22e6861, // odd Q claims
            0xf3bf0b84, // VTBL extends beyond D31
            0xf3b00c00, 0xf3b80c00, // VDUP no element size
            0xf2b20804, // VEXT.8 D-register byte index eight
            0xf2a56d3c, 0xf2a56d7c, // FP16 conversion with 27 fractional bits
            0xf3ba0180, // VZIP.32 doubleword
            0xf2800f30, // undefined modified immediate
            0xf2a00a50, // widening form with bit 6 set
            0xfca00c50, // reserved matrix signedness
        ] {
            assert!(
                decode(p, &raw(p, w), 0, State::default(), true).is_err(),
                "{w:08x}"
            );
        }
    }
    assert_eq!(Q.reg(16), Err(Error::Operand));
    assert_eq!(Integer::Add.op(S, 16), Err(Error::Operand));
    assert_eq!(Integer::Mla.op(Q, 64), Err(Error::Operand));
    assert!(Op::from_code(0xf22e6860).is_none());
    for flag in [RDM, FHM, FCMA, DOTPROD, I8MM] {
        assert_eq!(
            check_profile(THUMB.with_options(M_PROFILE | flag)),
            Err(Error::Profile)
        );
        assert_eq!(
            check_profile(A32.with_options(NO_ASIMD | flag)),
            Err(Error::Profile)
        );
    }
}

#[test]
fn it_members_and_mve_overlap() {
    let p = THUMB.with_options(FULL);
    let prefix = [0x18, 0xbf];
    let (_it, state) = decode(p, &prefix, 0, State::default(), true).unwrap();
    let bytes = raw(p, 0xf3220844);
    let (i, next) = decode(p, &bytes, 2, state, true).unwrap();
    assert_eq!(next, State::default());
    let op = Op::of(&i).unwrap();
    assert_eq!(Integer::Sub.op(Q, 32), Ok(op));
    assert_eq!(i.operands(), [Reg(160), Reg(161), Reg(162)]);
    assert_eq!(i.effects.read, ZF);
    assert_eq!(condition(&i), Some(1));
    assert_eq!(check_move(&i), Err(Error::Context));
    #[cfg(feature = "format")]
    {
        let mut text = String::new();
        format(&i, Default::default(), &mut text).unwrap();
        assert_eq!(text, "vsubne.i32 q0, q1, q2");
    }
    #[cfg(feature = "asm")]
    {
        let copy = neon::assemble_thumb(p, 2, state, op, i.operands()).unwrap();
        assert_eq!(copy.modifiers, i.modifiers);
        let mut dst = [0; 6];
        assert_eq!(encode_group(&[_it, copy], 128, &mut dst), Ok(6));
        assert_eq!(dst, [0x18, 0xbf, 0x22, 0xff, 0x44, 0x08]);
    }
    for w in [
        0xf39eae6a, 0xfe3e686e, 0xfe5f68bc, 0xf3062f58, 0xf3b5770e, 0xf3ba0444, 0xf3bb0044,
    ] {
        let raw = raw(p, w);
        let u = decode(p, &raw, 2, State::default(), true).unwrap().0;
        assert!(!Op::of(&u).unwrap().allows_it());
        assert_eq!(decode(p, &raw, 2, state, true), Err(Error::Context));
    }
    let m = THUMB.with_options(M_PROFILE | MVE);
    let mve = decode(m, &bytes, 0, State::default(), true).unwrap().0;
    assert_eq!(mve.mnemonic, "vsub.i32");
    assert_eq!(Op::of(&mve), None);
    assert_eq!(decode(m, &bytes, 2, state, true), Err(Error::Context));
    assert_eq!(
        decode(
            THUMB.with_options(M_PROFILE),
            &bytes,
            0,
            State::default(),
            true
        ),
        Err(Error::Unsupported)
    );
    #[cfg(feature = "asm")]
    assert_eq!(neon::assemble(m, 0, op, i.operands()), Err(Error::Profile));
}

#[test]
#[cfg(feature = "asm")]
fn edits_are_checked_before_output() {
    use neon::assemble;
    for p in profiles() {
        let p = p.with_options(p.options | FULL);
        let mut dst = [0xcc; 4];
        let op = Integer::Add.op(Q, 32).unwrap();
        let q = |n| Reg(Q.reg(n).unwrap());
        let add = assemble(p, 0, op, &[q(3), q(7), q(8)]).unwrap();
        assert_eq!(encode(&add, 20, &mut []), Err(Error::Capacity(4)));
        assert_eq!(encode(&add, 20, &mut dst), Ok(4));
        assert_eq!(dst, raw(p, 0xf22e6860));
        assert_eq!(assemble(p, 0, op, &[q(3), q(7)]), Err(Error::Operand));
        for (word, slot, bad) in [
            (0xf22e6860, 0, Reg(288)),
            (0xf22e6860, 3, Imm(1)),
            (0xf3bc5be5, 1, Reg(317)),
            (0xf3bc5be5, 2, Imm(0)),
            (0xf3bc5be5, 2, Imm(u64::MAX)),
            (0xf3ffac4b, 2, Imm(8)),
            (0xf3d402ef, 2, Reg(296)),
            (0xf3d402ef, 3, Imm(4)),
            (0xf28f6a30, 2, Imm(0)),
            (0xf3b26320, 2, Imm(7)),
            (0xf2f6afc2, 3, Imm(16)),
            (0xf2b00d5e, 2, Imm(17)),
            (0xf3e01870, 2, Imm(0)),
            (0xf3852e73, 1, Imm(1)),
            (0xfe3e686e, 4, Imm(360)),
            (0xfe3e686e, 3, Imm(2)),
            (0xfd98582b, 3, Imm(180)),
            (0xfea8582b, 3, Imm(1)),
            (0xfe5f68bc, 2, Reg(272)),
            (0xf2872f54, 1, Imm(0)),
        ] {
            let bytes = raw(p, word);
            let mut i = decode(p, &bytes, 0, State::default(), true).unwrap().0;
            i.operands[slot] = bad;
            let op = Op::of(&i).unwrap();
            assert!(assemble(p, 0, op, i.operands()).is_err());
            let mut scratch = [0xcc; 4];
            assert!(encode(&i, 0, &mut scratch).is_err());
            assert_eq!(scratch, [0xcc; 4]);
        }
        let bytes = raw(p, 0xfe3e686e);
        let mut i = decode(p, &bytes, 0, State::default(), true).unwrap().0;
        i.operands[2] = Reg(288 + 3);
        i.operands[3] = Imm(0);
        i.operands[4] = Imm(90);
        assert_eq!(encode(&i, 4, &mut dst), Ok(4));
        assert_eq!(dst, raw(p, 0xfe1e6843));
    }
}

#[test]
#[cfg(feature = "encode")]
fn all_modified_immediate_payloads() {
    use neon::Constant;
    for p in profiles() {
        for selector in 0..31 {
            for q in 0..=1 {
                for value in 0..256 {
                    let w = 0xf2c08010
                        | q << 6
                        | (selector & 1) << 5
                        | (selector >> 1) << 8
                        | (value & 15)
                        | (value & 0x70) << 12
                        | (value & 128) << 17;
                    let bytes = raw(p, w);
                    let i = decode(p, &bytes, 0, State::default(), true).unwrap().0;
                    let mut dst = [0; 4];
                    assert_eq!(encode(&i, 16, &mut dst), Ok(4));
                    assert_eq!(dst, bytes);
                    let op = Op::of(&i).unwrap();
                    let Imm(bits) = i.operands[1] else { panic!() };
                    let class = match selector {
                        0 | 4 | 8 | 12 | 24 | 26 => Constant::Move32,
                        1 | 5 | 9 | 13 | 25 | 27 => Constant::Invert32,
                        2 | 6 | 10 | 14 => Constant::Or32,
                        3 | 7 | 11 | 15 => Constant::Clear32,
                        16 | 20 => Constant::Move16,
                        17 | 21 => Constant::Invert16,
                        18 | 22 => Constant::Or16,
                        19 | 23 => Constant::Clear16,
                        28 => Constant::Move8,
                        29 => Constant::Move64,
                        _ => Constant::Float32,
                    };
                    let canonical = class.op(if q == 1 { Q } else { D }, bits).unwrap();
                    assert_eq!(canonical.spelling(), op.spelling());
                    #[cfg(feature = "asm")]
                    {
                        let copy = neon::assemble(p, 0, canonical, i.operands()).unwrap();
                        assert_eq!(copy.operands, i.operands);
                    }
                }
            }
        }
    }
    assert_eq!(Constant::Move64.op(Q, 0xfe), Err(Error::Range));
    assert_eq!(Constant::Or16.op(D, 0x1234), Err(Error::Range));
    assert_eq!(Constant::Move32.op(S, 0), Err(Error::Operand));
}
