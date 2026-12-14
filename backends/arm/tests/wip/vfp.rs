//! Frozen LLVM MC examples and checks for register bank and status behavior.
use varcha_arm::{
    vfp::{self, Op, Precision::*, Scalar, System},
    *,
};
use varcha_core::{
    Error,
    Operand::{Imm, Index, Mem, Reg},
    Profile, State,
};

fn raw(p: Profile, w: u32) -> [u8; 4] {
    if p.options & BIG_ENDIAN != 0 {
        w.to_be_bytes()
    } else if p.mode == 16 {
        w.rotate_left(16).to_le_bytes()
    } else {
        w.to_le_bytes()
    }
}
const FEATURES: u64 = FP16 | BF16 | JSCVT;
fn profiles() -> [Profile; 4] {
    [
        A32,
        THUMB,
        A32.with_options(BIG_ENDIAN),
        THUMB.with_options(BIG_ENDIAN),
    ]
}
#[test]
fn all_form_examples() {
    for p in profiles() {
        let p = p.with_options(p.options | FEATURES);
        let mut keys = std::collections::BTreeSet::new();
        for f in vfp::forms() {
            assert!(keys.insert(f.code(p)), "{f:?}");
            let i = f.example(p).unwrap_or_else(|e| panic!("{f:?}: {e:?}"));
            assert!(i.available && i.bytes.is_empty());
            assert_eq!(Op::of(&i), Some(f));
            assert_eq!(Op::from_code(i.code), Some(f));
            #[cfg(feature = "asm")]
            assert_eq!(vfp::assemble(p, 0, Condition32::Al, f, i.operands()), Ok(i));
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 4];
                encode(&i, 0, &mut out).unwrap();
                let (d, _) = decode(p, &out, 0, State::default(), true).unwrap();
                assert_eq!(
                    (d.code, d.operands, d.effects),
                    (i.code, i.operands, i.effects)
                );
            }
        }
        assert_eq!(keys.len(), 240);
    }
}

#[test]
fn arithmetic_and_status() {
    for p in profiles() {
        let p = p.with_options(p.options | FEATURES);
        for (word, op, _text, reads, writes) in [
            (
                0xee320a20,
                F32.scalar(Scalar::Add).unwrap(),
                "vadd.f32 s0, s4, s1",
                6,
                1,
            ),
            (
                0xeea20b20,
                F64.scalar(Scalar::Fma).unwrap(),
                "vfma.f64 d0, d2, d16",
                7,
                1,
            ),
            (
                0xee120960,
                F16.scalar(Scalar::Nmla).unwrap(),
                "vnmla.f16 s0, s4, s1",
                7,
                1,
            ),
            (
                0xfe320920,
                F16.scalar(Scalar::SelectGt).unwrap(),
                "vselgt.f16 s0, s4, s1",
                6,
                1,
            ),
            (
                0xeeb30b60,
                F64.scalar(Scalar::ToHalfBottom).unwrap(),
                "vcvtb.f16.f64 s0, d16",
                3,
                1,
            ),
            (0xeeb309e0, Op::BFLOAT_TOP, "vcvtt.bf16.f32 s0, s1", 3, 1),
            (0xeeb90be0, Op::JAVASCRIPT, "vjcvt.s32.f64 s0, d16", 2, 1),
            (
                0xeef1fa10,
                System::Fpscr.op(true).unwrap(),
                "vmrs apsr_nzcv, fpscr",
                2,
                1,
            ),
            (
                0xeee00a10,
                System::Fpsid.op(false).unwrap(),
                "vmsr fpsid, r0",
                0,
                0,
            ),
            (
                0xeeb50b40,
                F64.scalar(Scalar::CompareZero).unwrap(),
                "vcmp.f64 d0, #0",
                1,
                0,
            ),
            (
                0xeeba0b60,
                F64.fixed(false, true, 16).unwrap(),
                "vcvt.f64.s16 d0, d0, #15",
                2,
                1,
            ),
        ] {
            let bytes = raw(p, word);
            let i = decode(p, &bytes, 0, State::default(), true).unwrap().0;
            assert_eq!(Op::of(&i), Some(op));
            assert_eq!((i.effects.reads, i.effects.writes), (reads, writes));
            match i.mnemonic {
                "vselgt" => assert_eq!(i.effects.read, NF | VF | ZF),
                "vjcvt" => {
                    assert_eq!(i.effects.written & vfp::FPSCR_NZCV, ZF << 9);
                    assert_eq!(i.effects.cleared, (NF | CF | VF) << 9);
                }
                "vcmp" => {
                    assert_eq!(i.effects.written & vfp::FPSCR_NZCV, vfp::FPSCR_NZCV);
                    assert_eq!(i.effects.written & NZCV, 0);
                }
                "vmrs" => {
                    assert_eq!((i.effects.read, i.effects.written), (vfp::FPSCR_NZCV, NZCV));
                    assert_eq!(i.operands(), [Reg(vfp::APSR_NZCV), Index(1)]);
                }
                "vfma" => {
                    let e = simd::effects(&i).unwrap();
                    assert_eq!((e.vector_read, e.vector_written), (0x10005, 1));
                }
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
        }
    }
}

#[test]
fn profile_boundaries_and_predicates() {
    for p in [
        A32.with_options(M_FP),
        THUMB.with_options(M_FP64),
        THUMB.with_options(M_PROFILE | FP16),
        THUMB.with_options(M_PROFILE | M_FP | NO_FP),
        THUMB.with_options(M_PROFILE | BF16),
        A32.with_options(NO_FP | FP16),
    ] {
        assert_eq!(check_profile(p), Err(Error::Profile));
    }
    for (profile, want, word) in [
        (A32, true, 0xee320a20),
        (A32, false, 0xee320920),
        (A32, false, 0xeeb309e0),
        (A32, false, 0xeeb90be0),
        (A32, true, 0xeeb30a60),
        (A32.with_options(NO_FP), false, 0xee320a20),
        (THUMB.with_options(NO_ASIMD), false, 0xee020b30),
        (THUMB.with_options(NO_ASIMD), true, 0xee020b10),
        (THUMB.with_options(M_PROFILE), false, 0xee320a20),
        (THUMB.with_options(M_PROFILE | MVE), false, 0xee320a20),
        (THUMB.with_options(M_PROFILE | MVE), true, 0xee020b30),
        (THUMB.with_options(M_PROFILE | M_FP), true, 0xee320a20),
        (THUMB.with_options(M_PROFILE | M_FP), true, 0xed920b01),
        (THUMB.with_options(M_PROFILE | M_FP), false, 0xee320b00),
        (THUMB.with_options(M_PROFILE | M_FP64), true, 0xee320b00),
        (THUMB.with_options(M_PROFILE | M_FP64), false, 0xee320b20),
        (THUMB.with_options(M_PROFILE | M_FP64), false, 0xeddd0b01),
        (THUMB.with_options(M_PROFILE | M_FP64), false, 0xec92fb04),
    ] {
        let bytes = raw(profile, word);
        let i = decode(profile, &bytes, 0, State::default(), true)
            .unwrap()
            .0;
        assert_eq!(i.available, want, "{profile:?} {word:08x}");
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 4];
            let checked = encode(&i, 0, &mut out);
            if want {
                assert_eq!(checked, Ok(4));
                assert_eq!(out, bytes);
            } else {
                assert_eq!(checked, Err(Error::Profile));
            }
        }
    }
    for word in [0xee320920, 0xeeb90be0, 0xfe320a20, 0xfeb90a60] {
        let p = THUMB.with_options(FEATURES);
        assert!(decode(p, &raw(p, word), 0, State { a: 8, b: 0 }, true).is_err());
    }
    for word in [
        0x1e320920, 0x1eb90be0, 0xeeb00940, 0xeebf0a68, 0xeee1fa10, 0xeef0fa10, 0xeea10b10,
        0xec500b10, 0xec410a3f, 0xed2d0b00, 0xed2d0b22, 0xed2dfb05, 0xed6dfb04,
    ] {
        assert!(
            decode(
                A32.with_options(FEATURES),
                &raw(A32, word),
                0,
                State::default(),
                true
            )
            .is_err(),
            "{word:08x}"
        );
    }
}

#[test]
fn aliases_and_lists() {
    for (word, read, write, width, _delta) in [
        (0xecbd0a04, 0, 3, 128, 16),
        (0xecfd0a02, 3, 3, 64, 8), // S1,S2 each merge with a surviving half
        (0xed2d0b04, 3, 0, 128, -16),
        (0xed2d0b05, 3, 0, 128, -20), // X pad changes the base but transfers no data
        (0xecbd0a20, 0, 0xffff, 1024, 128),
        (0xecfd0b20, 0, 0xffff0000, 1024, 128),
    ] {
        let bytes = raw(A32, word);
        let i = decode(A32, &bytes, 0, State::default(), true).unwrap().0;
        let e = simd::effects(&i).unwrap();
        assert_eq!((e.vector_read, e.vector_written), (read, write));
        assert_eq!((e.gpr_read, e.gpr_written), (1 << 13, 1 << 13));
        assert_eq!(vfp::writeback(&i), Some(_delta));
        let Mem(mem) = i.operands[0] else { panic!() };
        assert_eq!(mem.width, width);
        assert_eq!(mem.displacement, i64::from(_delta.min(0)));
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 4];
            assert_eq!(encode(&i, 4, &mut out), Ok(4));
            assert_eq!(out, bytes);
        }
    }
    let bytes = raw(THUMB, 0xee671b70);
    let scalar = decode(THUMB, &bytes, 0, State::default(), true).unwrap().0;
    let mve = decode(
        THUMB.with_options(M_PROFILE | MVE),
        &bytes,
        0,
        State::default(),
        true,
    )
    .unwrap()
    .0;
    assert_eq!(
        scalar.operands(),
        [Reg(F64.reg(7).unwrap()), Reg(1), Imm(7)]
    );
    assert_eq!(mve.operands(), [Reg(163), Reg(1), Imm(15)]);
}

#[test]
#[cfg(feature = "encode")]
fn literals_and_edits() {
    for p in profiles() {
        let p = p.with_options(p.options | FEATURES);
        let start = if p.mode == 32 { 0x1000 } else { 0x1002 };
        let base = if p.mode == 32 { 0x1008 } else { 0x1004 };
        for (cp, unit) in [(0x900, 2), (0xa00, 4), (0xb00, 4)] {
            let code = 0xed1f0000 | cp;
            for up in [0, 1] {
                for n in 0..=255 {
                    let bytes = raw(p, code | up << 23 | n);
                    let mut i = decode(p, &bytes, start, State::default(), true).unwrap().0;
                    let Mem(mut mem) = i.operands[1] else {
                        panic!()
                    };
                    let delta = u64::from(n) * unit;
                    assert_eq!(
                        mem.target,
                        Some(if up == 0 { base - delta } else { base + delta })
                    );
                    let mut out = [0; 4];
                    assert_eq!(encode(&i, start, &mut out), Ok(4));
                    assert_eq!(bytes, out);
                    mem.target = Some(base + unit * 255);
                    i.operands[1] = Mem(mem);
                    assert_eq!(encode(&i, start + 4, &mut out), Ok(4));
                    let j = decode(p, &out, start + 4, State::default(), true)
                        .unwrap()
                        .0;
                    assert_eq!(i.operands, j.operands);
                    mem.target = Some(base + 1);
                    i.operands[1] = Mem(mem);
                    assert_eq!(encode(&i, start, &mut []), Err(Error::Alignment));
                    mem.target = Some(base + unit * 256);
                    i.operands[1] = Mem(mem);
                    assert_eq!(encode(&i, start, &mut []), Err(Error::Range));
                }
            }
        }
    }
    let bytes = raw(A32, 0xec9f0b02);
    let i = decode(A32, &bytes, 0, State::default(), true).unwrap().0;
    assert_eq!(check_move(&i), Err(Error::Context));
    assert_eq!(encode(&i, 4, &mut [0; 4]), Err(Error::Context));
}

#[test]
#[cfg(feature = "asm")]
fn assembly_and_immediates() {
    use Condition32::*;
    for p in profiles() {
        let p = p.with_options(p.options | FEATURES);
        for (k, size) in [(9, F16), (10, F32), (11, F64)] {
            for n in 0..256 {
                let bytes = raw(p, 0xeeb00000 | k << 8 | (n & 240) << 12 | n & 15);
                let mut i = decode(p, &bytes, 0, State::default(), true).unwrap().0;
                let scalar = fp_immediate(&i).unwrap();
                assert!(scalar.abs() >= 0.125 && scalar.abs() <= 31.0);
                let op = size.scalar(Scalar::Immediate).unwrap();
                let mut built = vfp::assemble(p, 0, Al, op, i.operands()).unwrap();
                let mut out = [0; 4];
                assert_eq!(encode(&built, 0, &mut out), Ok(4));
                assert_eq!(out, bytes);
                built.operands[1] = Imm(0);
                assert_eq!(encode(&built, 0, &mut out), Err(Error::Range));
                i.operands[0] = Reg(1);
                assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
            }
        }
    }
    let op = F64.scalar(Scalar::Add).unwrap();
    let ops = [Reg(288), Reg(289), Reg(290)];
    let pred = vfp::assemble(A32, 0, Hi, op, &ops).unwrap();
    assert_eq!(condition(&pred), Some(8));
    assert_eq!(pred.effects.read & NZCV, ZF | CF);
    let (it, state) = decode(THUMB, &[8, 191], 0, State::default(), true).unwrap();
    let member = vfp::assemble_thumb(THUMB, 2, state, op, &ops).unwrap();
    let mut group = [0; 6];
    assert_eq!(encode_group(&[it, member], 2, &mut group), Ok(6));
    assert_eq!(encode(&member, 4, &mut group), Err(Error::Context));
    assert!(vfp::assemble(A32, 0, Eq, Op::JAVASCRIPT, &[Reg(256), Reg(288)]).is_err());
    assert!(
        vfp::assemble(
            A32,
            0,
            Al,
            F64.fixed(false, true, 16).unwrap(),
            &[Reg(288), Reg(289), Imm(3)]
        )
        .is_err()
    );
    assert!(
        vfp::assemble(
            A32,
            0,
            Al,
            Op::lane(true, false, 16).unwrap(),
            &[Reg(1), Reg(288), Imm(4)]
        )
        .is_err()
    );
    assert!(
        vfp::assemble(
            A32,
            0,
            Al,
            Op::singles(true),
            &[Reg(1), Reg(2), Reg(256), Reg(259)]
        )
        .is_err()
    );
}
