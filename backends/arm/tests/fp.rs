//! Hand-selected LLVM MC 21.1.0 examples and independent operand checks.
#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use varcha_arm::*;
use varcha_core::{
    Error, Instruction,
    Operand::{Imm, Mem, Reg},
    Profile, State,
};

const FULL: Profile = A64.with_options(FP16);

fn read(bytes: &[u8]) -> Instruction<'_> {
    decode(FULL, bytes, 0, State::default(), true).unwrap().0
}

#[test]
fn register_views_and_profiles() {
    use FpView::*;
    for view in [
        B, H, S, D, Q, V8B, V16B, V4H, V8H, V2S, V4S, V1D, V2D, V1Q, V2H,
    ] {
        assert_eq!(view.reg(32), Err(Error::Operand));
        for n in 0..32 {
            assert_eq!(fp_register(view.reg(n).unwrap()), Some((view, n)));
        }
    }
    for id in [WZR, XZR, SP, PC, 96, 167, 191, 672, u16::MAX] {
        assert_eq!(fp_register(id), None);
    }
    assert_eq!((V4S.lanes(), V4S.element_bits()), (4, 32));
    let available = |profile, word: u32| {
        decode(profile, &word.to_le_bytes(), 0, State::default(), true).map(|(i, _)| i.available)
    };
    for word in [0x4e421420, 0x4ef9f820 | (1 << 29), 0x4f04fc09] {
        assert_eq!(available(A64, word), Ok(false));
        assert_eq!(available(FULL, word), Ok(true));
    }
    assert_eq!(available(A64, 0x1e23c041), Ok(true)); // FCVT H1,S2
    for word in [0x4e228420, 0x3dc00820] {
        assert_eq!(available(A64.with_options(NO_FP), word), Ok(false));
    }
    assert_eq!(available(A64.with_options(NO_ASIMD), 0x1e232841), Ok(true));
    assert_eq!(available(A64.with_options(NO_ASIMD), 0x4e228420), Ok(false));
    for p in [
        A32.with_options(NO_FP | FP16),
        THUMB.with_options(NO_FP | JSCVT),
        A64.with_options(NO_ASIMD | SVE),
        A64.with_options(NO_FP | FP16),
    ] {
        assert_eq!(available(p, 0x1e232841), Err(Error::Profile));
    }
}

#[test]
fn llvm_scalar_words() {
    check(&[
        (0x1e232841, "fadd s1, s2, s3"),
        (0x1e6638a4, "fsub d4, d5, d6"),
        (0x1ee30841, "fmul h1, h2, h3"),
        (0x1e691907, "fdiv d7, d8, d9"),
        (0x1e207800, "fminnm s0, s0, s0"),
        (0x1e658883, "fnmul d3, d4, d5"),
        (0x1f020c20, "fmadd s0, s1, s2, s3"),
        (0x1f428c20, "fmsub d0, d1, d2, d3"),
        (0x1fe61ca4, "fnmadd h4, h5, h6, h7"),
        (0x1f269ca4, "fnmsub s4, s5, s6, s7"),
        (0x1e204041, "fmov s1, s2"),
        (0x1e614083, "fneg d3, d4"),
        (0x1ee1c0c5, "fsqrt h5, h6"),
        (0x1e22c041, "fcvt d1, s2"),
        (0x1e624083, "fcvt s3, d4"),
        (0x1e23c041, "fcvt h1, s2"),
        (0x1ee24022, "fcvt s2, h1"),
        (0x1e244041, "frintn s1, s2"),
        (0x1e664062, "frinta d2, d3"),
        (0x1e674083, "frintx d3, d4"),
        (0x1e67c0c5, "frinti d5, d6"),
        (0x1e78101f, "fmov d31, #-0.125"),
        (0x1eee9007, "fmov h7, #1.25"),
        (0x1e2e1002, "fmov s2, #1.0"),
        (0x1e242060, "fcmp s3, s4"),
        (0x1e602038, "fcmpe d1, #0.0"),
        (0x1e62b427, "fccmp d1, d2, #7, lt"),
        (0x1ee6a4bc, "fccmpe h5, h6, #12, ge"),
        (0x1e240c62, "fcsel s2, s3, s4, eq"),
        (0x9e640041, "fcvtas x1, d2"),
        (0x1ee50041, "fcvtau w1, h2"),
        (0x1e390062, "fcvtzu w2, s3"),
        (0x9ee00062, "fcvtns x2, h3"),
        (0x1e700083, "fcvtms w3, d4"),
        (0x9e2900c5, "fcvtpu x5, s6"),
        (0x1e620044, "scvtf d4, w2"),
        (0x9ee300e6, "ucvtf h6, x7"),
        (0x9e660041, "fmov x1, d2"),
        (0x1e270041, "fmov s1, w2"),
        (0x9e580c43, "fcvtzs x3, d2, #61"),
        (0x1e03c023, "ucvtf s3, w1, #16"),
        (0x9eae0041, "fmov x1, v2.d[1]"),
        (0x9eaf0022, "fmov v2.d[1], x1"),
    ]);
}

#[test]
fn llvm_vector_and_transfer_words() {
    check(&[
        (0x4e228420, "add v0.16b, v1.16b, v2.16b"),
        (0x6e628420, "sub v0.8h, v1.8h, v2.8h"),
        (0x6ee28c20, "cmeq v0.2d, v1.2d, v2.2d"),
        (0x6ea24420, "ushl v0.4s, v1.4s, v2.4s"),
        (0x0e620020, "saddl v0.4s, v1.4h, v2.4h"),
        (0x4ea28020, "smlal2 v0.2d, v1.4s, v2.4s"),
        (0x0e62b020, "sqdmlsl v0.4s, v1.4h, v2.4h"),
        (0x2e624020, "raddhn v0.4h, v1.4s, v2.4s"),
        (0x0e22e020, "pmull v0.8h, v1.8b, v2.8b"),
        (0x4e22cc20, "fmla v0.4s, v1.4s, v2.4s"),
        (0x4ee2cc20, "fmls v0.2d, v1.2d, v2.2d"),
        (0x4e421420, "fadd v0.8h, v1.8h, v2.8h"),
        (0x6e62fc20, "fdiv v0.2d, v1.2d, v2.2d"),
        (0x4ea2fc20, "frsqrts v0.4s, v1.4s, v2.4s"),
        (0x6e621c20, "bsl v0.16b, v1.16b, v2.16b"),
        (0x4ea11c20, "mov v0.16b, v1.16b"),
        (0x4e427820, "zip2 v0.8h, v1.8h, v2.8h"),
        (0x2e022820, "ext v0.8b, v1.8b, v2.8b, #5"),
        (0x4e080c60, "dup v0.2d, x3"),
        (0x6ea04820, "clz v0.4s, v1.4s"),
        (0x6ef9f820, "fsqrt v0.8h, v1.8h"),
        (0x4ee1b820, "fcvtzs v0.2d, v1.2d"),
        (0x6ea0d820, "fcmle v0.4s, v1.4s, #0.0"),
        (0x4e31b820, "addv b0, v1.16b"),
        (0x0eb0c820, "fminnmv h0, v1.4h"),
        (0x0ea06820, "sadalp v0.1d, v1.2s"),
        (0x6e212820, "sqxtun2 v0.16b, v1.8h"),
        (0x6f790420, "ushr v0.2d, v1.2d, #7"),
        (0x0f2fa420, "sshll v0.2d, v1.2s, #15"),
        (0x0f138c20, "rshrn v0.4h, v1.4s, #13"),
        (0x4f43fc20, "fcvtzs v0.2d, v1.2d, #61"),
        (0x4f05e561, "movi v1.16b, #171"),
        (0x4f01a782, "movi v2.8h, #60, lsl #8"),
        (0x6f01d723, "mvni v3.4s, #57, msl #16"),
        (0x6f02e6a4, "movi v4.2d, #0xff00ff00ff00ff"),
        (0x2f05e544, "movi d4, #0xff00ff00ff00ff00"),
        (0x6f005465, "bic v5.4s, #3, lsl #16"),
        (0x4f03f606, "fmov v6.4s, #1.0"),
        (0x6f02f407, "fmov v7.2d, #0.125"),
        (0x4f04fc09, "fmov v9.8h, #-2.0"),
        (0x0e130483, "dup v3.8b, v4.b[9]"),
        (0x6e1a24c2, "mov v2.h[6], v6.h[2]"),
        (0x4e1c1c42, "mov v2.s[3], w2"),
        (0x4e183c41, "mov x1, v2.d[1]"),
        (0x0e0f3c64, "umov w4, v3.b[7]"),
        (0x4e142c64, "smov x4, v3.s[2]"),
        (0x5e180441, "mov d1, v2.d[1]"),
        (0x3d400820, "ldr b0, [x1, #2]"),
        (0x7d000820, "str h0, [x1, #4]"),
        (0xbd400820, "ldr s0, [x1, #8]"),
        (0xfc1f9020, "stur d0, [x1, #-7]"),
        (0x3dc00820, "ldr q0, [x1, #32]"),
        (0xadff07e0, "ldp q0, q1, [sp, #-32]!"),
        (0x2cc10440, "ldp s0, s1, [x2], #8"),
        (0x6d010460, "stp d0, d1, [x3, #16]"),
        (0x9c000200, "ldr q0, 0x40"),
    ]);
}

fn check(cases: &[(u32, &str)]) {
    for &(word, expected) in cases {
        let bytes = word.to_le_bytes();
        let i = read(&bytes);
        assert_eq!(i.bytes, bytes, "{expected}");
        #[cfg(feature = "format")]
        {
            let mut s = String::new();
            format(&i, varcha_core::Syntax::Default, &mut s).unwrap();
            assert_eq!(s, expected, "{word:08x}");
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 4];
            assert_eq!(encode(&i, 0, &mut out), Ok(4));
            assert_eq!(out, bytes);
        }
    }
}

#[test]
fn access_and_condition_metadata() {
    let i = read(&[0x27, 0xb4, 0x62, 0x1e]);
    assert_eq!(condition(&i), Some(11));
    assert_eq!((i.effects.read, i.effects.written), (NF | VF, NZCV));
    assert_eq!((i.effects.reads, i.effects.writes), (3, 0));
    let i = read(&[0x62, 0x0c, 0x24, 0x1e]);
    assert_eq!(condition(&i), Some(0));
    assert_eq!((i.effects.read, i.effects.written), (ZF, 0));
    let i = read(&[0x20, 0xcc, 0x22, 0x4e]);
    assert_eq!((i.effects.reads, i.effects.writes), (7, 1));
    assert_eq!(i.operands[0], Reg(FpView::V4S.reg(0).unwrap()));
    let i = read(&[0xc2, 0x24, 0x1a, 0x6e]);
    assert_eq!((i.effects.reads, i.effects.writes), (3, 1));
    assert_eq!(&i.operands()[2..], &[Imm(6), Imm(2)]);
    let i = read(&[0xe0, 0x07, 0xff, 0xad]);
    assert_eq!(i.modifiers, WRITEBACK);
    assert_eq!((i.effects.reads, i.effects.writes), (4, 3));
    let Mem(m) = i.operands[2] else { panic!() };
    assert_eq!((m.width, m.base, m.displacement), (128, SP, -32));
    let i = read(&[0x07, 0x90, 0xee, 0x1e]);
    assert_eq!(i.operands[1], Imm(0x3d00));
    assert_eq!(fp_immediate(&i), Some(1.25));
}

#[test]
fn invalid_and_incomplete_encodings() {
    for word in [
        0x1e21_2009u32, // FCMP (zero) requires bits 2:0 == 000.
        0x1e02_0000,
        0x0ee2_8420,
        0x0e18_0c60,
        0x2e02_4020,
        0x7dc0_0820,
    ] {
        assert!(
            decode(FULL, &word.to_le_bytes(), 0, State::default(), true).is_err(),
            "{word:08x}"
        );
    }
    let overlapping = read(&[0x00, 0x00, 0xe0, 0xad]);
    assert!(!overlapping.available && load::effects(&overlapping).unwrap().constrained);
    for n in 0..4 {
        assert_eq!(
            decode(
                FULL,
                &[0x41, 0x28, 0x23, 0x1e][..n],
                0,
                State::default(),
                false
            ),
            Err(Error::NeedMore(4 - n))
        );
    }
}

#[cfg(feature = "encode")]
#[test]
fn checked_edits_and_relocation() {
    let mut i = read(&[0x41, 0x28, 0x23, 0x1e]);
    i.operands[0] = Reg(FpView::D.reg(1).unwrap());
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Operand));
    i.operands[0] = Reg(FpView::S.reg(31).unwrap());
    let mut out = [0; 4];
    assert_eq!(encode(&i, 0, &mut out), Ok(4));
    assert_eq!(out, [0x5f, 0x28, 0x23, 0x1e]);
    let mut i = read(&[0x02, 0x10, 0x2e, 0x1e]);
    i.operands[1] = Imm(0xc0000000);
    encode(&i, 0, &mut out).unwrap();
    assert_eq!(fp_immediate(&read(&out)), Some(-2.0));
    for (word, slot, new_value) in [
        (0x1e2e1002u32, 1, 1u64),
        (0x1e03c023, 2, 33),
        (0x9e580c43, 2, 0),
        (0x1e62b427, 2, 16),
        (0x6e1a24c2, 2, 8),
        (0x6e1a24c2, 3, 8),
        (0x6f790420, 2, 0),
        (0x6f790420, 2, 65),
        (0x6f02e6a4, 1, 0x101),
        (0x2e022820, 3, u64::MAX),
        (0x4f01a782, 2, 16),
    ] {
        let raw = word.to_le_bytes();
        let mut i = read(&raw);
        i.operands[slot] = Imm(new_value);
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Range), "{word:08x}");
    }
    let mut i = read(&[0x20, 0x08, 0xc0, 0x3d]);
    let Mem(ref mut m) = i.operands[1] else {
        panic!()
    };
    m.displacement = 17;
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Alignment));
    let i = read(&[0, 2, 0, 0x9c]);
    assert_eq!(encode(&i, 0x1000, &mut []), Err(Error::Capacity(4)));
    assert_eq!(encode(&i, 0x200000, &mut []), Err(Error::Range));
    encode(&i, 0x1000, &mut out).unwrap();
    let moved = decode(FULL, &out, 0x1000, State::default(), true)
        .unwrap()
        .0;
    assert_eq!(moved.operands, i.operands);
}
