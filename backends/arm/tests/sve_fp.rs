//! Boundary words cross-checked with LLVM 21/23 and Arm 2026-03 pseudocode.
#![cfg(all(feature = "asm", feature = "format"))]
use varcha_arm::{
    sve::{
        Policy,
        fp::{Field, Form},
    },
    *,
};
use varcha_core::{Error, Operand, Profile, State};

fn accepts(p: Profile, word: u32) -> bool {
    let raw = word.to_le_bytes();
    decode(p, &raw, 0, State::default(), true)
        .unwrap()
        .0
        .available
}
fn f(code: u32) -> Form {
    Form::from_code(code).unwrap()
}

fn sample(p: Profile, code: u32, args: &[u64], expected: u32, text: &str) -> sve::Info {
    let op = f(code);
    let i = op.assemble(p, 4, args).unwrap();
    assert!(i.available && i.bytes.is_empty());
    assert_eq!(i.advance, 4);
    let mut out = [0; 4];
    encode(&i, 8, &mut out).unwrap();
    assert_eq!(out, expected.to_le_bytes());
    let j = decode(p, &out, 8, State::default(), true).unwrap().0;
    assert_eq!(Form::of(&j), Some(op));
    assert_eq!(i.operands, j.operands);
    assert_eq!(i.effects, j.effects);
    let mut rendered = String::new();
    format(&j, Default::default(), &mut rendered).unwrap();
    assert_eq!(rendered, text);
    assert_eq!(i.effects.read, 0);
    assert_eq!(i.effects.written, 0);
    sve::info(&i).unwrap()
}

#[test]
fn reductions_are_fixed_width() {
    let key = 0x6490_a000;
    let profile = A64.with_options(SVE2).with_extensions(ext::SVE2P1);
    let d = f(key).describe();
    assert_eq!(d.fields[0], Field::Vector128);
    assert_eq!(d.element_bits, [32, 0, 32, 0, 0]);
    let m = sample(
        profile,
        key,
        &[31, 7, 9],
        0x6490_bd3f,
        "faddqv v31.4s, p7, z9.s",
    );
    assert_eq!(
        (m.policy, m.vector_read, m.vector_written, m.predicate_read),
        (Policy::Filter, 1 << 9, 1 << 31, 128)
    );
    assert!(!accepts(A64.with_options(SME2), key));
    assert!(accepts(
        A64.with_options(SME2).with_extensions(ext::SME2P1),
        key
    ));
    assert!(!accepts(
        A64.with_options(SVE2).with_extensions(ext::SME2P1),
        key
    ));
    assert!(f(key).assemble(profile, 0, &[32, 7, 9]).is_err());
    assert!(f(key).assemble(profile, 0, &[31, 8, 9]).is_err());
    let mut edited = f(key).assemble(profile, 0, &[31, 7, 9]).unwrap();
    edited.operands[0] = sve::z(31).unwrap();
    let mut out = [0xaa; 4];
    assert_eq!(encode(&edited, 0, &mut out), Err(Error::Operand));
    assert_eq!(out, [0xaa; 4]);
}

#[test]
fn top_conversions_keep_lower_elements() {
    let p = A64.with_options(SVE2).with_extensions(ext::SVE2P2);
    let narrow = sample(
        p,
        0x6480_a000,
        &[9, 7, 8],
        0x6480_bd09,
        "fcvtnt z9.h, p7/z, z8.s",
    );
    let widen = sample(
        p,
        0x6481_a000,
        &[9, 7, 8],
        0x6481_bd09,
        "fcvtlt z9.s, p7/z, z8.h",
    );
    assert_eq!(
        (narrow.policy, narrow.vector_read, narrow.vector_written),
        (Policy::Zero, 768, 512)
    );
    assert_eq!(
        (widen.policy, widen.vector_read, widen.vector_written),
        (Policy::Zero, 256, 512)
    );
    for code in [
        0x6402_a000,
        0x6480_a000,
        0x6481_a000,
        0x6482_a000,
        0x64c2_a000,
        0x64c3_a000,
    ] {
        assert!(sve::unary::Unary::from_code(code).is_none());
        assert_eq!(f(code).describe().policy, Policy::Zero);
        assert!(!accepts(
            A64.with_options(SVE2).with_extensions(ext::SVE2P1),
            code
        ));
        assert!(accepts(
            A64.with_options(SME2).with_extensions(ext::SME2P3),
            code
        ));
    }
    assert!(Form::from_code(0x6588_a000).is_none());
    assert!(Form::from_code(0x641a_8000).is_none());
}

#[test]
fn source_pairs() {
    let p = A64.with_options(SVE2 | FP8);
    let m = sample(
        p,
        0x650a_3c00,
        &[3, 30],
        0x650a_3fc3,
        "fcvtnt z3.b, {z30.s, z31.s}",
    );
    assert_eq!((m.vector_read, m.vector_written), (0xc0000008, 8));
    assert!(f(0x650a_3c00).describe().reads_fpmr);
    assert_eq!(f(0x650a_3400).describe().reads, 2);
    let v = A64.with_options(SVE2).with_extensions(ext::SVE2P3);
    let n = sample(
        v,
        0x658d_3400,
        &[1, 28],
        0x658d_3781,
        "fcvtzun z1.h, {z28.s, z29.s}",
    );
    assert_eq!((n.vector_read, n.vector_written), (0x30000000, 2));
    assert!(!accepts(
        A64.with_options(SVE2).with_extensions(ext::SVE2P2),
        0x658d_3400
    ));
    assert!(!f(0x658d_3400).describe().reads_fpmr);
    for (profile, code) in [(p, 0x650a_3c00), (v, 0x658d_3400)] {
        for idx in [1, 29, 31, 32, 256, u64::MAX] {
            assert!(f(code).assemble(profile, 0, &[0, idx]).is_err());
        }
        let raw = (code | 32).to_le_bytes();
        assert!(decode(profile, &raw, 0, State::default(), true).is_err());
        let mut i = f(code).assemble(profile, 0, &[1, 2]).unwrap();
        i.operands[1] = sve::z(31).unwrap();
        assert!(sve::info(&i).is_none());
        assert_eq!(encode(&i, 0, &mut [0; 4]), Err(Error::Operand));
    }
}

#[test]
fn split_lanes_and_streaming() {
    let p = A64.with_options(SVE2 | FP8FMA);
    let code = 0x6420_c000;
    let m = sample(
        p,
        code,
        &[31, 30, 7, 15],
        0x643f_cfdf,
        "fmlallbb z31.s, z30.b, z7.b[15]",
    );
    assert_eq!((m.vector_read, m.vector_written), (0xc0000080, 0x80000000));
    let desc = f(code).describe();
    assert_eq!((desc.lanes, desc.reads_fpmr), (16, true));
    for lane in 0..16 {
        let mut i = f(code).assemble(p, 0, &[31, 30, 7, 0]).unwrap();
        i.operands[3] = Operand::Imm(lane);
        let mut bytes = [0; 4];
        encode(&i, 0, &mut bytes).unwrap();
        let w = 0x6427_c3df | ((lane as u32 & 3) << 10) | ((lane as u32 >> 2) << 19);
        assert_eq!(bytes, w.to_le_bytes());
    }
    for args in [[0, 0, 7, 16], [0, 0, 8, 15], [0, 0, 0, u64::MAX]] {
        assert!(f(code).assemble(p, 0, &args).is_err());
    }
    let dot2 = 0x6420_4400;
    let dot4 = 0x6460_4400;
    let ssve = A64.with_options(SME2);
    for (e, expected) in [
        (0, [false, false, false]),
        (ext::SSVE_FP8FMA, [false, false, true]),
        (ext::SSVE_FP8DOT4, [false, true, true]),
        (ext::SSVE_FP8DOT2, [true, true, true]),
    ] {
        assert_eq!(
            [dot2, dot4, code].map(|w| accepts(ssve.with_extensions(e), w)),
            expected
        );
    }
    assert!(!accepts(
        A64.with_options(SVE2).with_extensions(ext::SSVE_FP8FMA),
        code
    ));
    assert!(accepts(A64.with_options(SME2 | FP8FMA), code));
    let d = sample(
        ssve.with_extensions(ext::SSVE_FP8DOT2),
        dot2,
        &[31, 30, 7, 7],
        0x643f_4fdf,
        "fdot z31.h, z30.b, z7.b[7]",
    );
    assert_eq!(d.element_bits, [16, 8, 8, 0]);
}

#[test]
fn matrix_and_bfloat_feature_separation() {
    let v = A64.with_options(SVE2);
    assert!(!accepts(v.with_extensions(ext::F16F32MM), 0x6420_e400));
    assert!(!accepts(v.with_extensions(ext::F16MM), 0x64a0_e000));
    assert!(!accepts(v.with_extensions(ext::SVE2P3), 0x64a0_e000));
    sample(
        v.with_extensions(ext::F16MM | ext::SVE2P2),
        0x64a0_e000,
        &[3, 4, 5],
        0x64a5_e083,
        "fmmla z3.h, z4.h, z5.h",
    );
    sample(
        v.with_extensions(ext::SVE_F16F32MM),
        0x6420_e400,
        &[3, 4, 5],
        0x6425_e483,
        "fmmla z3.s, z4.h, z5.h",
    );
    let b = v.with_extensions(ext::SVE_B16MM);
    sample(
        b,
        0x64e0_e000,
        &[3, 4, 5],
        0x64e5_e083,
        "bfmmla z3.h, z4.h, z5.h",
    );
    sample(
        b,
        0x6420_0800,
        &[31, 30, 7, 7],
        0x647f_0bdf,
        "bfmla z31.h, z30.h, z7.h[7]",
    );
    assert!(accepts(b, 0x6509_8000));
    assert!(!accepts(A64.with_options(SVE2 | BF16), 0x6420_0800));
    assert!(!accepts(A64.with_options(SVE2 | SVE_B16B16), 0x6509_8000));
    assert!(accepts(A64.with_options(SME2 | SME_B16B16), 0x6420_0800));
    assert!(accepts(A64.with_options(SME2), 0x6420_4000));
    assert!(!accepts(v.with_extensions(ext::F16F32DOT), 0x6420_4000));
    assert!(!accepts(A64.with_options(SME2), 0x6558_2000));
    assert!(accepts(A64.with_options(SME), 0x6540_0000));
}
