//! LLVM MC 21.1.0 examples and architectural access/operand checks.
#![cfg(all(feature = "asm", feature = "format"))]
#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use varcha_arm::*;
use varcha_core::{Error, Flow, Instruction, Operand::*, Profile, State, Syntax};

fn verify(p: Profile, word: u32, line: &str) -> Instruction<'static> {
    let bytes = if p.mode == 16 {
        word.rotate_left(16)
    } else {
        word
    }
    .to_le_bytes();
    let (i, _) =
        decode(p, &bytes, 0, State::default(), true).unwrap_or_else(|e| panic!("{word:08x} {e:?}"));
    let mut text = String::new();
    format(&i, Syntax::Default, &mut text).unwrap();
    assert_eq!(text, line);
    let mut out = [0; 4];
    assert_eq!(encode(&i, 0, &mut out), Ok(4));
    assert_eq!(out, bytes);
    // Keep an owned representative for mutation without retaining source bytes.
    let mut copy = Instruction::new(p, 0, &[], i.code, i.mnemonic);
    for (a, b) in copy.operands.iter_mut().zip(i.operands) {
        *a = match b {
            Reg(n) => Reg(n),
            Imm(v) => Imm(v),
            Mem(m) => Mem(m),
            None => None,
            _ => panic!(),
        };
    }
    copy.modifiers = i.modifiers;
    copy.effects = i.effects;
    copy.flow = i.flow;
    copy.advance = 4;
    assert_eq!(encode(&copy, 0, &mut out), Ok(4));
    assert_eq!(out, bytes);
    copy
}
fn checked(i: &Instruction<'_>, word: u32) {
    let mut out = [0; 4];
    assert_eq!(encode(i, 0, &mut out), Ok(4));
    assert_eq!(u32::from_le_bytes(out), word);
}
fn rejects(i: &Instruction<'_>) {
    let mut out = [0xcc; 4];
    assert!(encode(i, 0, &mut out).is_err());
    assert_eq!(out, [0xcc; 4]);
}

#[test]
fn aes_sha_polynomial_and_crc() {
    let p = A64.with_options(CRYPTO_EXT);
    let a = verify(p, 0x4e284820, "aese v0.16b, v1.16b");
    assert_eq!((a.effects.reads, a.effects.writes), (3, 1));
    let s = verify(p, 0xce628020, "sha512h q0, q1, v2.2d");
    assert_eq!(s.effects.reads, 7);
    let e = verify(p, 0xce031041, "eor3 v1.16b, v2.16b, v3.16b, v4.16b");
    assert_eq!(e.effects.reads, 14);
    let mut tt = verify(p, 0xce43a041, "sm3tt1a v1.4s, v2.4s, v3.s[2]");
    tt.operands[3] = Imm(3);
    checked(&tt, 0xce43b041);
    tt.operands[3] = Imm(4);
    rejects(&tt);
    let mut x = verify(p, 0xce839441, "xar v1.2d, v2.2d, v3.2d, #37");
    x.operands[3] = Imm(64);
    rejects(&x);
    verify(
        A64.with_options(CRC32 | NO_FP),
        0x9ac24c20,
        "crc32x w0, w1, x2",
    );
    #[cfg(feature = "wip-arm32")]
    {
        let p = A32.with_options(CRYPTO | CRC32);
        let thumb = THUMB.with_options(CRYPTO | CRC32);
        for (a, b, line) in [
            (0xf3b00302, 0xffb00302, "aese.8 q0, q1"),
            (0xf2020c44, 0xef020c44, "sha1c.32 q0, q1, q2"),
            (0xf2a22e03, 0xefa22e03, "vmull.p64 q1, d2, d3"),
            (0xe1410042, 0xfac1f0a2, "crc32w r0, r1, r2"),
        ] {
            let i = verify(p, a, line);
            let j = verify(thumb, b, line);
            assert_eq!(i.operands, j.operands);
            assert_eq!(i.effects, j.effects);
            assert!(matches!(
                decode(
                    thumb,
                    &b.rotate_left(16).to_le_bytes(),
                    0,
                    State { a: 8, b: 0 },
                    true
                ),
                Err(Error::Context)
            ));
        }
        let aes = crypto::assemble(
            p,
            0,
            crypto::AESE,
            &[crypto::q32(15).unwrap(), crypto::q32(0).unwrap()],
        )
        .unwrap();
        let e = simd::effects(&aes).unwrap();
        assert_eq!((e.vector_read, e.vector_written), (0xc0000003, 0xc0000000));
        checked(&aes, 0xf3f0e300);
        assert!(matches!(
            decode(p, &0xf3b01302u32.to_le_bytes(), 0, State::default(), true),
            Err(Error::Invalid)
        ));
        assert!(matches!(
            decode(p, &0xe141f042u32.to_le_bytes(), 0, State::default(), true),
            Err(Error::Invalid)
        ));
    }
    for p in [
        A32.with_options(SHA3),
        THUMB.with_options(M_PROFILE | AES),
        A64.with_options(NO_ASIMD | AES),
    ] {
        assert!(matches!(
            decode(p, &[0; 4], 0, State::default(), true),
            Err(Error::Profile)
        ));
    }
}

#[test]
fn optional_simd_and_scalar() {
    for (feature, word, line) in [
        (DOTPROD, 0x4e829420, "sdot v0.4s, v1.16b, v2.16b"),
        (FCMA, 0x6f827820, "fcmla v0.4s, v1.4s, v2.s[1], #270"),
        (BF16, 0x4f5ff841, "bfdot v1.4s, v2.8h, v31.2h[2]"),
        (BF16, 0x6e42ec20, "bfmmla v0.4s, v1.8h, v2.8h"),
        (I8MM, 0x4e82a420, "smmla v0.4s, v1.16b, v2.16b"),
        (RDM, 0x7e828420, "sqrdmlah s0, s1, s2"),
        (FHM, 0x4e22ec20, "fmlal v0.4s, v1.4h, v2.4h"),
        (FRINTTS, 0x6e21e820, "frint32x v0.4s, v1.4s"),
        (JSCVT, 0x1e7e0020, "fjcvtzs w0, d1"),
    ] {
        let i = verify(A64.with_options(feature), word, line);
        let bytes = word.to_le_bytes();
        let inactive = decode(A64, &bytes, 0, State::default(), true).unwrap().0;
        assert!(!inactive.available);
        assert_eq!(inactive.operands, i.operands);
        assert_eq!(inactive.effects, i.effects);
        assert_eq!(
            i.effects.reads,
            if matches!(feature, JSCVT | FRINTTS) {
                2
            } else {
                7
            }
        );
        if feature == JSCVT {
            assert_eq!((i.effects.written, i.effects.cleared), (ZF, NF | CF | VF));
            assert_eq!(simd::effects(&i).unwrap().gpr_written, 1);
        }
    }
    let args = [
        simd::reg(FpView::V4S, 0).unwrap(),
        simd::reg(FpView::V16B, 1).unwrap(),
        simd::reg(FpView::V16B, 2).unwrap(),
    ];
    assert_eq!(
        simd::assemble(A64, 0, simd::SDOT4S, &args),
        Err(Error::Profile)
    );
    let p = A64.with_options(DOTPROD);
    checked(
        &simd::assemble(p, 0, simd::SDOT4S, &args).unwrap(),
        0x4e829420,
    );
    assert!(simd::assemble(p, 0, simd::SDOT4S, &[args[1], args[0], args[2]]).is_err());
    let mut fields = [args[0], args[0], args[0], Imm(1), Imm(270)];
    let p = A64.with_options(FCMA);
    for (slot, value) in [(3, 2), (4, 360), (4, 91)] {
        let mut bad = fields;
        bad[slot] = Imm(value);
        assert!(simd::assemble(p, 0, simd::FCMLA_ELEMENT4S, &bad).is_err());
    }
    fields[2] = simd::reg(FpView::V4S, 2).unwrap();
    checked(
        &simd::assemble(p, 0, simd::FCMLA_ELEMENT4S, &fields).unwrap(),
        0x6f827800,
    );
}

#[test]
fn list_masks_lane_edits_and_indexed_addressing() {
    let t = verify(A64, 0x4e0223e0, "tbl v0.16b, {v31.16b, v0.16b}, v2.16b");
    let e = simd::effects(&t).unwrap();
    assert_eq!((e.vector_read, e.vector_written), (0x80000005, 1));
    let mut ld = verify(
        A64,
        0x4dffb05e,
        "ld4 {v30.s, v31.s, v0.s, v1.s}[3], [x2], #16",
    );
    let e = simd::effects(&ld).unwrap();
    assert_eq!((e.vector_read, e.vector_written), (0xc0000003, 0xc0000003));
    assert_eq!((e.gpr_read, e.gpr_written), (4, 4));
    ld.operands[3] = Imm(0);
    checked(&ld, 0x0dffa05e);
    ld.operands[3] = Imm(4);
    rejects(&ld);
    let r = verify(A64, 0x4dc3cfe0, "ld1r {v0.2d}, [sp], x3");
    let e = simd::effects(&r).unwrap();
    assert_eq!((e.gpr_read, e.gpr_written), (0x80000008, 0x80000000));
    let mut r = verify(A64, 0x3ce3d841, "ldr q1, [x2, w3, sxtw #4]");
    let e = simd::effects(&r).unwrap();
    assert_eq!((e.gpr_read, e.gpr_written), (12, 0));
    let Mem(m) = &mut r.operands[1] else { panic!() };
    m.scale = 4;
    rejects(&r);
    for word in [0x0e030c20u32, 0x6e020c20] {
        let bytes = word.to_le_bytes();
        let (i, _) = decode(A64, &bytes, 0, State::default(), true).unwrap();
        assert_ne!(i.modifiers & COPY_UNUSED, 0);
        let op = simd::Op::of(&i).unwrap();
        checked(&simd::assemble(A64, 0, op, i.operands()).unwrap(), word);
    }
}

#[test]
fn registers_system_operations_and_control() {
    for (word, line) in [
        (0xd53b4200, "mrs x0, nzcv"),
        (0xd51b4201, "msr nzcv, x1"),
        (0xd53bd040, "mrs x0, tpidr_el0"),
        (0xd53345c0, "mrs x0, s2_3_c4_c5_6"),
        (0xd5033bbf, "dmb ish"),
        (0xd5033f9f, "dsb sy"),
        (0xd5033fdf, "isb"),
        (0xd5033f5f, "clrex"),
        (0xd50be866, "sys #3, c14, c8, #3, x6"),
        (0xd52b7864, "sysl x4, #3, c7, c8, #3"),
        (0xd50b7420, "dc zva, x0"),
        (0xd5032fff, "hint #127"),
        (0xd5034fdf, "msr daifset, #15"),
        (0xd50041bf, "msr spsel, #1"),
        (0xd69f03e0, "eret"),
        (0xd4a00001, "dcps1 #0"),
    ] {
        let i = verify(A64, word, line);
        if i.mnemonic == "eret" {
            assert_eq!(i.flow, Flow::Return)
        }
        if i.mnemonic == "dcps1" {
            assert_eq!(i.flow, Flow::Trap)
        }
    }
    let flags = system::Register::new(3, 3, 4, 2, 0).unwrap();
    assert_eq!(flags, system::NZCV);
    assert_eq!(flags.fields(), [3, 3, 4, 2, 0]);
    assert!(system::Register::new(1, 3, 4, 2, 0).is_err());
    let read = system::transfer(A64, 0, true, flags, 0).unwrap();
    let mut write = system::transfer(A64, 0, false, flags, 1).unwrap();
    checked(&read, 0xd53b4200);
    checked(&write, 0xd51b4201);
    assert_eq!((read.effects.read, write.effects.written), (NZCV, NZCV));
    write.operands[0] = Reg(WZR);
    rejects(&write);
}

#[test]
fn barriers_and_thumb_it_state() {
    let cases = [
        (A64, 0xd5033bbf),
        #[cfg(feature = "wip-arm32")]
        (A32, 0xf57ff05b),
        #[cfg(feature = "wip-arm32")]
        (THUMB, 0xf3bf8f5b),
    ];
    for (p, w) in cases {
        let expected = verify(p, w, "dmb ish");
        let i = system::barrier(p, 0, system::Barrier::DataMemory, 11).unwrap();
        assert_eq!((i.operands, i.code), (expected.operands, expected.code));
        assert!(system::barrier(p, 0, system::Barrier::DataMemory, 16).is_err());
    }
    #[cfg(feature = "wip-arm32")]
    for (it, last, line) in [
        (8, 0x5f, "dmbeq sy"),
        (0x18, 0x2f, "clrexne"),
        (0xb8, 0x4b, "dsblt ish"),
        (0x28, 0x6f, "isbhs"),
    ] {
        let bytes = [it, 0xbf, 0xbf, 0xf3, last, 0x8f];
        let (a, state) = decode(THUMB, &bytes, 0, State::default(), true).unwrap();
        let (b, next) = decode(THUMB, &bytes[2..], 2, state, true).unwrap();
        assert_eq!(next, State::default());
        let mut text = String::new();
        format(&b, Syntax::Default, &mut text).unwrap();
        assert_eq!(text, line);
        assert_eq!(check_move(&b), Err(Error::Context));
        let mut out = [0; 6];
        assert_eq!(encode_group(&[a, b], 0x40, &mut out), Ok(6));
        assert_eq!(out, bytes);
    }
}
