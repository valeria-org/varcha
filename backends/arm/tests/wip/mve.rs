use varcha_arm::*;
use varcha_core::{
    Error,
    Operand::{Imm, Reg},
    Profile, State,
};

const P: Profile = THUMB.with_options(M_PROFILE | MVE);
const FULL: Profile = THUMB
    .with_options(M_PROFILE | MVE | M_FP | FP16)
    .with_extensions_hi(mve::FLOAT);
fn raw(p: Profile, w: u32) -> [u8; 4] {
    if p.options & BIG_ENDIAN != 0 {
        w.to_be_bytes()
    } else {
        w.rotate_left(16).to_le_bytes()
    }
}

#[test]
fn catalog() {
    let mut keys = std::collections::BTreeSet::new();
    for op in mve::forms() {
        assert!(keys.insert(op.code()));
        assert_eq!(mve::Op::from_code(op.code()), Some(op));
        #[cfg(feature = "asm")]
        {
            let i = op.example().unwrap();
            let (j, _) = op
                .assemble(i.profile, 0, State::default(), i.operands())
                .unwrap();
            assert_eq!(i, j);
            let mut out = [0; 4];
            encode(&i, 0, &mut out).unwrap();
            let seen = decode(i.profile, &out, 0, State::default(), true)
                .unwrap()
                .0;
            assert_eq!(seen.code, i.code);
        }
    }
    assert_eq!(keys.len(), 846);
}

#[test]
fn vector_predicate_groups() {
    let words = [0xfe412f02, 0xef022846, 0xff122846, 0xef246848, 0xfe010f6f];
    let expected = [
        "vpteee.i8 eq, q0, q1",
        "vaddt.i8 q1, q1, q3",
        "vsube.i16 q1, q1, q3",
        "vadde.i32 q3, q2, q4",
        "vcmpe.u8 cs, q0, zr",
    ];
    let _ = expected;
    for p in [P, P.with_options(P.options | BIG_ENDIAN)] {
        let bytes = words.map(|w| raw(p, w));
        let mut s = State::default();
        let mut group = vec![];
        for (k, b) in bytes.iter().enumerate() {
            let (i, next) = decode(p, b, 4 * k as u64, s, true).unwrap();
            let f = mve::Op::of(&i).unwrap();
            let x = mve::info(&i).unwrap();
            assert_eq!(f.starts_group(), k == 0);
            assert_eq!(
                vector_then(&i),
                [None, Some(true), Some(false), Some(false), Some(false)][k]
            );
            assert_eq!(x.mask_before as u64, s.b);
            assert_eq!(x.mask_after as u64, next.b);
            assert_eq!(x.p0_read, k != 0);
            // Crossing from T to E after the first slot also inverts P0.
            assert_eq!(x.p0_written, matches!(k, 0 | 1 | 4));
            assert_eq!(x.gpr_read, 0);
            if k == 1 {
                assert_eq!((x.q_read, x.q_written), (10, 2))
            }
            if k == 4 {
                assert_eq!(i.operands(), &[Imm(2), Reg(160), Reg(mve::ZR)])
            }
            assert_eq!(check_move(&i), Err(Error::Context));
            #[cfg(feature = "asm")]
            {
                let (made, after) = f.assemble(p, i.ip, s, i.operands()).unwrap();
                assert!(made.bytes.is_empty());
                assert_eq!((made.advance, after), (4, next));
                assert_eq!(mve::info(&made), Some(x));
            }
            #[cfg(feature = "format")]
            {
                let mut out = String::new();
                format(&i, varcha_core::Syntax::Default, &mut out).unwrap();
                assert_eq!(out, expected[k]);
            }
            group.push(i);
            s = next;
        }
        assert_eq!(s, State::default());
        #[cfg(feature = "encode")]
        {
            let mut out = [0xca; 20];
            assert_eq!(
                encode_group(&group[..4], 0x100, &mut out),
                Err(Error::Context)
            );
            assert_eq!(out, [0xca; 20]);
            assert_eq!(encode_group(&group, 0x100, &mut out), Ok(20));
            assert_eq!(&out[..], bytes.concat());
        }
    }
}

#[test]
fn predicate_distinctions() {
    for (w, name) in [
        (0xfe310f4d, "vpnot"),
        (0xfe710f4d, "vpst"),
        (0xfe3b0f05, "vpsel"),
        (0xf02ee801, "vctp.32"),
        (0xfe030f40, "vcmp.i8"),
    ] {
        let b = raw(P, w);
        let (i, next) = decode(P, &b, 0, State::default(), true).unwrap();
        assert_eq!(i.mnemonic, name);
        assert!(i.available);
        let op = mve::Op::of(&i).unwrap();
        assert_eq!(mve::Op::from_code(op.code()), Some(op));
        assert_eq!(next.b, if name == "vpst" { 8 } else { 0 });
        assert_eq!(
            decode(P, &b, 0, State { a: 8, b: 0 }, true),
            Err(Error::Context)
        );
        assert_eq!(
            decode(P, &b, 0, State { a: 0, b: 8 }, true).is_err(),
            name == "vpst"
        );
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 4];
            encode(&i, 0, &mut out).unwrap();
            assert_eq!(out, b);
        }
    }
    for w in [0xee731f60, 0xff160d58, 0xfe310f08] {
        let b = raw(FULL, w);
        for p in [P, FULL.with_extensions_hi(0), FULL] {
            let (i, _) = decode(p, &b, 0, State::default(), true).unwrap();
            assert_eq!(i.available, p == FULL);
            assert!(mve::info(&i).unwrap().floating_point);
            #[cfg(feature = "encode")]
            if !i.available {
                assert_eq!(encode(&i, 0, &mut [0; 4]), Err(Error::Profile))
            }
        }
    }
    assert!(check_profile(P.with_extensions_hi(mve::FLOAT)).is_err());
    for w in [0xfe030f4d, 0xf00de801] {
        let b = raw(P, w);
        let i = decode(P, &b, 0, State::default(), true).unwrap().0;
        assert!(mve::info(&i).unwrap().constrained);
        assert!(!i.available);
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut [0; 4]), Err(Error::Operand));
    }
}

#[cfg(feature = "asm")]
#[test]
fn masks_and_operand_edits() {
    for mask in 1..=15 {
        let start = mve::Op::from_code(0xfe410f00).unwrap();
        let args = [Imm(0), Reg(165), Reg(162), Imm(mask)];
        let (mut i, mut s) = start.assemble(P, 0, State::default(), &args).unwrap();
        let f = mve::Op::from_code(0xef000840).unwrap();
        let mut count = 0;
        while s.b != 0 {
            assert_eq!(start.assemble(P, 0, s, &args), Err(Error::Context));
            count += 1;
            let (j, next) = f
                .assemble(P, 4 * count, s, &[Reg(160), Reg(161), Reg(162)])
                .unwrap();
            assert_eq!(j.effects.reads, 7);
            s = next;
        }
        assert_eq!(count, 4 - mask.trailing_zeros() as u64);
        for (index, bad) in [
            (0, Imm(2)),
            (1, Reg(168)),
            (2, Reg(0)),
            (3, Imm(0)),
            (3, Imm(16)),
        ] {
            let mut out = [0x88; 4];
            i.operands[index] = bad;
            assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
            assert_eq!(out, [0x88; 4]);
            i.operands[index] = args[index];
        }
    }
}

#[test]
fn core_register_ownership() {
    let main = THUMB.with_options(M_PROFILE).with_extensions_hi(mve::MAIN);
    assert_eq!(
        check_profile(THUMB.with_extensions_hi(mve::MAIN)),
        Err(Error::Profile)
    );
    let names = [
        (0xea50_412d, "asrl", "orrs.w"),
        (0xea5e_410d, "lsll", "orrs.w"),
        (0xea5f_418d, "uqrshll", "movs.w"),
    ];
    let it = State { a: 8, b: 0 };
    for (w, shift, arm) in names {
        let data = raw(P, w);
        let (a, _) = decode(THUMB, &data, 0, State::default(), true).unwrap();
        assert_eq!(a.mnemonic, arm);
        assert!(mve::info(&a).is_none());
        for p in [P, main] {
            let (i, end) = decode(p, &data, 0, it, true).unwrap();
            assert_eq!(end, State::default());
            assert_eq!(i.mnemonic, shift);
            assert_eq!(i.available, p == P);
            assert_eq!(
                i.effects.read,
                Z | if shift == "uqrshll" { media::Q } else { 0 }
            );
            let x = mve::info(&i).unwrap();
            assert_eq!(x.gpr_written, 2 | if shift == "asrl" { 1 } else { 1 << 14 });
            assert_eq!(x.gpr_read, x.gpr_written | 16);
            assert!(!x.may_set_qc && !x.p0_read);
            #[cfg(feature = "encode")]
            if p == main {
                assert_eq!(encode(&i, 0, &mut [0; 4]), Err(Error::Profile))
            }
        }
    }
    let b = raw(P, 0xea5f_8030);
    for p in [P, main] {
        let (i, _) = decode(p, &b, 0, State::default(), true).unwrap();
        assert_eq!(i.mnemonic, "csel");
        assert_eq!(i.operands(), [Reg(0), Reg(mve::ZR), Reg(0), Imm(3)]);
        assert_eq!((i.effects.read, i.effects.reads), (C, 4));
        assert_eq!(decode(p, &b, 0, it, true), Err(Error::Context));
    }
    for w in [
        0xea5d_8030,
        0xea50_80f0,
        0xea50_010d,
        0xea50_110d,
        0xea50_0d0f,
    ] {
        let bytes = raw(P, w);
        let i = decode(P, &bytes, 0, State::default(), true).unwrap().0;
        assert!(
            !i.available && mve::info(&i).unwrap().constrained,
            "{w:08x}"
        );
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut [0; 4]), Err(Error::Operand))
    }
}

#[test]
fn memory_and_predicates() {
    for p in [P, P.with_options(P.options | BIG_ENDIAN)] {
        let block = State { a: 0, b: 8 };
        for (w, reads, writes, gr, gw, qr, qw, width) in [
            (0xfc9d_0f43, 2, 1, 1 << 13, 0, 2, 1, 128),
            (0xed98_0f40, 2, 1, 1, 0, 0, 1, 64),
            (0xeca2_aec0, 1, 2, 4, 4, 32, 0, 64),
            (0xfd32_ff7f, 2, 1, 0, 0, 2, 130, 128),
            (0xfda2_fe42, 1, 2, 0, 0, 130, 2, 128),
            (0xec80_0e00, 1, 2, 1, 0, 1, 0, 128),
        ] {
            let b = raw(p, w);
            let (i, end) = decode(p, &b, 0, block, true).unwrap();
            assert_eq!(end, State::default());
            assert_eq!((i.effects.reads, i.effects.writes), (reads, writes));
            let x = mve::info(&i).unwrap();
            assert!(x.p0_read && !x.constrained);
            assert_eq!(
                (x.gpr_read, x.gpr_written, x.q_read, x.q_written),
                (gr, gw, qr, qw)
            );
            assert!(matches!(i.operands[1],varcha_core::Operand::Mem(m) if m.width==width));
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 4];
                encode(&i, 0, &mut out).unwrap();
                assert_eq!(out, b);
                assert_eq!(encode(&i, 4, &mut out), Err(Error::Context));
            }
        }
        let b = raw(p, 0xfcb0_1e61);
        assert_eq!(decode(p, &b, 0, block, true), Err(Error::Context));
        let (i, _) = decode(p, &b, 0, State::default(), true).unwrap();
        let x = mve::info(&i).unwrap();
        assert_eq!(
            (x.gpr_read, x.gpr_written, x.q_read, x.q_written),
            (1, 1, 15, 15)
        );
        assert_eq!((i.effects.reads, i.effects.writes), (31, 15));
        for w in [
            0xfcb0_fe61,
            0xfcb0_fe00,
            0xed9f_1e00,
            0xedbd_1e00,
            0xfc90_0f40,
            0xfc91_0e03,
            0xfd90_1e00,
        ] {
            let b = raw(p, w);
            let (i, _) = decode(p, &b, 0, State::default(), true).unwrap();
            assert!(
                !i.available && mve::info(&i).unwrap().constrained,
                "{w:08x}"
            );
            #[cfg(feature = "encode")]
            assert_eq!(encode(&i, 0, &mut [0; 4]), Err(Error::Operand));
        }
    }
}

#[test]
fn vector_carry_status_and_rotations() {
    for w in [0xee30_0f00, 0xee30_1f00, 0xfe30_0f00, 0xfe30_1f00] {
        let b = raw(P, w);
        let x = decode(P, &b, 0, State::default(), true).unwrap().0;
        let y = decode(P, &b, 0, State { a: 0, b: 8 }, true).unwrap().0;
        let c = C << 9;
        let all = vfp::FPSCR_NZCV;
        assert_eq!(x.effects.cleared, all & !c);
        assert_eq!(x.effects.written, c);
        if w & 4096 != 0 {
            assert_eq!(x.effects.read, 0);
            assert_eq!(y.effects.cleared, x.effects.cleared);
            assert_eq!(y.effects.read, 0);
        } else {
            assert_eq!(x.effects.read, c);
            assert_eq!(y.effects.cleared, 0);
            assert_eq!(y.effects.read, all);
        }
    }
    for (w, read, written) in [
        (
            0xfc24_6842,
            vfp::FPSCR_CONTROL | vfp::FPSCR_EXCEPTIONS,
            vfp::FPSCR_EXCEPTIONS,
        ),
        (0xeea8_0fce, 0, 0),
        (0xef00_0050, neon::FPSCR_QC, neon::FPSCR_QC),
    ] {
        let b = raw(FULL, w);
        let i = decode(FULL, &b, 0, State::default(), true).unwrap().0;
        assert_eq!((i.effects.read, i.effects.written), (read, written));
        if w == 0xeea8_0fce {
            let x = mve::info(&i).unwrap();
            assert_eq!(
                (x.gpr_read, x.gpr_written, x.q_read, x.q_written),
                (1 << 14, 1 << 14, 1, 1)
            )
        }
    }
    #[cfg(feature = "asm")]
    {
        let args = [Reg(160), Reg(161), Reg(162), Imm(180)];
        let f = mve::Op::from_code(0xfc80_0840).unwrap();
        assert_eq!(
            f.assemble(FULL, 0, State::default(), &args),
            Err(Error::Operand)
        );
        assert_eq!(
            f.assemble(P, 0, State::default(), &args),
            Err(Error::Profile)
        );
    }
}

#[test]
fn shared_transfer_should_be_zero_fields() {
    // Includes ee2e_db7c, previously accepted through the generic VFP
    // fallback despite both its SP operand and its nonzero low field.
    for p in [P, P.with_options(P.options | BIG_ENDIAN)] {
        for w in [0xee2e_db70, 0xee2e_ab70, 0xeea0_0b30] {
            for low in 0..16 {
                let b = raw(p, w | low);
                let i = decode(p, &b, 0, State::default(), true).unwrap().0;
                let constrained = low != 0 || w == 0xee2e_db70;
                assert_eq!(i.modifiers & mve::TRANSFER_SBZ != 0, low != 0);
                assert_eq!(i.available, !constrained);
                assert_eq!(mve::info(&i).unwrap().constrained, constrained);
                #[cfg(feature = "encode")]
                if constrained {
                    assert_eq!(encode(&i, 0, &mut [0; 4]), Err(Error::Operand))
                }
            }
        }
    }
}
