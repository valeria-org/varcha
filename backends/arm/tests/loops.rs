//! DDI0553B.v B3.28–29, C2.3.4.4 and C2.4.20/67/103/492.
use varcha_arm::{
    loops::{self, Cache, Op, Op::*},
    *,
};
use varcha_core::{
    Error, Flow,
    Operand::{Imm, Reg, Target},
    Profile, State,
};

const P: Profile = THUMB.with_options(M_PROFILE | MVE);
const BASE: Profile = THUMB.with_options(M_PROFILE).with_extensions_1(mve::MAIN);
const S: State = State { a: 0, b: 0 };

#[test]
fn execution_paths_and_predicates() {
    // Includes the Arm B3.28 memcpy control pair, and a switch to an
    // uncounted LE. Thumb PC is IP+4, never word-aligned here.
    let cases: &[(u32, Op, &[_], Flow, u8, u8)] = &[
        (
            0xf042_c005,
            Wls,
            &[Reg(14), Reg(2), Target(0x100e)],
            Flow::Conditional,
            2,
            1,
        ),
        (0xf044_e001, Dls, &[Reg(14), Reg(4)], Flow::Next, 2, 1),
        (
            0xf00f_c801,
            Le,
            &[Reg(14), Target(0x1004)],
            Flow::Conditional,
            1,
            1,
        ),
        (
            0xf02f_c001,
            LeForever,
            &[Target(0x1006)],
            Flow::Branch,
            0,
            0,
        ),
        (
            0xf01f_c005,
            Letp,
            &[Reg(14), Target(0x0ffe)],
            Flow::Conditional,
            1,
            1,
        ),
        (0xf00f_e001, Lctp, &[], Flow::Next, 0, 0),
        (
            0xf0d0_e001,
            Bf,
            &[Target(0x1008), Target(0xffff1006)],
            Flow::Next,
            0,
            0,
        ),
        (
            0xf0e3_e001,
            Bfx,
            &[Target(0x1008), Reg(3)],
            Flow::Next,
            2,
            0,
        ),
        (
            0xf0c0_c001,
            Bfl,
            &[Target(0x1008), Target(0xfffc1006)],
            Flow::Next,
            0,
            0,
        ),
        (
            0xf17e_e001,
            Bflx,
            &[Target(0x100a), Reg(14)],
            Flow::Next,
            2,
            0,
        ),
        (
            0xf7b6_efff,
            Bfcsel,
            &[Target(0x1024), Target(0x2004), Target(0x1028), Imm(13)],
            Flow::Next,
            0,
            0,
        ),
    ];
    for &(w, op, args, flow, read, write) in cases {
        let wire = w.rotate_left(16).to_le_bytes();
        let (i, next) = decode(P, &wire, 0x1002, S, true).unwrap();
        assert_eq!(next, S);
        assert!(i.available);
        assert_eq!(i.operands(), args, "{op:?}");
        assert_eq!(
            (i.flow, i.effects.reads, i.effects.writes),
            (flow, read, write)
        );
        let info = loops::info(&i).unwrap();
        assert_eq!(i.effects.written, 0);
        assert_eq!(i.effects.read, if op == Bfcsel { NF | VF | ZF } else { 0 });
        assert_eq!(condition(&i), None);
        assert_eq!(
            info.link_bytes,
            match op {
                Bfl => 4,
                Bflx => 2,
                _ => 0,
            }
        );
        assert_eq!(info.set_bti, matches!(op, Bfx | Bflx));
        assert_eq!(info.ltpsize_read, matches!(op, Le | Letp | LeForever));
        assert_eq!(info.gpr_written, if write != 0 { 1 << 14 } else { 0 });
        assert_eq!(
            info.conditional_gpr_write,
            if write != 0 && op != Dls { 1 << 14 } else { 0 }
        );
        assert_eq!(
            info.ltpsize_write,
            if matches!(op, Letp | Lctp) {
                Some(4)
            } else {
                None
            }
        );
        assert_eq!(
            info.cache,
            match op {
                Le | Letp => Cache::Counted,
                LeForever => Cache::Forever,
                Dls | Wls => Cache::None,
                Lctp => Cache::ClearLoop,
                _ => Cache::Future,
            }
        );
        for n in 0..4 {
            assert_eq!(decode(P, &wire[..n], 0, S, true), Err(Error::Truncated));
            assert!(matches!(
                decode(P, &wire[..n], 0, S, false),
                Err(Error::NeedMore(_))
            ));
        }
        assert_eq!(Op::of(&i), Some(op));
        assert!(decode(THUMB, &wire, 0, S, true).is_err());
        assert!(decode(THUMB.with_options(M_PROFILE), &wire, 0, S, true).is_err());
        let base = decode(BASE, &wire, 0, S, true).unwrap().0;
        assert_eq!(base.available, !op.needs_mve());
        for it in [8, 12] {
            let item = decode(P, &wire, 0x1002, State { a: it, b: 0 }, true);
            if op.predicable() {
                let (j, after) = item.unwrap();
                assert_eq!(condition(&j), Some(0));
                assert_eq!(j.effects.read, ZF);
                assert_eq!(after.a, if it == 8 { 0 } else { 24 });
                assert_eq!(check_move(&j), Err(Error::Context));
            } else {
                assert_eq!(item, Err(Error::Context));
            }
        }
        assert_eq!(
            decode(P, &wire, 0x1002, State { a: 0, b: 8 }, true),
            Err(Error::Context)
        );
    }
}

#[cfg(feature = "asm")]
#[test]
fn every_form_builds_and_round_trips_in_both_byte_orders() {
    assert_eq!(loops::forms().len(), 19);
    for op in loops::forms() {
        let i = op.example().unwrap();
        assert_eq!(i.advance, 4);
        assert_eq!(Op::from_code(i.code), Some(op));
        assert_eq!(i.mnemonic, op.name());
        assert_eq!(i.bytes.len(), 0);
        let mut le = [0; 4];
        encode(&i, 0, &mut le).unwrap();
        let be = P.with_options(P.options | BIG_ENDIAN);
        let mut big = [0; 4];
        let (j, _) = op.assemble(be, 0, S, i.operands()).unwrap();
        encode(&j, 0, &mut big).unwrap();
        assert_eq!(big, [le[1], le[0], le[3], le[2]]);
        let d = decode(be, &big, 0, S, true).unwrap().0;
        assert_eq!(d.code, i.code);
        assert_eq!(d.operands(), i.operands());
        assert_eq!(d.effects, i.effects);
        assert_eq!(loops::info(&d), loops::info(&i));
        assert_eq!(
            op.assemble(BASE, 0, S, i.operands()).is_ok(),
            !op.needs_mve()
        );
        assert_eq!(op.assemble(THUMB, 0, S, i.operands()), Err(Error::Profile));
        let mut unexpected = i.operands().to_vec();
        unexpected.push(Imm(0));
        assert!(op.assemble(P, 0, S, &unexpected).is_err());
        if op.element_bits() != 0 {
            let info = loops::info(&i).unwrap();
            assert_eq!(8 << info.ltpsize_write.unwrap(), op.element_bits());
            assert_eq!(info.conditional_ltpsize_write, i.flow == Flow::Conditional);
        }
    }
}

#[cfg(feature = "asm")]
#[test]
fn address_boundaries_and_checked_edits() {
    let make = |op: Op, args: &[_]| op.assemble(P, 0xffff_fffc, S, args).map(|p| p.0);
    for (op, bits) in [(Bf, 17), (Bfl, 19), (Bfcsel, 13)] {
        let n = 1u64 << (bits - 1);
        for at in [
            0,
            n - 2,
            0x1_0000_0000 - n,
            0xffff_fffe,
            n,
            0xffff_fffe - n,
            0x1_0000_0000,
            1,
        ] {
            let args = [Target(30), Target(at), Target(34), Imm(13)];
            let result = make(op, &args[..if op == Bfcsel { 4 } else { 2 }]);
            if at == 1 {
                assert_eq!(result, Err(Error::Alignment));
            } else if at >= 0x1_0000_0000 || (n..0x1_0000_0000 - n).contains(&at) {
                assert_eq!(result, Err(Error::Range));
            } else {
                let i = result.unwrap();
                assert_eq!(i.operands[1], Target(at));
            }
        }
    }
    for point in [0, 1, 2, 30, 31, 32] {
        assert_eq!(
            make(Bfx, &[Target(point), Reg(2)]).is_ok(),
            matches!(point, 2 | 30)
        );
    }
    for rn in 0..=16 {
        let allowed = rn < 13 || rn == 14;
        for op in [Dls, Dlstp8, Dlstp64] {
            assert_eq!(make(op, &[Reg(14), Reg(rn)]).is_ok(), allowed);
        }
        assert_eq!(make(Bflx, &[Target(8), Reg(rn)]).is_ok(), allowed);
    }
    for cc in [14, 15, 16, u64::MAX] {
        assert_eq!(
            make(Bfcsel, &[Target(2), Target(0), Target(4), Imm(cc)]),
            Err(Error::Operand)
        );
    }
    let mut i = make(Bfcsel, &[Target(2), Target(0), Target(4), Imm(0)]).unwrap();
    i.operands[2] = Target(8);
    let mut dst = [0x55; 4];
    assert_eq!(encode(&i, i.ip, &mut dst), Err(Error::Range));
    i.operands[2] = Target(6);
    assert_eq!(encode(&i, i.ip, &mut []), Err(Error::Capacity(4)));
    i.operands[3] = Imm(14);
    assert_eq!(encode(&i, i.ip, &mut dst), Err(Error::Operand));
    assert_eq!(dst, [0x55; 4]);
    for target in [0, 2, 4094, 4096] {
        let forward = make(Wls, &[Reg(14), Reg(2), Target(target)]);
        let back = make(
            Letp,
            &[Reg(14), Target((0u32.wrapping_sub(target as u32)) as u64)],
        );
        assert_eq!(forward.is_ok(), target <= 4094);
        assert_eq!(back.is_ok(), target <= 4094);
    }
    assert!(make(Wls, &[Reg(4), Reg(2), Target(2)]).is_err());
    let mut real = make(Wls, &[Reg(14), Reg(2), Target(0)]).unwrap();
    assert_eq!(encode(&real, 0, &mut dst), Err(Error::Range));
    real.operands[2] = Target(6);
    assert_eq!(encode(&real, 0, &mut dst), Ok(4));
    assert_eq!(dst, [0x42, 0xf0, 1, 0xc8]);
    assert_eq!(
        decode(P, &dst, 0, S, true).unwrap().0.operands(),
        real.operands()
    );
}

#[test]
fn assignment_constraints_and_adjacent_vctp() {
    for w in [
        0xf04d_c001u32,
        0xf04f_e001,
        0xf05a_e001,
        0xf048_e003,
        0xf03f_c001,
        0xf00f_e801,
        0xf0ed_e001,
        0xf0ff_e001,
        0xf0b8_e001,
        0xf0bc_e001,
        0xf0f0_e003,
        0xf000_e003,
    ] {
        let raw = w.rotate_left(16).to_le_bytes();
        let i = decode(P, &raw, 0, S, true).unwrap().0;
        assert!(!i.available, "{w:x}");
        assert!(loops::info(&i).unwrap().constrained);
        assert_eq!(i.bytes, raw);
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut [0; 4]), Err(Error::Operand));
    }
    for w in [0xf000_e801u32, 0xf000_e803, 0xf00d_e801] {
        let raw = w.rotate_left(16).to_le_bytes();
        let i = decode(P, &raw, 0, S, true).unwrap().0;
        assert!(Op::of(&i).is_none());
        assert_eq!(i.mnemonic, "vctp.8");
        assert_eq!(mve::info(&i).unwrap().constrained, !i.available);
        assert_eq!(i.available, w == 0xf000_e801);
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut [0; 4]).is_ok(), i.available);
    }
}
