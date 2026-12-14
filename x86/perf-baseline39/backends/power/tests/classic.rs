use varcha_core::{
    Error, Flow,
    Operand::{Imm, Reg, Target},
    Profile, State, Target as Arch,
};
use varcha_power::{
    classic::{self, Destination, Op, Prediction},
    *,
};

fn order(p: Profile, w: u32) -> [u8; 4] {
    if p.options & LITTLE_ENDIAN == 0 {
        w.to_be_bytes()
    } else {
        w.to_le_bytes()
    }
}
const P10: Profile = PPC64.with_options(POWER10);

#[test]
fn disjoint_keys_and_profiles() {
    use std::collections::BTreeSet;
    let mut keys = BTreeSet::new();
    let mut names = BTreeSet::new();
    for op in classic::forms() {
        let i = op.example().unwrap();
        assert_eq!((i.code, i.profile), (op.code(), op.minimum()));
        assert!(keys.insert(op.code()));
        assert!(names.insert((i.mnemonic, op.prefix_relative())));
        assert_eq!(classic::Op::of(&i), Some(op));
        assert_eq!(
            Op::select(&i.mnemonic.to_uppercase(), op.prefix_relative()),
            Some(op)
        );
        let e = op.encoding();
        for (mut mask, fields) in [
            (e.fixed_mask, e.operand_masks),
            (e.prefix_fixed_mask, e.prefix_operand_masks),
        ] {
            if mask == 0 {
                assert_eq!(i.advance, 4);
                continue;
            }
            for field in fields {
                assert_eq!(mask & field, 0);
                mask |= field;
            }
            assert_eq!(mask, u32::MAX);
        }
        let mut other = i;
        other.profile = PPC32.with_options(VLE);
        assert!(Op::of(&other).is_none());
        other.profile = Profile::new(Arch::Arm, 64);
        assert!(Op::of(&other).is_none());
    }
    assert_eq!(keys.len(), 76);
    assert_eq!(
        classic::forms().filter(|op| op.minimum() == PPC32).count(),
        35
    );
    assert_eq!(
        classic::forms().filter(|op| op.minimum() == P10).count(),
        34
    );
    for code in [
        0x4c00_0460,
        0x0400_009c,
        0x0400_001e,
        0x6000_0000,
        0x4800_0004,
        0x4c00_1820,
        0xf800_0002,
        u32::MAX,
    ] {
        assert_eq!(Op::from_code(code), None);
    }
    assert_eq!(Op::select("b", true), None);
    assert_eq!(Op::select("blr", false), None);
}

#[test]
fn branch_conditions_and_hints() {
    // The branch target hint does not affect BO, BI or CTR. In particular
    // BH=01 on BCLR explicitly denotes a non-return in Book I Fig. 2.7.
    for p in [PPC32, P10] {
        let ip = if p.mode == 32 {
            0xffff_fffc
        } else {
            u64::MAX - 3
        };
        let destinations = [
            (0x4000_0000u32, Destination::Relative),
            (0x4000_0002, Destination::Absolute),
            (0x4c00_0020, Destination::LinkRegister),
            (0x4c00_0420, Destination::CountRegister),
            (0x4c00_0460, Destination::TargetRegister),
        ];
        for (code, target) in destinations {
            if code == 0x4c00_0460 && p.mode == 32 {
                continue;
            }
            for bo in 0..32u32 {
                for bi in [0, 1, 16, 31] {
                    for bh in 0..4 {
                        for lk in [0, 1] {
                            let w = code | bo << 21 | bi << 16 | bh << 11 | lk;
                            let b = w.to_be_bytes();
                            let result = decode(p, &b, ip, State::default(), true);
                            if target == Destination::CountRegister && bo & 4 == 0 {
                                assert_eq!(result, Err(Error::Invalid));
                                continue;
                            }
                            let i = result.unwrap().0;
                            let m = classic::branch_info(&i).unwrap();
                            assert_eq!(m.destination, target);
                            let use_ctr = matches!(bo,0..=3|8..=11|16..=19|24..=27);
                            assert_eq!(m.ctr_zero, use_ctr.then_some(bo & 2 != 0));
                            assert_eq!(m.cr_set, (bo < 16).then_some(bo >= 8));
                            assert_eq!(
                                i.effects.read,
                                if bo < 16 { 0x8000_0000u32 >> bi } else { 0 }
                            );
                            assert_eq!(i.modifiers & WRITE_CTR != 0, use_ctr);
                            assert_eq!(
                                i.modifiers & READ_CTR != 0,
                                use_ctr || target == Destination::CountRegister
                            );
                            assert_eq!(
                                i.modifiers & READ_LR != 0,
                                target == Destination::LinkRegister
                            );
                            assert_eq!(i.modifiers & WRITE_LR != 0, lk == 1);
                            assert_eq!(m.link_address, (lk == 1).then_some(0));
                            assert_eq!(m.bh, (code >> 26 == 19).then_some(bh as u8));
                            let reserved = matches!(bo, 5 | 13 | 17 | 19)
                                || (code >> 26 == 19
                                    && (bh == 2 || bh == 1 && target != Destination::LinkRegister));
                            assert_eq!(m.reserved_hint, reserved);
                            assert_eq!(
                                m.prediction,
                                match bo {
                                    5 | 13 | 17 | 19 => Prediction::Reserved,
                                    6 | 14 | 24 | 26 => Prediction::LikelyNotTaken,
                                    7 | 15 | 25 | 27 => Prediction::LikelyTaken,
                                    _ => Prediction::None,
                                }
                            );
                            if target == Destination::TargetRegister {
                                assert_eq!(extended::info(&i).unwrap().reserved_hint, reserved);
                            }
                            assert_eq!(
                                m.return_hint,
                                target == Destination::LinkRegister && bh == 0 && lk == 0
                            );
                            assert_eq!(
                                i.flow,
                                if lk == 1 {
                                    Flow::Call
                                } else if bo < 16 || use_ctr {
                                    Flow::Conditional
                                } else if m.return_hint {
                                    Flow::Return
                                } else if code >> 26 == 19 {
                                    Flow::Indirect
                                } else {
                                    Flow::Branch
                                }
                            );
                        }
                    }
                }
            }
        }
        for low in 0..4 {
            let bytes = order(p, 0x4800_0004 | low);
            let i = decode(p, &bytes, ip, State::default(), true).unwrap().0;
            let info = classic::branch_info(&i).unwrap();
            assert_eq!(info.cr_set, None);
            assert_eq!(info.ctr_zero, None);
            assert_eq!(info.link_address, (low & 1 != 0).then_some(0));
            assert_eq!(i.operands(), &[Target(if low < 2 { 0 } else { 4 })]);
        }
    }
}

#[test]
fn reserved_positions_and_register_access() {
    let p = P10;
    for w in [
        0x4e80_2020u32,
        0x4e80_4420,
        0x2840_ffff,
        0x4020_0000 | 0x0c00_0420,
        0x8442_0000,
        0x8400_0000,
    ] {
        assert!(
            decode(p, &w.to_be_bytes(), 0, State::default(), true).is_err(),
            "{w:08x}"
        );
    }
    let i = decode(p, &[0x84, 0x63, 0, 0], 0, State::default(), true);
    assert_eq!(i, Err(Error::Invalid));
    let i = decode(p, &[0x94, 0x63, 0, 0], 0, State::default(), true)
        .unwrap()
        .0;
    let e = integer::effects(&i).unwrap();
    assert_eq!((e.gpr_read, e.gpr_written), (8, 8));
    let i = decode(p, &[0x28, 0x87, 0x80, 0x00], 0, State::default(), true)
        .unwrap()
        .0;
    assert_eq!(i.operands(), &[Imm(1), Reg(7), Imm(32768)]);
    assert_eq!((i.modifiers, i.effects.written), (READ_XER, CR0 >> 4));
    let i = decode(p, &[0x50, 0x62, 0x41, 0x5d], 0, State::default(), true)
        .unwrap()
        .0;
    let e = integer::effects(&i).unwrap();
    assert_eq!((e.gpr_read, e.gpr_written), (12, 4));
    assert_eq!((i.modifiers, i.effects.written), (READ_XER | RECORD, CR0));
    assert!(classic::branch_info(&i).is_none());
}

#[cfg(feature = "asm")]
#[test]
fn checked_construction_and_movement() {
    use varcha_core::{
        Memory,
        Operand::{Mem, None},
    };
    for f in classic::forms() {
        let i = f.example().unwrap();
        for p in [
            PPC32,
            PPC64,
            PPC64.with_options(POWER8),
            PPC64.with_options(POWER9),
            P10,
        ] {
            for le in [0, LITTLE_ENDIAN] {
                let p = p.with_options(p.options | le);
                let result = f.assemble(p, 0, i.operands());
                if (f.minimum() == P10 && p.options & POWER10 == 0) || p.mode < f.minimum().mode {
                    assert_eq!(result, Err(Error::Unsupported));
                    continue;
                }
                let built = result.unwrap();
                assert_eq!((built.effects, built.modifiers), (i.effects, i.modifiers));
                assert_eq!(
                    encode(&built, 0, &mut []),
                    Err(Error::Capacity(i.advance as usize))
                );
                let mut raw = [0; 8];
                let n = encode(&built, 0, &mut raw).unwrap();
                for cut in 0..n {
                    assert_eq!(
                        decode(p, &raw[..cut], 0, State::default(), true),
                        Err(Error::Truncated)
                    );
                    assert!(matches!(
                        decode(p, &raw[..cut], 0, State::default(), false),
                        Err(Error::NeedMore(_))
                    ));
                }
                let j = decode(p, &raw[..n], 0, State::default(), true).unwrap().0;
                assert_eq!((j.code, j.operands), (i.code, i.operands));
                assert_eq!(f.assemble(p, 2, j.operands()), Err(Error::Alignment));
                if n == 8 {
                    assert_eq!(f.assemble(p, 60, j.operands()), Err(Error::Alignment));
                    assert_eq!(encode(&j, 60, &mut [0; 8]), Err(Error::Alignment));
                    if f.prefix_relative() {
                        let mut out = [0; 8];
                        encode(&j, 0x1000, &mut out).unwrap();
                        let k = decode(p, &out, 0x1000, State::default(), true).unwrap().0;
                        assert_eq!(
                            (k.code, k.operands, k.effects),
                            (j.code, j.operands, j.effects)
                        );
                        assert_eq!(encode(&j, 1 << 34, &mut out), Err(Error::Range));
                    }
                }
            }
        }
        assert_eq!(
            f.assemble(PPC32.with_options(VLE), 0, i.operands()),
            Err(Error::Profile)
        );
        assert_eq!(f.assemble(P10, 0, &[None]), Err(Error::Operand));
    }
    let addr = Mem(Memory {
        base: PC,
        target: Some(0x20),
        width: 128,
        ..Default::default()
    });
    let plq = Op::select("plq", true).unwrap();
    assert_eq!(plq.assemble(P10, 0, &[Reg(0), addr]), Err(Error::Invalid));
    assert_eq!(plq.assemble(P10, 0, &[Reg(3), addr]), Err(Error::Invalid));
    let pair = plq.assemble(P10, 0, &[Reg(4), addr]).unwrap();
    assert_eq!(integer::effects(&pair).unwrap().gpr_written, 0x30);
    assert_eq!(
        Op::select("pstq", true)
            .unwrap()
            .assemble(P10, 0, &[Reg(4), addr])
            .map(|v| integer::effects(&v).unwrap().gpr_read),
        Ok(0x30)
    );
    let paddi = Op::select("paddi", true).unwrap();
    assert_eq!(
        paddi.assemble(P10, 0, &[Reg(1), Reg(2), Target(4)]),
        Err(Error::Invalid)
    );
    assert_eq!(
        paddi.assemble(P10, 0, &[Reg(1), Reg(0), Target(1 << 33)]),
        Err(Error::Range)
    );
    let mut i = paddi
        .assemble(P10, 0, &[Reg(1), Reg(0), Target(0)])
        .unwrap();
    i.operands[2] = Target(0xffff_ffff_ffff_ffff);
    let mut out = [0; 8];
    encode(&i, 0, &mut out).unwrap();
    assert_eq!(out, [6, 19, 255, 255, 56, 32, 255, 255]);
    assert_eq!(
        Op::select("paddi", false)
            .unwrap()
            .assemble(P10, 0, i.operands()),
        Err(Error::Operand)
    );
    let b = Op::select("b", false).unwrap();
    assert_eq!(b.assemble(PPC32, 0, &[Target(1 << 32)]), Err(Error::Range));
    assert_eq!(b.assemble(PPC32, 0, &[Target(2)]), Err(Error::Alignment));
    let i = b.assemble(PPC32, 0xffff_fffc, &[Target(0)]).unwrap();
    assert_eq!(encode(&i, 0xffff_fff8, &mut out), Ok(4));
    assert_eq!(&out[..4], &[0x48, 0, 0, 8]);
}
