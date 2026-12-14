//! DDI 0553B.v cases, plus exhaustive register and immediate comparisons
//! to an independent assembler. No test executes any sample instruction.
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
const IT: State = State { a: 0x18, b: 0 };
const VPT: State = State { a: 0, b: 8 };

#[cfg(all(feature = "asm", feature = "format"))]
#[path = "mve_inventory/check.rs"]
mod check;

fn inventory() -> (Vec<u32>, Vec<u32>, Vec<u32>) {
    // Enumerate the manual's assigned variable fields. No dependence on forms(),
    // decoder acceptance or product operand constructors for the input set.
    let mut int = Vec::new();
    let mut fp = Vec::new();
    let mut constrained = Vec::new();
    let invalid = |t| matches!(t, 13 | 15);
    for t in 0..16u32 {
        for m in 0..8 {
            let r = t << 12 | m << 1;
            let fp = if invalid(t) {
                &mut constrained
            } else {
                &mut fp
            };
            for ty in [0xeeee_0f00, 0xeeee_0f80, 0xeeec_0f00, 0xeeec_0f80] {
                fp.extend([ty | r, ty | r | 1 << 28]);
            }
            let outputs = if invalid(t) {
                &mut constrained
            } else {
                &mut int
            };
            for sz in 0..3 {
                for ty in [0xeee0_0f00, 0xeee2_0f00, 0xfee2_0f00] {
                    let w = ty | sz << 18 | r;
                    outputs.extend([w, w | 128]);
                }
                for n in 0..8 {
                    let w = 0xee80_0f01 | sz << 20 | n << 17 | r;
                    outputs.extend([w, w | 1 << 28]);
                }
            }
            for t2 in 0..16u32 {
                for idx in 0..2 {
                    let pair = 0xec00_0f00 | t2 << 16 | m << 13 | idx << 4 | t;
                    for to_q in [0, 1] {
                        let bad = invalid(t) || invalid(t2) || to_q == 0 && t == t2;
                        let list = if bad { &mut constrained } else { &mut int };
                        list.push(pair | to_q << 20);
                    }
                }
            }
            let int = if invalid(t) {
                &mut constrained
            } else {
                &mut int
            };
            let v = 0xee00_0b10 | m << 17 | t << 12;
            for size in [0x400000, 0x20, 0] {
                int.push(v | 0xa00000 | size);
            }
            for h in [0, 1 << 16] {
                for l in [0, 1 << 21] {
                    let w = v | h | l;
                    for dir in [0, 1 << 20, 9 << 20] {
                        if dir != 9 << 20 {
                            int.push(w | dir);
                        }
                        for bit in [0, 64] {
                            int.push(w | dir | bit | 32);
                        }
                        for bits in [0, 32, 64, 96] {
                            int.push(w | dir | bits | 1 << 22);
                        }
                    }
                }
            }
        }
    }

    for lo in (0..=14).step_by(2) {
        for m in 0..8 {
            for size in 0..3 {
                for dec in [0, 1 << 12] {
                    for step in [0, 1, 128, 129] {
                        let w = 0xee01_0f60 | size << 20 | lo << 16 | m << 13 | dec | step;
                        for rm in (0..16).step_by(2) {
                            let list = if rm == 12 { &mut constrained } else { &mut int };
                            list.push(w | rm);
                        }
                    }
                }
            }
            for a in [0, 32] {
                let r = lo << 12 | a | m << 1;
                // hi=7 repurposes the pair as a 32-bit accumulator.
                for hi in 0..8 {
                    let int = if hi == 6 { &mut constrained } else { &mut int };
                    let w = 0xee80_0e00 | hi << 20 | r;
                    for u in [0, 1 << 28] {
                        for s in if hi == 7 { &[0, 1, 2][..] } else { &[2][..] } {
                            int.push(w | u | 0x10100 | s << 18);
                        }
                    }
                    for n in 0..8 {
                        let w = w | n << 17;
                        for ty in [0, 0x10000, 0x100] {
                            if hi == 6 && ty == 0x100 {
                                continue;
                            } // extrema space
                            for x in [0, 1 << 12, 1 << 28] {
                                int.push(w | ty | x);
                            }
                        }
                        for ty in [0, 0x10000, 0x10000000] {
                            int.extend([w | 1 | ty, w | 1 | ty | 1 << 12]);
                        }
                    }
                }
            }
        }
    }
    assert_eq!(
        (int.len(), fp.len(), constrained.len()),
        (143312, 896, 18736)
    );
    (int, fp, constrained)
}

#[test]
fn constrained_registers() {
    let (_, _, bad) = inventory();
    let mut unique = std::collections::BTreeSet::new();
    for w in bad {
        assert!(unique.insert(w));
        let b = w.rotate_left(16).to_le_bytes();
        let (i, _) = decode(FULL, &b, 0, State::default(), true)
            .unwrap_or_else(|e| panic!("{w:08x}: {e:?}"));
        assert!(
            !i.available && mve::info(&i).unwrap().constrained,
            "{w:08x} {i:?}"
        );
        #[cfg(feature = "encode")]
        {
            let mut out = [0xca; 4];
            assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
            assert_eq!(out, [0xca; 4]);
        }
        #[cfg(feature = "asm")]
        assert_eq!(
            mve::Op::of(&i)
                .unwrap()
                .assemble(FULL, 0, State::default(), i.operands()),
            Err(Error::Operand)
        );
    }
}

#[cfg(all(feature = "asm", feature = "format"))]
#[test]
#[ignore = "uses llvm-mc for all reduction, lane, pair, duplicate and sequence operands"]
fn llvm_helium_reductions() {
    let (int, fp, _) = inventory();
    let mut keys = std::collections::BTreeSet::new();
    let mut groups = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (fp, list) in [(true, &fp), (false, &int)] {
        for chunk in list.chunks(4000) {
            check::run(chunk, fp);
            for w in chunk {
                let raw = w.rotate_left(16).to_le_bytes();
                let (i, _) =
                    decode(if fp { FULL } else { P }, &raw, 0, State::default(), true).unwrap();
                assert!(i.available && !mve::info(&i).unwrap().constrained);
                assert!(seen.insert(*w));
                if keys.insert(i.code) && i.mnemonic != "vmov" {
                    // VPSTE followed by the same form in a Then and an Else slot.
                    groups.extend([0xfe71_8f4d, *w, *w]);
                }
            }
        }
    }
    assert_eq!(keys.len(), 133);
    assert_eq!(groups.len(), 123 * 3);
    check::run(&groups, true);
    assert_eq!(
        mve::forms().filter(|f| keys.contains(&f.code())).count(),
        133
    );
}

#[test]
fn scalar_accumulators_and_predication() {
    // Mnemonic, source Q bits, R reads, R writes and explicit slot masks.
    for (w, name, qs, read, written, reads, writes) in [
        (0xee82_0f07u32, "vabav.s8", 10, 1, 1, 7, 1),
        (0xeee2_1f08, "vmaxv.s8", 16, 2, 2, 3, 1),
        (0xfeea_0f00, "vmaxv.u32", 1, 1, 1, 3, 1),
        (0xfeee_ef86, "vminnmv.f16", 8, 1 << 14, 1 << 14, 3, 1),
        (0xeeec_ef0e, "vmaxnmav.f32", 128, 1 << 14, 1 << 14, 3, 1),
        (0xeef5_ef00, "vaddv.s16", 1, 0, 1 << 14, 2, 1),
        (0xeef5_ef20, "vaddva.s16", 1, 1 << 14, 1 << 14, 3, 1),
        (0xeec9_0f04, "vaddlv.s32", 4, 0, 513, 4, 3),
        (0xfec9_0f24, "vaddlva.u32", 4, 513, 513, 7, 3),
        (0xeef0_ee0e, "vmlav.s16", 129, 0, 1 << 14, 6, 1),
        (0xeef2_fe29, "vmlsdavax.s16", 18, 1 << 14, 1 << 14, 7, 1),
        (0xee86_ff20, "vrmlaldavhax.s32", 9, 0x4002, 0x4002, 15, 3),
        (0xfedc_ee0b, "vrmlsldavh.s32", 96, 0, 0x4800, 12, 3),
        (0xeed9_ee02, "vmlalv.s32", 18, 0, 0x4800, 12, 3),
    ] {
        let raw = w.rotate_left(16).to_le_bytes();
        for state in [State::default(), VPT] {
            let (i, next) = decode(FULL, &raw, 0, state, true).unwrap();
            let x = mve::info(&i).unwrap();
            assert!(i.available && !x.constrained && !x.may_set_qc);
            assert_eq!(i.mnemonic, name);
            assert_eq!(
                (x.q_read, x.q_written, x.gpr_read, x.gpr_written),
                (qs, 0, read, written),
                "{name}"
            );
            assert_eq!((i.effects.reads, i.effects.writes), (reads, writes));
            assert_eq!(
                (x.p0_read, x.p0_written, next),
                (state == VPT, false, State::default())
            );
            assert_eq!(x.floating_point, name.contains(".f"));
        }
        assert_eq!(decode(FULL, &raw, 0, IT, true), Err(Error::Context));
    }
}

#[test]
fn lane_and_pair_layouts() {
    for (w, text, args, qr, qw, rr, rw) in [
        (
            0xec09_af01u32,
            "vmovne r1, r9, q5[2], q5[0]",
            &[Reg(1), Reg(9), Reg(165), Imm(0)][..],
            32,
            0,
            0,
            514,
        ),
        (
            0xec11_6f14,
            "vmovne q3[3], q3[1], r4, r1",
            &[Reg(163), Imm(1), Reg(4), Reg(1)],
            8,
            8,
            18,
            0,
        ),
        (
            0xec11_6f11,
            "vmovne q3[3], q3[1], r1, r1",
            &[Reg(163), Imm(1), Reg(1), Reg(1)],
            8,
            8,
            2,
            0,
        ),
        (
            0xee28_8b10,
            "vmovne.32 q4[1], r8",
            &[Reg(164), Reg(8), Imm(1)],
            16,
            16,
            256,
            0,
        ),
        (
            0xeeff_eb70,
            "vmovne.u8 lr, q7[15]",
            &[Reg(14), Reg(167), Imm(15)],
            128,
            0,
            0,
            1 << 14,
        ),
    ] {
        let raw = w.rotate_left(16).to_le_bytes();
        let (i, next) = decode(P, &raw, 0, IT, true).unwrap();
        let x = mve::info(&i).unwrap();
        assert_eq!(i.operands(), args, "{text}");
        assert_eq!(
            (x.q_read, x.q_written, x.gpr_read, x.gpr_written),
            (qr, qw, rr, rw)
        );
        assert_eq!(
            (next, i.effects.read, x.p0_read),
            (State::default(), Z, false)
        );
        assert!(!x.constrained && i.available);
        assert_eq!(decode(P, &raw, 0, VPT, true), Err(Error::Context));
        #[cfg(feature = "format")]
        {
            let mut s = String::new();
            format(&i, Default::default(), &mut s).unwrap();
            assert_eq!(s, text);
        }
        #[cfg(feature = "asm")]
        {
            let op = mve::Op::of(&i).unwrap();
            let (made, after) = op.assemble(P, 0, IT, args).unwrap();
            assert_eq!((made.effects, after), (i.effects, next));
            let mut out = [0; 4];
            encode(&made, 0, &mut out).unwrap();
            assert_eq!(out, raw);
            if let Some(v) = vfp::Op::of(&i) {
                assert_eq!(v.code(P), op.code());
                assert_eq!(vfp::assemble_thumb(P, 0, IT, v, args).unwrap(), made);
            }
        }
    }
}

#[test]
fn sequences_write_back_and_duplicate_merges() {
    let words = [0xfe71_8f4du32, 0xeea8_3b30, 0xee23_afe8];
    let expected = ["vpste", "vdupt.16 q4, r3", "viwdupe.u32 q5, r2, r9, #4"];
    let raws = words.map(|w| w.rotate_left(16).to_le_bytes());
    let mut group = Vec::new();
    let mut state = State::default();
    for (k, b) in raws.iter().enumerate() {
        let (i, next) = decode(P, b, k as u64 * 4, state, true).unwrap();
        let info = mve::info(&i).unwrap();
        assert_eq!(
            (info.mask_before as u64, info.mask_after as u64),
            (state.b, next.b)
        );
        if k != 0 {
            assert!(info.p0_read);
            let standalone = decode(P, b, 0, State::default(), true).unwrap().0;
            let single = mve::info(&standalone).unwrap();
            assert_eq!(single.q_read, 0);
            assert_eq!((info.q_read, info.q_written), (8 << k, 8 << k));
            assert_eq!(
                (info.gpr_read, info.gpr_written),
                if k == 1 { (8, 0) } else { (516, 4) }
            );
            assert_eq!(decode(P, b, 0, IT, true), Err(Error::Context));
            if k == 1 {
                assert_eq!(vfp::Op::of(&i), Some(vfp::Op::duplicate(true, 16).unwrap()));
            } else {
                assert_eq!(i.operands(), &[Reg(165), Reg(2), Reg(9), Imm(4)]);
            }
        }
        #[cfg(feature = "format")]
        {
            let mut s = String::new();
            format(&i, Default::default(), &mut s).unwrap();
            assert_eq!(s, expected[k]);
        }
        assert_eq!(
            mve::Op::of(&i).unwrap().starts_group(),
            expected[k] == "vpste"
        );
        group.push(i);
        state = next;
    }
    assert_eq!(state, State::default());
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 12];
        assert_eq!(encode_group(&group, 0x100, &mut out), Ok(12));
        assert_eq!(&out[..], raws.concat());
    }
}

#[test]
fn unavailable_profile_and_reserved_fields() {
    for raw in [0xfeee_ef86u32, 0xeeec_ef0e].map(|w| w.rotate_left(16).to_le_bytes()) {
        let i = decode(P, &raw, 0, State::default(), true).unwrap().0;
        let x = mve::info(&i).unwrap();
        assert!(!i.available && !x.constrained && x.floating_point);
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut [0; 4]), Err(Error::Profile));
        #[cfg(feature = "asm")]
        assert_eq!(
            mve::Op::of(&i)
                .unwrap()
                .assemble(P, 0, State::default(), i.operands()),
            Err(Error::Profile)
        );
    }
    // X + unsigned add, N, M, impossible size, reserved fields and D.
    for w in [
        0xfef0_1e00u32,
        0xfe80_1e00,
        0xfe80_1f00,
        0xfe81_0e01,
        0xeef0_0e80,
        0xee80_0f21,
        0xee80_0f81,
        0xeeb0_0f01,
        0xeee2_0f20,
        0xeef1_1f00,
        0xee41_0f60,
        0xec00_0f20,
        0xec40_0f00,
        0xee90_0b10,
        0xeee0_0b30,
    ] {
        assert!(mve::Op::from_code(w).is_none(), "{w:08x}");
        let raw = w.rotate_left(16).to_le_bytes();
        if let Ok((i, _)) = decode(FULL, &raw, 0, State::default(), true) {
            assert!(!i.available, "{w:08x} {i:?}");
        }
    }
}

#[cfg(feature = "asm")]
#[test]
fn checked_registers_and_steps() {
    let f = |w| mve::Op::from_code(w).unwrap();
    let v = f(0xee01_0f60);
    let args = [Reg(160), Reg(14), Reg(11), Imm(8)];
    let s = State::default();
    let (mut i, _) = v.assemble(P, 0, s, &args).unwrap();
    let mut out = [0; 4];
    encode(&i, 0x80, &mut out).unwrap();
    assert_eq!(out, [15, 238, 235, 15]);
    for (slot, o) in [
        (0, Reg(168)),
        (1, Reg(1)),
        (2, Reg(12)),
        (2, Reg(15)),
        (3, Imm(3)),
        (3, Imm(0)),
        (3, Imm(16)),
        (3, Imm(u64::MAX)),
    ] {
        i.operands[slot] = o;
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Operand));
        assert_eq!(v.assemble(P, 0, s, i.operands()), Err(Error::Operand));
        i.operands[slot] = args[slot];
    }
    i.operands[3] = Imm(1);
    encode(&i, 0, &mut out).unwrap();
    assert_eq!(out, [15, 238, 106, 15]);
    let mut pair = [Reg(1), Reg(1), Reg(160), Imm(1)];
    assert_eq!(f(0xec00_0f00).assemble(P, 0, s, &pair), Err(Error::Operand));
    pair[1] = Reg(2);
    pair[3] = Imm(2);
    assert_eq!(f(0xec00_0f00).assemble(P, 0, s, &pair), Err(Error::Operand));
    for (lo, hi) in [(1, 3), (2, 2), (4, 13), (0, 15)] {
        assert_eq!(
            f(0xee80_1e20).assemble(P, 0, s, &[Reg(lo), Reg(hi), Reg(162), Reg(165)]),
            Err(Error::Operand)
        );
    }
    let lane = vfp::Op::lane(true, true, 8).unwrap();
    assert_eq!(
        vfp::assemble_thumb(P, 0, s, lane, &[Reg(13), Reg(161), Imm(0)]),
        Err(Error::Operand)
    );
    assert_eq!(
        f(lane.code(P)).assemble(P, 0, s, &[Reg(4), Reg(161), Imm(16)]),
        Err(Error::Range)
    );
    assert_eq!(
        v.assemble(THUMB.with_options(M_PROFILE), 0, s, &args),
        Err(Error::Profile)
    );
}
