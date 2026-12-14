use varcha_arm::{
    cde::{self, Bank::*, Op},
    vfp::APSR_NZCV,
    *,
};
use varcha_core::{
    Error, Flow,
    Operand::{Imm, Index, Reg},
    Profile, State,
};

const P: Profile = THUMB.with_options(M_PROFILE).with_extensions_hi(cde::MASK);
const V: Profile = THUMB
    .with_options(M_PROFILE | MVE)
    .with_extensions_hi(cde::MASK);
const IT: State = State { a: 0x18, b: 0 };
const VPT: State = State { a: 0, b: 8 };

#[test]
fn catalog_and_profile() {
    assert_eq!(cde::extension(8), 0);
    assert_eq!(cde::extension(255), 0);
    assert_eq!(cde::extension(7), 1 << 15);
    assert!(Op::new(Core, 0, false).is_none());
    assert!(Op::new(Q, 4, false).is_none());
    let mut keys = std::collections::BTreeSet::new();
    for op in cde::forms() {
        assert_eq!(Op::from_code(op.code()), Some(op));
        assert_eq!(Op::new(op.bank(), op.class(), op.accumulate()), Some(op));
        assert!(keys.insert(op.code()));
        #[cfg(feature = "asm")]
        {
            let i = op.example().unwrap();
            assert_eq!(Op::of(&i), Some(op));
            assert!(i.available && i.bytes.is_empty());
            let mut out = [0; 4];
            encode(&i, 0, &mut out).unwrap();
            let d = decode(i.profile, &out, 0, State::default(), true)
                .unwrap()
                .0;
            assert_eq!(i.operands, d.operands);
            assert_eq!(i.effects, d.effects);
            assert_eq!(cde::info(&d), cde::info(&i));
            assert_eq!(
                cde::info(&d).unwrap().immediate,
                (1 << op.immediate_bits()) - 1
            );
        }
    }
    assert_eq!(keys.len(), 30);
    for p in [A32, A64, THUMB] {
        assert_eq!(
            check_profile(p.with_extensions_hi(cde::extension(1))),
            Err(Error::Profile)
        );
    }
    assert_eq!(
        check_profile(P.with_extensions_hi(1 << 16)),
        Err(Error::Profile)
    );
    assert_eq!(check_profile(P), Ok(()));
    // A configured p0 must leave the other seven coprocessors untouched.
    let bytes = [0x3f, 0xee, 0xbf, 0x33];
    let without = P.with_extensions_hi(0);
    for cp in 0..8 {
        let p = P.with_extensions_hi(cde::extension(cp));
        let raw = decode(p, &bytes, 0, State::default(), true);
        if cp == 3 {
            let i = raw.unwrap().0;
            assert_eq!(i.mnemonic, "cx1");
            assert_eq!(i.operands(), &[Index(3), Reg(3), Imm(8191)]);
        } else {
            let (mut reference, next) = decode(without, &bytes, 0, State::default(), true).unwrap();
            assert_eq!(reference.mnemonic, "mrc");
            reference.profile = p;
            assert_eq!(raw, Ok((reference, next)));
        }
    }
    // CP8..15 and EF/FF SIMD instructions keep the other decoders.
    for w in [
        0xee02_0b30u32,
        0xee32_0a20,
        0xef02_2846,
        0xff12_2846,
        0xfe71_8f4d,
    ] {
        let raw = w.rotate_left(16).to_le_bytes();
        let i = decode(V, &raw, 0, State::default(), true).unwrap().0;
        assert!(cde::info(&i).is_none());
        let ordinary = decode(V.with_extensions_hi(0), &raw, 0, State::default(), true)
            .unwrap()
            .0;
        assert_eq!(
            (i.code, i.operands, i.available),
            (ordinary.code, ordinary.operands, ordinary.available)
        );
    }
}

#[test]
fn rf_and_rfd() {
    let b = [0xf5, 0xfe, 0xfa, 0xf7]; // cx3da p7,r10,r11,r5,apsr_nzcv,#63
    let (i, next) = decode(P, &b, 0, IT, true).unwrap();
    assert_eq!(next, State::default());
    assert_eq!(
        i.operands(),
        &[Index(7), Reg(10), Reg(5), Reg(APSR_NZCV), Imm(63)]
    );
    let x = cde::info(&i).unwrap();
    assert_eq!(
        (x.op.bank(), x.op.class(), x.op.accumulate()),
        (Pair, 3, true)
    );
    assert_eq!((x.gpr_read, x.gpr_written), (0xc20, 0xc00));
    assert_eq!((i.effects.reads, i.effects.writes), (14, 2));
    assert_eq!((i.effects.read, i.effects.written), (NZCV, 0));
    assert_eq!(i.flow, Flow::Next);
    assert_eq!(check_move(&i), Err(Error::Context));
    #[cfg(feature = "format")]
    {
        let mut text = String::new();
        format(&i, Default::default(), &mut text).unwrap();
        assert_eq!(text, "cx3dane p7, r10, r11, r5, apsr_nzcv, #63");
    }
    let b = [0x3f, 0xee, 0xbf, 0xf0];
    let i = decode(P, &b, 0, State::default(), true).unwrap().0;
    assert_eq!(i.operands(), &[Index(0), Reg(APSR_NZCV), Imm(8191)]);
    assert_eq!((i.effects.read, i.effects.written), (0, NZCV));
    assert_eq!(i.flow, Flow::Next);
    assert_eq!(cde::info(&i).unwrap().gpr_written, 0);
    assert_eq!(decode(P, &b, 0, IT, true), Err(Error::Context));
    let b = [0x00, 0xfe, 0x00, 0xf0];
    let i = decode(P, &b, 0, IT, true).unwrap().0;
    assert_eq!((i.effects.read, i.effects.written), (NZCV, NZCV));
    let b = [0x00, 0xfe, 0x00, 0x00];
    let i = decode(P, &b, 0, IT, true).unwrap().0;
    assert_eq!((i.effects.read, i.effects.written), (Z, 0));
    assert_eq!(decode(V, &b, 0, VPT, true), Err(Error::Context));
}

#[test]
fn bank_features_and_partial_writes() {
    for (word, bank, read, written, dread, dwritten) in [
        (0xecf1_0033u32, S, 0x84, 2, 11, 1),
        (0xed92_f003, D, 0xf0, 0xc0000000, 12, 1 << 15),
        (0xec94_2746, Q, 0xff00, 0xf0, 0xf0, 12),
    ] {
        let raw = word.rotate_left(16).to_le_bytes();
        for opts in [0, NO_FP, M_FP, M_FP64, MVE] {
            let p = P.with_options(M_PROFILE | opts);
            let i = decode(p, &raw, 0, State::default(), true).unwrap().0;
            let info = cde::info(&i).unwrap();
            assert_eq!(
                (info.op.bank(), info.s_read, info.s_written),
                (bank, read, written)
            );
            let x = simd::effects(&i).unwrap();
            assert_eq!((x.vector_read, x.vector_written), (dread, dwritten));
            let available = opts == MVE || bank != Q && matches!(opts, M_FP | M_FP64);
            assert_eq!(i.available, available);
            assert!(!info.constrained);
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 4];
                if available {
                    assert_eq!(encode(&i, 0x200, &mut out), Ok(4));
                    assert_eq!(out, raw);
                } else {
                    assert_eq!(encode(&i, 0, &mut out), Err(Error::Profile));
                }
            }
        }
        assert_eq!(decode(V, &raw, 0, IT, true), Err(Error::Context));
        if bank != Q {
            assert_eq!(decode(V, &raw, 0, VPT, true), Err(Error::Context));
        }
    }
}

#[test]
fn vpt_masks_and_group_movement() {
    let raw = [
        [0x71, 0xfe, 0x4d, 0x8f],
        [0x20, 0xec, 0x44, 0x60],
        [0x8a, 0xfc, 0x5c, 0x80],
    ];
    let mut group = Vec::new();
    let mut state = State::default();
    for (j, b) in raw.iter().enumerate() {
        let (i, next) = decode(V, b, 4 * j as u64, state, true).unwrap();
        if j != 0 {
            assert!(mve::info(&i).is_none());
            let x = cde::info(&i).unwrap();
            assert!(x.p0_read);
            assert_eq!(
                (x.mask_before as u64, x.mask_after as u64),
                (state.b, next.b)
            );
            assert_eq!(
                (i.effects.reads, i.effects.writes),
                (if j == 1 { 2 } else { 14 }, 2)
            );
            assert_eq!(
                (x.s_read, x.s_written),
                if j == 1 {
                    (0xf000, 0xf000)
                } else {
                    (0xfff0000, 0xf0000)
                }
            );
            assert_eq!(check_move(&i), Err(Error::Context));
            #[cfg(feature = "asm")]
            assert_eq!(x.op.assemble(V, i.ip, state, i.operands()).unwrap().1, next);
        }
        #[cfg(feature = "format")]
        {
            let mut s = String::new();
            format(&i, Default::default(), &mut s).unwrap();
            assert_eq!(
                s,
                ["vpste", "vcx1t p0, q3, #4", "vcx3ae p0, q4, q5, q6, #1"][j]
            );
        }
        group.push(i);
        state = next;
    }
    assert_eq!(state, State::default());
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 12];
        assert_eq!(
            encode_group(&group[..2], 0x40, &mut out),
            Err(Error::Context)
        );
        assert_eq!(encode_group(&group, 0x40, &mut out), Ok(12));
        assert_eq!(&out[..], raw.concat());
    }
}

#[test]
fn constrained_and_unallocated() {
    for w in [
        0xee00_d000u32,
        0xee4d_0000,
        0xee80_d000,
        0xee80_000d,
        0xee00_1040,
        0xee00_c040,
        0xee00_e040,
        0xee80_004f,
    ] {
        let raw = w.rotate_left(16).to_le_bytes();
        let i = decode(P, &raw, 0, State::default(), true).unwrap().0;
        assert!(!i.available && cde::info(&i).unwrap().constrained);
        assert_eq!(i.flow, Flow::Next);
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Operand));
    }
    // Reserved VCX class, high D, high/odd Q and reserved N/M/D bits.
    for w in [
        0xec00_0000u32,
        0xec10_0000,
        0xed60_0000,
        0xedd0_0000,
        0xed80_0080,
        0xed30_0020,
        0xec20_1040,
        0xec60_0040,
        0xec80_00c0,
        0xec81_0040,
        0xec30_0060,
        0xec30_0041,
    ] {
        let raw = w.rotate_left(16).to_le_bytes();
        assert_eq!(
            decode(V, &raw, 0, State::default(), true),
            Err(Error::Invalid),
            "{w:08x}"
        );
    }
}

#[cfg(feature = "asm")]
#[test]
fn edits_and_boundaries() {
    let mut out = [0; 4];
    for op in cde::forms() {
        let i = op.example().unwrap();
        let bad = if op.allows_it() { VPT } else { IT };
        assert_eq!(op.assemble(V, 0, bad, i.operands()), Err(Error::Context));
        for (n, o, e) in [
            (0, Index(8), Error::Operand),
            (0, Index(1), Error::Profile),
            (1, Reg(15), Error::Operand),
            (1, Reg(13), Error::Operand),
            (op.arity() - 1, Imm(1 << op.immediate_bits()), Error::Range),
            (op.arity() - 1, Imm(u64::MAX), Error::Range),
        ] {
            let mut j = i;
            j.operands[n] = o;
            assert_eq!(encode(&j, 0, &mut out), Err(e));
            assert_eq!(
                op.assemble(j.profile, 0, State::default(), j.operands()),
                Err(e)
            );
        }
        let mut j = i;
        j.profile = V;
        j.operands[0] = Index(7);
        j.operands[op.arity() - 1] = Imm(1);
        encode(&j, 0, &mut out).unwrap();
        let d = decode(V, &out, 0, State::default(), true).unwrap().0;
        assert_eq!((d.code, d.operands), (j.code, j.operands));
    }
}

#[test]
fn raw_register_constraints() {
    // Partition the complete RF and RFD register fields using the manual's
    // d==13, pair alignment and pair range rules. Source 15 denotes NZCV.
    let mut bad_core = 0;
    for (class, base) in [(1, 0xee00_0000u32), (2, 0xee40_0000), (3, 0xee80_0000)] {
        for variant in [0, 64, 1 << 28, 64 | 1 << 28] {
            let pair = variant & 64 != 0;
            for d in 0..16 {
                for n in 0..if class >= 2 { 16 } else { 1 } {
                    for m in 0..if class == 3 { 16 } else { 1 } {
                        let w = base
                            | variant
                            | n << 16
                            | if class == 3 { m << 12 | d } else { d << 12 };
                        let b = w.rotate_left(16).to_le_bytes();
                        let i = decode(P, &b, 0, State::default(), true).unwrap().0;
                        let bad =
                            n == 13 || m == 13 || if pair { d > 10 || d & 1 == 1 } else { d == 13 };
                        let x = cde::info(&i).unwrap();
                        assert_eq!((x.constrained, i.available), (bad, !bad), "{w:08x}");
                        if bad {
                            bad_core += 1;
                            #[cfg(feature = "encode")]
                            assert_eq!(encode(&i, 0, &mut []), Err(Error::Operand));
                            continue;
                        }
                        let acc = variant >> 28 != 0;
                        let dst = if pair {
                            3 << d
                        } else if d == 15 {
                            0
                        } else {
                            1 << d
                        };
                        let rn = if class >= 2 && n != 15 { 1 << n } else { 0 };
                        let rm = if class == 3 && m != 15 { 1 << m } else { 0 };
                        assert_eq!(x.gpr_written, dst);
                        assert_eq!(x.gpr_read, rn | rm | if acc { dst } else { 0 });
                        assert_eq!(
                            i.effects.read,
                            if n == 15 || m == 15 || d == 15 && acc {
                                NZCV
                            } else {
                                0
                            }
                        );
                        assert_eq!(i.effects.written, if d == 15 { NZCV } else { 0 });
                    }
                }
            }
        }
    }
    assert_eq!(bad_core, 7350);

    // Every raw D and Q field has five bits. D0..15 exist. A valid Q
    // field is also even. Test all three positions in each applicable class.
    let mut bad_bank = [0, 0];
    for (class, base) in [(1, 0xec20_0000u32), (2, 0xec30_0000), (3, 0xec80_0000)] {
        for (q, kind) in [1 << 24, 64].into_iter().enumerate() {
            let field = |r: u32, at: u32, hi: u32| (r & 15) << at | (r >> 4) << hi;
            let reserved = |r| r >= 16 || q == 1 && r & 1 != 0;
            for a in [0, 1 << 28] {
                for d in 0..32 {
                    for m in 0..if class >= 2 { 32 } else { 1 } {
                        for n in 0..if class == 3 { 32 } else { 1 } {
                            let w = base
                                | kind
                                | a
                                | field(d, 12, 22)
                                | field(n, 16, 7)
                                | field(m, 0, 5);
                            let b = w.rotate_left(16).to_le_bytes();
                            let result = decode(V, &b, 0, State::default(), true);
                            if reserved(d) || reserved(m) || reserved(n) {
                                bad_bank[q] += 1;
                                assert_eq!(result, Err(Error::Invalid), "{w:08x}");
                            } else {
                                assert!(result.unwrap().0.available);
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(bad_bank, [58912, 66480]);
}
