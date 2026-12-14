use varcha_arm::{
    mcp::{self, Address::*, Kind::*, Op},
    *,
};
use varcha_core::{
    Error, Flow,
    Operand::{Imm, Index, Mem, Reg},
    Profile, State,
};

const P: Profile = THUMB.with_options(M_PROFILE);
const IT: State = State { a: 0x18, b: 0 };
const VPT: State = State { a: 0, b: 8 };

#[cfg(feature = "format")]
fn text(i: &varcha_core::Instruction<'_>) -> String {
    let mut out = String::new();
    format(i, varcha_core::Syntax::Default, &mut out).unwrap();
    out
}

#[test]
fn catalog_and_dialects() {
    assert!(Op::new(Stc, false, false, Literal).is_none());
    assert!(Op::new(Cdp, false, true, Registers).is_none());
    assert!(Op::new(Mcrr, true, false, Post).is_none());
    assert!(Op::new(Ldc, true, true, Registers).is_none());
    let mut seen = std::collections::BTreeSet::new();
    for op in mcp::forms() {
        let code = op.code();
        assert_eq!(Op::from_code(code), Some(op));
        assert_eq!(
            Op::new(op.kind(), op.second(), op.long(), op.address()),
            Some(op)
        );
        assert!(seen.insert(code));
        assert!(cde::Op::from_code(code).is_none());
        assert!(coprocessor::Op::from_code(THUMB, code).is_none());
        #[cfg(feature = "asm")]
        {
            let i = op.example().unwrap();
            assert!(i.available && i.bytes.is_empty());
            assert_eq!(i.mnemonic, op.name());
            assert_eq!(i.operands().len(), op.arity());
            assert_eq!(Op::of(&i), Some(op));
            let x = mcp::info(&i).unwrap();
            assert!(!x.constrained && !x.reserved_cp);
            let mut out = [0; 4];
            encode(&i, 0, &mut out).unwrap();
            let d = decode(P, &out, 0, State::default(), true).unwrap().0;
            assert_eq!(
                (d.operands, d.effects, mcp::info(&d)),
                (i.operands, i.effects, Some(x))
            );
            let baseline = P.with_extensions_hi(thumb16::BASELINE);
            assert_eq!(
                decode(baseline, &out, 0, State::default(), true),
                Err(Error::Profile)
            );
            for p in [A32, A64, THUMB, baseline] {
                assert_eq!(
                    op.assemble(p, 0, State::default(), i.operands()),
                    Err(Error::Profile)
                );
            }
            let v = P.with_options(M_PROFILE | MVE);
            assert_eq!(op.assemble(v, 0, VPT, i.operands()), Err(Error::Context));
            for cp in 0..8 {
                let mut args = i.operands;
                args[0] = Index(cp);
                let mut raw = out;
                raw[3] |= cp as u8;
                let generic = v.with_extensions_hi(cde::MASK ^ cde::extension(cp as u8));
                let (g, next) = decode(generic, &raw, 0, IT, true).unwrap();
                assert!(g.available);
                assert_eq!(g.operands, args);
                assert_eq!(Op::of(&g), Some(op));
                assert_eq!(mcp::info(&g).unwrap().coprocessor, cp as u8);
                assert_eq!(next, State::default());
                assert_eq!(predicate_state(&g), IT);
                assert_eq!(
                    op.assemble(generic, 0, IT, g.operands()).unwrap().0.effects,
                    g.effects
                );
                let custom = v.with_extensions_hi(cde::extension(cp as u8));
                assert_eq!(
                    op.assemble(custom, 0, IT, g.operands()),
                    Err(Error::Profile)
                );
                match decode(custom, &raw, 0, State::default(), true) {
                    Ok((c, _)) => assert!(cde::Op::of(&c).is_some() && mcp::Op::of(&c).is_none()),
                    Err(Error::Invalid) => (),
                    x => panic!("{x:?}"),
                }
            }
        }
    }
    assert_eq!(seen.len(), 46);
    // Architecturally unallocated CP addressing slot P=U=D=W=0.
    for a in [0x00, 0x10] {
        assert_eq!(
            decode(P, &[a, 0xec, 0, 0], 0, State::default(), true),
            Err(Error::Invalid)
        );
    }
    // CP8..11 and CP14..15 are reserved for other instruction groups.
    for cp in [8, 9, 10, 11, 14, 15] {
        if let Ok((i, _)) = decode(P, &[0x32, 0xee, 0x20, cp], 0, State::default(), true) {
            assert!(mcp::Op::of(&i).is_none());
        }
    }
    let bytes = [0x3f, 0xee, 0xbf, 0x33];
    assert_eq!(
        decode(P.with_options(M_PROFILE | MVE), &bytes, 0, VPT, true),
        Err(Error::Context)
    );
    assert_eq!(decode(P, &bytes[..3], 0, IT, true), Err(Error::Truncated));
}

#[test]
fn manual_fields_and_access() {
    for (word, s, reads, writes, rin, rout) in [
        (0xeef2_10eau32, "cdp p0, #15, c1, c2, c10, #7", 1, 1, 0, 0),
        (0xee55_f0f6, "mrc p0, #2, apsr_nzcv, c5, c6, #7", 1, 4, 0, 0),
        (0xee2f_33bf, "mcr p3, #1, r3, c15, c15, #5", 4, 1, 8, 0),
        (0xfc5b_e3ad, "mrrc2 p3, #10, lr, r11, c13", 1, 12, 0, 0x4800),
        (0xec41_17ff, "mcrr p7, #15, r1, r1, c15", 12, 1, 2, 0),
        (0xed11_c000, "ldc p0, c12, [r1, #-0]", 4, 2, 2, 0),
        (0xfd1f_d2ff, "ldc2 p2, c13, [pc, #-1020]", 4, 2, 0x8000, 0),
        (0xedf4_2002, "ldcl p0, c2, [r4, #8]!", 4, 2, 16, 16),
        (0xfcf4_2002, "ldc2l p0, c2, [r4], #8", 4, 2, 16, 16),
        (0xfcc1_4705, "stc2l p7, c4, [r1], {5}", 2, 4, 2, 0),
        (0xfccd_47ff, "stc2l p7, c4, [sp], {255}", 2, 4, 0x2000, 0),
    ] {
        let bytes = word.rotate_left(16).to_le_bytes();
        let (i, state) = decode(P, &bytes, 0x102, State::default(), true).unwrap();
        assert!(i.available, "{s}");
        assert_eq!(state, State::default());
        let x = mcp::info(&i).unwrap();
        assert_eq!((x.gpr_read, x.gpr_written), (rin, rout));
        assert_eq!((i.effects.reads, i.effects.writes), (reads, writes));
        assert_eq!(
            i.effects.written,
            if word == 0xee55_f0f6 { NZCV } else { 0 }
        );
        assert_eq!(i.flow, Flow::Next);
        #[cfg(feature = "format")]
        assert_eq!(text(&i), s);
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 4];
            encode(&i, i.ip, &mut out).unwrap();
            assert_eq!(out, bytes);
        }
    }
    let (i, next) = decode(P, &[0x55, 0xee, 0xf6, 0xf0], 0, IT, true).unwrap();
    assert_eq!(
        i.operands(),
        &[Index(0), Imm(2), Reg(vfp::APSR_NZCV), Index(0x56), Imm(7)]
    );
    assert_eq!(next, State::default());
    assert_eq!(i.effects.written, NZCV);
    assert_ne!(i.effects.read, 0);
    #[cfg(feature = "format")]
    assert_eq!(text(&i), "mrcne p0, #2, apsr_nzcv, c5, c6, #7");
}

#[test]
fn constrained_fields_are_not_lost() {
    for w in [
        0xee00_d010u32,
        0xee00_f010,
        0xee10_d010, // SP or PC in MCR and SP in MRC
        0xec4f_1000,
        0xec4d_1000,
        0xfc40_f000,
        0xec40_d000,
        0xec5f_1000,
        0xec5d_1000,
        0xfc50_f000,
        0xec50_d000,
        0xfc51_1000, // pair, overlap
        0xed0f_0000,
        0xed3f_0000,
        0xec9f_0000,
        0xecbf_0000, // PC on STC and nonliteral LDC
        0xee55_fcf6,
        0xfd1f_ddff, // CP12 and CP13
    ] {
        let bytes = w.rotate_left(16).to_le_bytes();
        let i = decode(P, &bytes, 0, State::default(), true).unwrap().0;
        assert!(!i.available, "{w:08x}");
        let x = mcp::info(&i).unwrap();
        assert_eq!(x.reserved_cp, x.coprocessor >= 8);
        assert_ne!(x.reserved_cp, x.constrained);
        #[cfg(feature = "format")]
        assert!(!text(&i).is_empty());
        #[cfg(feature = "encode")]
        {
            let mut out = [0xa5; 4];
            assert_eq!(
                encode(&i, 0, &mut out),
                Err(if x.reserved_cp {
                    Error::Profile
                } else {
                    Error::Operand
                })
            );
            assert_eq!(out, [0xa5; 4]);
        }
        #[cfg(feature = "asm")]
        assert!(x.op.assemble(P, 0, State::default(), i.operands()).is_err());
    }
}

#[test]
fn literal_pc_wrap() {
    let i = decode(
        P,
        &[0x9f, 0xed, 0x01, 0x00],
        0xffff_fffe,
        State::default(),
        true,
    )
    .unwrap()
    .0;
    let Mem(m) = i.operands[2] else { panic!() };
    assert_eq!(
        (m.base, m.width, m.target, m.displacement),
        (15, 32, Some(4), 0)
    );
    assert_eq!(check_move(&i), Ok(()));
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 4];
        encode(&i, 4, &mut out).unwrap();
        assert_eq!(out, [0x1f, 0xed, 1, 0]);
        assert_eq!(encode(&i, 1020, &mut out), Ok(4));
        assert_eq!(out, [0x1f, 0xed, 255, 0]);
        assert_eq!(encode(&i, 1024, &mut []), Err(Error::Range));
        let mut bad = i;
        let mut b = m;
        b.target = Some(5);
        bad.operands[2] = Mem(b);
        assert_eq!(encode(&bad, 0, &mut []), Err(Error::Alignment));
        b.target = None;
        bad.operands[2] = Mem(b);
        assert_eq!(encode(&bad, i.ip, &mut []), Err(Error::Operand));

        let (it, state) = decode(P, &[0x18, 0xbf], 0, State::default(), true).unwrap();
        let slot = decode(P, &[0x9f, 0xed, 0x01, 0x00], 2, state, true)
            .unwrap()
            .0;
        assert_eq!(check_move(&slot), Err(Error::Context));
        let mut group = [0; 6];
        assert_eq!(encode_group(&[it, slot], 8, &mut group), Ok(6));
        assert_eq!(group, [0x18, 0xbf, 0x1f, 0xed, 1, 0]);
    }
}

#[cfg(feature = "asm")]
#[test]
fn rejected_edits_and_boundaries() {
    let build =
        |op: Op, args: &[varcha_core::Operand<'_>]| op.assemble(P, 0, State::default(), args);
    let op = Op::new(Cdp, true, false, Registers).unwrap();
    let mut args = [Index(7), Imm(15), Index(15), Index(255), Imm(7)];
    let i = build(op, &args).unwrap().0;
    let mut bytes = [0; 4];
    encode(&i, 0, &mut bytes).unwrap();
    assert_eq!(bytes, [0xff, 0xfe, 0xef, 0xf7]);
    for (k, v) in [
        (0, Index(8)),
        (1, Imm(16)),
        (2, Index(16)),
        (3, Index(256)),
        (4, Imm(8)),
        (4, Imm(u64::MAX)),
    ] {
        let orig = args[k];
        args[k] = v;
        assert!(build(op, &args).is_err());
        let mut edited = i;
        edited.operands = args;
        assert!(encode(&edited, 0, &mut []).is_err());
        args[k] = orig;
    }
    let op = Op::new(Stc, false, true, Unindexed).unwrap();
    let mut i = op.example().unwrap();
    i.operands[3] = Imm(256);
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Range));
    i.operands[3] = Imm(1);
    let Mem(mut m) = i.operands[2] else { panic!() };
    m.displacement = 4;
    i.operands[2] = Mem(m);
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Operand));
    let op = Op::new(Ldc, false, true, Post).unwrap();
    let i = op.example().unwrap();
    let Mem(mut m) = i.operands[2] else { panic!() };
    for (off, err) in [
        (2, Error::Alignment),
        (-1024, Error::Range),
        (1024, Error::Range),
        (i64::MIN, Error::Range),
    ] {
        m.displacement = off;
        assert_eq!(build(op, &[Index(7), Index(0), Mem(m)]), Err(err));
    }
}

// Arm DDI 0553B.v C2.3.1.1.1 and C2.3.1.2.1. Enumerate the CP slots,
// all P:U:D:W:L / Rn / Rt fields and each data operation / Rt. Other
// selector bits stay fixed. These totals count words, not distinct forms.
#[test]
fn manual_cp_space() {
    let mut totals = [0usize; 4];
    let mut check = |word: u32, kind: Option<mcp::Kind>, bad: bool| {
        let cp = (word >> 8 & 15) as u8;
        let raw = word.rotate_left(16).to_le_bytes();
        let p = P
            .with_options(M_PROFILE | MVE)
            .with_extensions_hi(cde::MASK & !cde::extension(cp));
        // A selected CDE slot must not fall through, even on a CDE error.
        if cp < 8
            && let Ok((i, _)) = decode(
                p.with_extensions_hi(cde::MASK),
                &raw,
                0,
                State::default(),
                true,
            )
        {
            assert!(cde::Op::of(&i).is_some());
        }
        let decoded = decode(p, &raw, 0, State::default(), true);
        let Some(k) = kind else {
            assert_eq!(decoded, Err(Error::Invalid));
            totals[3] += 1;
            return;
        };
        let (i, _) = decoded.unwrap();
        let x = mcp::info(&i).unwrap();
        assert_eq!(x.op.kind(), k);
        assert!(mve::Op::of(&i).is_none());
        assert_eq!(
            (x.reserved_cp, x.coprocessor, x.constrained),
            (cp >= 8, cp, bad)
        );
        assert_eq!(i.available, cp < 8 && !bad);
        let bucket = if cp >= 8 { 2 } else { usize::from(bad) };
        totals[bucket] += 1;
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 4];
            let result = encode(&i, 0, &mut out);
            match bucket {
                2 => assert_eq!(result, Err(Error::Profile)),
                1 => assert_eq!(result, Err(Error::Operand)),
                _ => {
                    assert_eq!(result, Ok(4));
                    assert_eq!(out, raw)
                }
            }
        }
    };
    for base in [0xec00_0000, 0xfc00_0000] {
        for cp in (0..8).chain([12, 13]) {
            for rt in 0..16 {
                let b = base | cp << 8 | rt << 12;
                for data in 0..16 {
                    let w = b | 0x0203_000a | data << 20;
                    check(w, Some(Cdp), false);
                    let read = data & 1 != 0;
                    check(
                        w | 16,
                        Some(if read { Mrc } else { Mcr }),
                        rt == 13 || !read && rt == 15,
                    );
                }
                for bits in 0..32 {
                    for rn in 0..16 {
                        let w = b | bits << 20 | rn << 16 | 0x5a;
                        let load = bits & 1 != 0;
                        if bits <= 1 {
                            check(w, None, false)
                        } else if matches!(bits, 4 | 5) {
                            check(
                                w,
                                Some(if load { Mrrc } else { Mcrr }),
                                matches!(rn, 13 | 15) || matches!(rt, 13 | 15) || load && rt == rn,
                            )
                        } else {
                            let literal = load && bits & 16 != 0 && bits & 2 == 0;
                            check(w, Some(if load { Ldc } else { Stc }), rn == 15 && !literal)
                        }
                    }
                }
            }
        }
    }
    assert_eq!(totals, [122400, 8672, 32768, 10240]);
}
