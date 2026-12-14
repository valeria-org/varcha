//! Independent assignment census from DDI0553B.v C2.1, C2.2 and C2.4.
use varcha_arm::{
    thumb16::{self, Op},
    *,
};
#[cfg(feature = "asm")]
use varcha_core::Operand::{Imm, Reg, Target as To};
use varcha_core::{Error, Flow, Profile, State};

const M: Profile = THUMB.with_options(M_PROFILE).with_extensions_hi(mve::MAIN);
const S: Profile = M.with_extensions_hi(mve::MAIN | status::SECURITY);
const BASE: Profile = M.with_extensions_hi(thumb16::BASELINE);
const SECURE: Profile = M.with_extensions_hi(thumb16::BASELINE | status::SECURITY);
const EMPTY: State = State { a: 0, b: 0 };
const IP: u64 = 0x1000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Class {
    Assigned,
    Constrained,
    Hole,
    MainOnly,
    Wide,
}

// This oracle only classifies the halfword. No calls to the decoder and
// no use of internal opcodes or encoding tables.
fn m_class(w: u16, base: bool) -> Class {
    use Class::*;
    match w {
        0xe800..=0xffff => Wide,
        0x44ff => Constrained, // ADD PC, PC
        0x4500..=0x45ff => {
            let lhs = (w >> 4 & 8) | (w & 7);
            let rhs = w >> 3 & 15;
            if lhs == 15 || rhs == 15 || lhs.max(rhs) < 8 {
                Constrained
            } else {
                Assigned
            }
        }
        0x4700..=0x47ff if w & 3 != 0 || matches!(w >> 3 & 15, 13 | 15) => Constrained,
        0xb400 | 0xbc00 => Constrained,
        0xb600..=0xb65f | 0xb680..=0xb8ff | 0xba80..=0xbabf => Hole,
        0xb660..=0xb67f if !(1..=3).contains(&(w & 15)) || base && w & 15 != 2 => Constrained,
        0xbf00..=0xbfff if w & 15 != 0 => {
            if base {
                MainOnly
            } else if w >> 4 & 15 == 15 || w >> 4 & 15 == 14 && !matches!(w & 15, 1 | 2 | 4 | 8) {
                Constrained
            } else {
                Assigned
            }
        }
        0xc000..=0xcfff if w & 255 == 0 => Constrained,
        _ => Assigned,
    }
}

#[test]
fn atlas() {
    for (profile, base, counts) in [
        (S, false, [58226, 366, 800, 0, 6144]),
        (SECURE, true, [58008, 344, 800, 240, 6144]),
    ] {
        for big in [false, true] {
            let p = profile.with_options(profile.options | if big { BIG_ENDIAN } else { 0 });
            let mut observed = [0usize; 5];
            let mut seen = std::collections::BTreeSet::new();
            for w in 0..=u16::MAX {
                let b = if big {
                    w.to_be_bytes()
                } else {
                    w.to_le_bytes()
                };
                let class = m_class(w, base);
                let read = decode(p, &b, IP, EMPTY, true);
                observed[class as usize] += 1;
                if class == Class::Wide {
                    assert_eq!(read, Err(Error::Truncated));
                    assert!(matches!(
                        decode(p, &b, IP, EMPTY, false),
                        Err(Error::NeedMore(_))
                    ));
                    continue;
                }
                if class != Class::Assigned {
                    assert!(
                        !read.as_ref().is_ok_and(|(i, _)| i.available),
                        "{w:04x} {read:?}"
                    );
                    if class == Class::MainOnly {
                        assert_eq!(read, Err(Error::Profile));
                    }
                    continue;
                }
                let (i, _next) = read.unwrap_or_else(|e| panic!("{w:04x} {e:?}"));
                assert!(i.available, "{w:04x}");
                assert_eq!(i.advance, 2);
                seen.insert(i.code);
                let _op = Op::of(&i).unwrap();
                #[cfg(feature = "encode")]
                {
                    let mut raw = [0; 2];
                    assert_eq!(encode(&i, IP, &mut raw), Ok(2), "{w:04x} {i:?}");
                    assert_eq!(raw, b);
                    #[cfg(feature = "asm")]
                    {
                        let cc = Condition32::try_from(condition(&i).unwrap_or(14)).unwrap();
                        let (built, state) = _op
                            .assemble(p, IP, cc, EMPTY, i.operands())
                            .unwrap_or_else(|e| panic!("{w:04x} {i:?} {e:?}"));
                        assert_eq!(state, _next);
                        assert_eq!(built.effects, i.effects);
                        assert_eq!(built.flow, i.flow);
                        assert_eq!(built.modifiers, i.modifiers);
                        assert_eq!(built.advance, 2);
                        assert!(built.bytes.is_empty());
                        let mut out = [0; 2];
                        assert_eq!(encode(&built, IP, &mut out), Ok(2));
                        assert_eq!(out, b);
                    }
                }
            }
            assert_eq!(observed, counts);
            assert_eq!(seen, thumb16::forms(p).map(Op::code).collect());
        }
    }
}

#[test]
fn differences_and_examples() {
    for (p, n) in [(THUMB, 84), (M, 80), (S, 82), (BASE, 79), (SECURE, 81)] {
        assert_eq!(thumb16::forms(p).count(), n);
        #[cfg(feature = "asm")]
        for op in thumb16::forms(p) {
            let i = op.example(p).unwrap();
            assert_eq!(Op::of(&i), Some(op));
            let (j, _) = op
                .assemble(
                    p,
                    0,
                    Condition32::try_from(condition(&i).unwrap_or(14)).unwrap(),
                    EMPTY,
                    i.operands(),
                )
                .unwrap();
            assert_eq!(j, i);
        }
    }
    for p in [
        THUMB.with_extensions_hi(thumb16::BASELINE),
        BASE.with_options(M_PROFILE | MVE),
        BASE.with_options(M_PROFILE | DSP),
        BASE.with_options(M_PROFILE | M_FP),
        BASE.with_extensions_hi(thumb16::BASELINE | mve::MAIN),
        BASE.with_extensions_hi(thumb16::BASELINE | status::PACBTI),
    ] {
        assert_eq!(check_profile(p), Err(Error::Profile));
    }
    for reg in 0..16 {
        for w in [0x4704u16, 0x4784] {
            let raw = (w | reg << 3).to_le_bytes();
            for p in [M, BASE, S, SECURE] {
                let i = decode(p, &raw, IP, EMPTY, true).unwrap().0;
                assert_eq!(
                    i.available,
                    [S, SECURE].contains(&p) && !matches!(reg, 13 | 15)
                );
            }
        }
    }
    for x in [0xb610u16, 0xb650, 0xba80, 0x4768, 0x47e8, 0x4778] {
        assert!(decode(M, &x.to_le_bytes(), IP, EMPTY, true).is_err());
        assert!(decode(THUMB, &x.to_le_bytes(), IP, EMPTY, true).is_ok());
    }
    let raw = 0x4778u16.to_le_bytes();
    let bxpc = decode(THUMB, &raw, IP, EMPTY, true).unwrap().0;
    assert_eq!(bxpc.flow, Flow::Indirect);
    assert_eq!(check_move(&bxpc), Err(Error::Context));
    assert_eq!(
        decode(THUMB, &raw, IP + 2, EMPTY, true),
        Err(Error::Alignment)
    );
    assert!(decode(THUMB, &0x47f8u16.to_le_bytes(), IP, EMPTY, true).is_err());
    let hint = 0xbf50u16.to_le_bytes();
    assert_eq!(
        decode(THUMB, &hint, IP, EMPTY, true).unwrap().0.mnemonic,
        "sevl"
    );
    assert_eq!(
        decode(M, &hint, IP, EMPTY, true).unwrap().0.mnemonic,
        "hint"
    );
    assert_eq!(
        decode(BASE, &hint, IP, EMPTY, true).unwrap().0.mnemonic,
        "hint"
    );
}

#[test]
fn conditional_state_and_breakpoints() {
    for mask in [1u8, 2, 4, 8] {
        let prefix = [0xe0 | mask, 0xbf];
        let (_, mut state) = decode(M, &prefix, IP, EMPTY, true).unwrap();
        let mut slots = 0;
        while state != EMPTY {
            let (next, after) = decode(M, &[3, 0x20], IP + 2, state, true).unwrap();
            assert_eq!(next.mnemonic, "mov");
            assert_eq!(condition(&next), Some(14));
            assert_eq!((next.effects.read, next.effects.written), (0, 0));
            state = after;
            slots += 1;
        }
        assert_eq!(slots, 4 - mask.trailing_zeros());
    }
    for invalid in [0xe0, 0xe3, 0xe7, 0xea, 0xf0, 0xff] {
        assert_eq!(
            decode(M, &[3, 0x20], IP, State { a: invalid, b: 0 }, true),
            Err(Error::Context)
        );
    }
    let then = State { a: 4, b: 0 };
    for (hi, cc) in [(0xbe, None), (0xde, Some(0)), (0xdf, Some(0))] {
        let wire = [3, hi];
        let (i, after) = decode(M, &wire, IP, then, true).unwrap();
        assert_eq!(after.a, 8);
        assert_eq!(i.flow, Flow::Trap);
        assert_eq!(predicate_state(&i), then);
        assert_eq!(condition(&i), cc);
        assert_eq!(i.effects.read, if cc.is_some() { Z } else { 0 });
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 2];
            assert_eq!(encode(&i, IP, &mut out), Ok(2));
            assert_eq!(out, wire);
        }
    }
    for w in [
        0x0000u16, 0x4700, 0x46f7, 0xe000, 0xd000, 0xb100, 0xbd00, 0xb662, 0xbf08,
    ] {
        assert_eq!(
            decode(M, &w.to_le_bytes(), IP, then, true),
            Err(Error::Context),
            "{w:04x}"
        );
    }
    assert_eq!(
        decode(BASE, &[0, 0xbf], IP, then, true),
        Err(Error::Context)
    );
}

#[cfg(feature = "asm")]
#[test]
fn addresses_aliases_and_edits() {
    use Op::*;
    let make = |op: Op, args: &[_]| {
        op.assemble(M, IP, Condition32::Al, EMPTY, args)
            .map(|p| p.0)
    };
    let add = make(AddReg, &[Reg(2), Reg(13), Reg(2)]).unwrap();
    assert_eq!((add.effects.reads, add.effects.writes), (6, 1));
    let mut buffer = [0; 2];
    assert_eq!(encode(&add, IP, &mut buffer), Ok(2));
    assert_eq!(buffer, [0x6a, 0x44]);
    for args in [&[Reg(2), Reg(13)][..], &[Reg(2), Reg(13), Reg(3)]] {
        assert!(make(AddReg, args).is_err());
    }
    assert!(make(CmpHigh, &[Reg(1), Reg(2)]).is_err());
    assert!(make(Mul, &[Reg(2), Reg(1), Reg(1)]).is_err());
    assert!(make(Blx, &[Reg(13)]).is_err());
    assert!(make(It, &[Imm(14), Imm(3)]).is_err());
    assert!(make(It, &[Imm(15), Imm(8)]).is_err());
    assert!(make(Hint, &[Imm(4)]).is_err());
    assert!(make(BCond, &[To(0x1004)]).is_err());
    let mut i = make(MovReg, &[Reg(15), Reg(2)]).unwrap();
    assert_eq!(check_move(&i), Ok(()));
    i.code = AddReg.code();
    assert_eq!(check_move(&i), Err(Error::Context));
    let mut out = [0xee; 2];
    assert_eq!(encode(&i, 0x2000, &mut out), Err(Error::Context));
    let adr = make(Adr, &[Reg(1), To(0x1008)]).unwrap();
    assert_eq!(encode(&adr, 0x1002, &mut buffer), Ok(2));
    assert_eq!(buffer, [1, 0xa1]);
    assert_eq!(encode(&adr, 0x1004, &mut buffer), Ok(2));
    assert_eq!(buffer, [0, 0xa1]);
    let b = make(Cbz, &[Reg(7), To(0x1082)]).unwrap();
    assert_eq!(encode(&b, 0x0ffe, &mut out), Err(Error::Range));
    assert_eq!(out, [0xee; 2]);
    assert_eq!(encode(&b, IP, &mut buffer), Ok(2));
    assert_eq!(buffer, [0xff, 0xb3]);
    let (b, _) = BCond
        .assemble(M, 0xffff_fffc, Condition32::Lo, EMPTY, &[To(2)])
        .unwrap();
    assert_eq!(encode(&b, 0xffff_fffc, &mut buffer), Ok(2));
    assert_eq!(buffer, [1, 0xd3]);
}
