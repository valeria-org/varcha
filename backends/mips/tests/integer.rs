use varcha_core::{Error, Flow, Operand::*, Profile, State};
use varcha_mips::*;

const P: Profile = MIPS32.with_options(R6);

#[test]
fn release_aliases_and_reserved_fields() {
    // MIPS64 Release 6.06, Appendix A, Table A.29.
    for (word, old, new) in [
        (0x2064_0002u32, "addi", "beqc"),
        (0x2083_0002, "addi", "bovc"),
        (0x6003_0002, "daddi", "bnezalc"),
        (0x6063_0002, "daddi", "bnvc"),
        (0x1860_0002, "blez", "blez"),
        (0x1c60_0002, "bgtz", "bgtz"),
        (0x5860_0002, "blezl", ""),
        (0x5c60_0002, "bgtzl", ""),
        (0x5863_0002, "", "bgezc"),
        (0x1c63_0002, "", "bltzalc"),
        (0xc083_fff8, "ll", ""),
        (0x7c83_fc36, "", "ll"),
    ] {
        for (profile, expected) in [(MIPS64, old), (MIPS64.with_options(R6), new)] {
            let bytes = word.to_le_bytes();
            let got = decode(profile, &bytes, 0x1000, State::default(), true);
            if expected.is_empty() {
                assert_eq!(got.unwrap_err(), Error::Unsupported);
            } else {
                let (i, s) = got.unwrap();
                assert_eq!(i.mnemonic, expected);
                assert_eq!(s != State::default(), i.modifiers & DELAYED != 0);
                assert_eq!(
                    i.modifiers & LIKELY != 0,
                    matches!(expected, "blezl" | "bgtzl")
                );
            }
        }
    }
    for word in [0x181f_0000u32, 0x1fff_0000, 0x201f_0000, 0x601f_0000] {
        assert_eq!(
            decode(P, &word.to_le_bytes(), 0, State::default(), true).unwrap_err(),
            Error::Invalid
        );
    }
    for p in [
        P,
        MIPS32.with_options(MICROMIPS),
        MIPS32.with_options(MIPS16),
    ] {
        assert_eq!(
            decode(p.with_extensions(1), &[0; 4], 0, State::default(), true).unwrap_err(),
            Error::Profile
        );
    }
}

#[test]
fn slots_and_fallthrough_are_distinct() {
    let zero = State::default();
    let delayed = 0x1860_0002u32.to_le_bytes(); // blez
    let conditional = 0x2064_0002u32.to_le_bytes(); // beqc
    let plain = 0x7c83_fc36u32.to_le_bytes(); // ll
    let direct = 0xc800_0002u32.to_le_bytes(); // bc
    let pause = 0x140u32.to_le_bytes();
    let (b, pending) = decode(P, &delayed, 0xffff_fffc, zero, true).unwrap();
    assert_eq!(b.modifiers, DELAYED);
    assert_ne!(pending, zero);
    for bytes in [&conditional, &direct, &delayed, &pause] {
        assert_eq!(
            decode(P, bytes, 0, pending, true).unwrap_err(),
            Error::Context
        );
    }
    for other in [
        MIPS32,
        MIPS64.with_options(R6),
        MIPS32.with_options(R6 | BIG_ENDIAN),
        MIPS32.with_options(MICROMIPS),
    ] {
        assert_eq!(
            decode(other, &plain, 0, pending, true).unwrap_err(),
            Error::Context
        );
    }
    for n in 0..4 {
        assert!(matches!(
            decode(P, &plain[..n], 0, pending, false),
            Err(Error::NeedMore(_))
        ));
        assert_eq!(
            decode(P, &plain[..n], 0, pending, true).unwrap_err(),
            Error::Truncated
        );
    }
    let (in_slot, end) = decode(P, &plain, 0, pending, true).unwrap();
    assert_eq!(delay_slot(&in_slot).unwrap().origin, 0xffff_fffc);
    assert_eq!(end, zero);
    let (c, next) = decode(P, &conditional, 0xffff_fffc, zero, true).unwrap();
    assert_eq!(c.operands(), &[Reg(3), Reg(4), Target(8)]);
    assert_eq!(c.modifiers, COMPACT | FORBIDDEN_NEXT);
    assert_eq!(c.flow, Flow::Conditional);
    assert_eq!(next, zero);
    assert_eq!(check_move(&c), Ok(()));
    assert_eq!(check_move(&in_slot), Err(Error::Context));
    let successor = decode(P, &plain, 0, next, true).unwrap().0;
    assert_eq!(check_fallthrough(&c, &successor), Ok(()));
    assert_eq!(check_fallthrough(&c, &b), Err(Error::Context));
    let pausing = decode(P, &pause, 0, next, true).unwrap().0;
    assert_eq!(check_fallthrough(&c, &pausing), Err(Error::Context));
    let uncond = decode(P, &direct, 0, next, true).unwrap().0;
    assert_eq!(check_fallthrough(&c, &uncond), Err(Error::Context));
    assert_eq!(check_fallthrough(&uncond, &c), Ok(()));
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 8];
        assert_eq!(encode_pair(&b, &in_slot, 4, &mut out), Ok(8));
        assert_eq!(&out[4..], &plain);
        assert_eq!(encode_pair(&c, &in_slot, 4, &mut out), Err(Error::Context));
    }
}

#[cfg(all(feature = "asm", feature = "format"))]
mod construction {
    use super::*;
    use varcha_core::{Instruction, Syntax};
    fn fixture(i: Instruction<'_>, word: u32, text: &str) {
        let mut out = [0; 4];
        assert_eq!(encode(&i, i.ip, &mut out), Ok(4));
        assert_eq!(out, word.to_le_bytes());
        let mut rendered = String::new();
        format(&i, Syntax::Default, &mut rendered).unwrap();
        assert_eq!(rendered, text);
    }
    #[test]
    fn branch_fixtures() {
        use CompactBranch::*;
        // LLVM 23.1.5 llc -mtriple=mips64el -mcpu=mips64r6, signed delta +8.
        for (kind, sources, word, text) in [
            (Bc, &[][..], 0xc800_0002, "bc 0x100c"),
            (Balc, &[], 0xe800_0002, "balc 0x100c"),
            (Beqzc, &[3], 0xd860_0002, "beqzc $3, 0x100c"),
            (Bnezc, &[3], 0xf860_0002, "bnezc $3, 0x100c"),
            (Blezc, &[3], 0x5803_0002, "blezc $3, 0x100c"),
            (Bgezc, &[3], 0x5863_0002, "bgezc $3, 0x100c"),
            (Bgtzc, &[3], 0x5c03_0002, "bgtzc $3, 0x100c"),
            (Bltzc, &[3], 0x5c63_0002, "bltzc $3, 0x100c"),
            (Blezalc, &[3], 0x1803_0002, "blezalc $3, 0x100c"),
            (Bgezalc, &[3], 0x1863_0002, "bgezalc $3, 0x100c"),
            (Bgtzalc, &[3], 0x1c03_0002, "bgtzalc $3, 0x100c"),
            (Bltzalc, &[3], 0x1c63_0002, "bltzalc $3, 0x100c"),
            (Beqzalc, &[3], 0x2003_0002, "beqzalc $3, 0x100c"),
            (Bnezalc, &[3], 0x6003_0002, "bnezalc $3, 0x100c"),
            (Beqc, &[3, 4], 0x2064_0002, "beqc $3, $4, 0x100c"),
            (Bnec, &[3, 4], 0x6064_0002, "bnec $3, $4, 0x100c"),
            (Bgeuc, &[3, 4], 0x1864_0002, "bgeuc $3, $4, 0x100c"),
            (Bltuc, &[3, 4], 0x1c64_0002, "bltuc $3, $4, 0x100c"),
            (Bgec, &[3, 4], 0x5864_0002, "bgec $3, $4, 0x100c"),
            (Bltc, &[3, 4], 0x5c64_0002, "bltc $3, $4, 0x100c"),
            (Bovc, &[4, 3], 0x2083_0002, "bovc $4, $3, 0x100c"),
            (Bnvc, &[4, 3], 0x6083_0002, "bnvc $4, $3, 0x100c"),
        ] {
            let i = compact_branch(P, 0x1000, kind, sources, 0x100c).unwrap();
            assert_eq!(i.code, kind as u32);
            assert_eq!(i.effects.reads, (1 << sources.len()) - 1);
            assert_eq!(i.effects.writes, 0);
            let link = matches!(
                kind,
                Balc | Blezalc | Bgezalc | Bgtzalc | Bltzalc | Beqzalc | Bnezalc
            );
            assert_eq!(i.modifiers & LINK != 0, link);
            assert_eq!(i.flow == Flow::Call, link);
            assert_eq!(i.modifiers & FORBIDDEN_NEXT != 0, !sources.is_empty());
            fixture(i, word, text);
        }
        let ret = jump_indexed(P, 0x1000, 31, 0, false).unwrap();
        assert_eq!(ret.flow, Flow::Return);
        fixture(ret, 0xd81f_0000, "jic $31, 0");
        let call = jump_indexed(P, 0x1000, 31, 13, true).unwrap();
        assert_eq!(call.modifiers, LINK | COMPACT);
        assert_eq!(call.flow, Flow::Call);
        fixture(call, 0xf81f_000d, "jialc $31, 13");
        let mut out = [0; 4];
        assert_eq!(encode(&call, 0x8000, &mut out), Ok(4));
        assert_eq!(out, 0xf81f_000du32.to_le_bytes());
    }

    #[test]
    fn edit_boundaries_and_register_constraints() {
        use CompactBranch::*;
        for (kind, sources, bits) in [(Bc, &[][..], 26), (Beqzc, &[4], 21), (Beqc, &[3, 4], 16)] {
            let ip = 0x2000_0000;
            let reach = 1u64 << (bits + 1);
            for t in [ip + 4 - reach, ip + reach] {
                let i = compact_branch(P, ip, kind, sources, t).unwrap();
                assert_eq!(encode(&i, ip, &mut []), Err(Error::Capacity(4)));
            }
            for t in [ip - reach, ip + 4 + reach, 0x1_0000_0000] {
                assert_eq!(
                    compact_branch(P, ip, kind, sources, t).unwrap_err(),
                    Error::Range
                );
            }
            assert_eq!(
                compact_branch(P, ip, kind, sources, ip + 2).unwrap_err(),
                Error::Alignment
            );
        }
        for (kind, regs) in [
            (Beqc, &[4, 3][..]),
            (Bnec, &[3, 3]),
            (Bovc, &[1, 2]),
            (Bgeuc, &[3, 0]),
            (Bgec, &[0, 2]),
            (Bltc, &[2, 2]),
            (Bnezc, &[0]),
            (Beqzalc, &[31]),
            (Balc, &[1]),
            (Bgezc, &[33]),
        ] {
            assert!(compact_branch(P, 0, kind, regs, 4).is_err());
        }
        assert!(compact_branch(MIPS32, 0, Bc, &[], 4).is_err());
        let mut i = compact_branch(P, 0, Beqc, &[3, 4], 12).unwrap();
        let mut out = [0xaa; 4];
        assert_eq!(encode(&i, 0x8000_0000, &mut []), Err(Error::Range));
        i.operands[0] = Reg(5);
        assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
        assert_eq!(out, [0xaa; 4]);
        i.operands[0] = Reg(2);
        assert_eq!(encode(&i, 4, &mut out), Ok(4));
        assert_eq!(out, 0x2044_0001u32.to_le_bytes());
    }
    #[test]
    fn reservations_and_edits() {
        use Reservation::*;
        let p = MIPS64.with_options(R6);
        for (op, word, text) in [
            (Ll, 0x7c83_fc36, "ll $3, -8($4)"),
            (Sc, 0x7c83_fc26, "sc $3, -8($4)"),
            (Lld, 0x7c83_fc37, "lld $3, -8($4)"),
            (Scd, 0x7c83_fc27, "scd $3, -8($4)"),
        ] {
            let mut i = reservation(p, 0, op, 3, 4, -8).unwrap();
            let load = matches!(op, Ll | Lld);
            assert_eq!(
                i.modifiers,
                RESERVATION | if load { 0 } else { CONDITIONAL_WRITE }
            );
            assert_eq!(
                (i.effects.reads, i.effects.writes),
                if load { (2, 1) } else { (1, 3) }
            );
            fixture(i, word, text);
            let Mem(ref mut m) = i.operands[1] else {
                panic!()
            };
            m.displacement = -257;
            assert_eq!(encode(&i, 0, &mut []), Err(Error::Range));
            assert_eq!(reservation(p, 0, op, 3, 4, 256).unwrap_err(), Error::Range);
            assert!(reservation(MIPS64, 0, op, 3, 4, 256).is_ok());
            if matches!(op, Lld | Scd) {
                assert_eq!(
                    reservation(P, 0, op, 3, 4, 0).unwrap_err(),
                    Error::Unsupported
                );
            }
        }
    }
    #[test]
    fn bit_ranges_and_edits() {
        use BitField::*;
        for (op, pos, size, word, text) in [
            (Ext, 1, 7, 0x7c83_3040, "ext $3, $4, 1, 7"),
            (Ins, 1, 7, 0x7c83_3844, "ins $3, $4, 1, 7"),
            (Dext, 1, 7, 0x7c83_3043, "dext $3, $4, 1, 7"),
            (Dext, 1, 40, 0x7c83_3841, "dextm $3, $4, 1, 40"),
            (Dext, 44, 7, 0x7c83_3302, "dextu $3, $4, 44, 7"),
            (Dins, 1, 7, 0x7c83_3847, "dins $3, $4, 1, 7"),
            (Dins, 13, 40, 0x7c83_a345, "dinsm $3, $4, 13, 40"),
            (Dins, 44, 7, 0x7c83_9306, "dinsu $3, $4, 44, 7"),
        ] {
            let i = bit_field(MIPS64, 0, op, 3, 4, pos, size).unwrap();
            assert_eq!(
                i.effects.reads,
                if matches!(op, Ins | Dins) { 3 } else { 2 }
            );
            assert_eq!(i.effects.writes, 1);
            fixture(i, word, text);
        }
        for (op, pos, size) in [
            (Ext, 1, 32),
            (Ins, 0, 0),
            (Dins, 255, 255),
            (Dext, 0, 65),
            (Dins, 63, 2),
        ] {
            assert!(bit_field(MIPS64, 0, op, 3, 4, pos, size).is_err());
        }
        let mut i = bit_field(MIPS64, 0, Dext, 3, 4, 1, 7).unwrap();
        i.operands[3] = Imm(40);
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Operand));
        i.operands[3] = Imm(u64::MAX);
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Range));
    }
}
