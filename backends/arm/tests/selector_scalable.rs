#![cfg(feature = "asm")]
use varcha_arm::*;
use varcha_core::{
    Error, Operand,
    Operand::{Imm, Reg, Signed},
    Profile,
};

const P: Profile = A64.with_options(SVE | SME2);

// LLVM MC 21.1.0, -triple=aarch64 -mattr=+all -show-encoding.
fn word(name: &str, args: &[Operand<'_>], expected: u32) {
    let i = select(P, 0x100, &name.to_ascii_uppercase(), args, None)
        .unwrap_or_else(|e| panic!("{name} {args:?}: {e:?}"));
    let raw = expected.to_le_bytes();
    let mut out = [0; 4];
    assert_eq!(encode(&i, 0x100, &mut out), Ok(4));
    assert_eq!(out, raw, "{name}");
    let (mut original, _) = decode(P, &raw, 0x100, Default::default(), true).unwrap();
    original.bytes = &[];
    assert_eq!(i, original, "{name}");
    assert_eq!(
        select(P, 0x100, i.mnemonic, i.operands(), None),
        Ok(original),
        "{name}"
    );
    assert_eq!(select(P, 0x100, name, args, Some(0)), Err(Error::Operand));
    assert_eq!(
        select(A64, 0x100, name, args, None),
        Err(Error::Profile),
        "{name}"
    );
}

#[test]
fn lengths_and_streaming_state() {
    word("smstart", &[], 0xd503_477f);
    word("smstart", &[Imm(1)], 0xd503_437f);
    word("smstop", &[Imm(2)], 0xd503_447f);
    word("smstop", &[], 0xd503_467f);
    word("rdsvl", &[Reg(34), Signed(-32)], 0x04bf_5c02);
    word("rdvl", &[Reg(34), Signed(31)], 0x04bf_53e2);
    word("addvl", &[Reg(SP), Reg(SP), Signed(-15)], 0x043f_563f);
    word("addpl", &[Reg(33), Reg(SP), Signed(1)], 0x047f_5021);
    word("addspl", &[Reg(33), Reg(SP), Signed(-16)], 0x047f_5e01);
    word("addsvl", &[Reg(35), Reg(40), Signed(-16)], 0x0428_5e03);
    word("zero", &[Reg(sme::ZA)], 0xc008_00ff);
    word("zero", &[Imm(0)], 0xc008_0000);
    word("zero", &[Reg(sme::ZT0)], 0xc048_0001);
    word("ctermeq", &[Reg(1), Reg(3)], 0x25a3_2020);
    word("ctermne", &[Reg(34), Reg(36)], 0x25e4_2050);
    word("movprfx", &[Reg(97), Reg(99)], 0x0420_bc61);
}

#[test]
fn predicate_logic_and_first_fault() {
    let [a, b, c, d] = [Reg(128), Reg(129), Reg(130), Reg(131)];
    word("brkpa", &[a, b, c, d], 0x2503_c440);
    word("brkpb", &[a, b, c, d], 0x2503_c450);
    word("brkpas", &[a, b, c, d], 0x2543_c440);
    word("brkas", &[a, b, c], 0x2550_4440);
    word("brkbs", &[b, c, d], 0x25d0_4861);
    word("brkns", &[a, b, c, a], 0x2558_4440);
    word("and", &[a, b, c, d], 0x2503_4440);
    word("bic", &[a, b, c, d], 0x2503_4450);
    word("orr", &[a, b, c, d], 0x2583_4440);
    word("nands", &[a, b, c, d], 0x25c3_4650);
    word("not", &[a, b, c], 0x2501_4640);
    word("nots", &[b, c, d], 0x2542_4a61);
    word("mov", &[a, d], 0x2583_4c60);
    word("movs", &[a, d], 0x25c3_4c60);
    word("movs", &[b, c, d], 0x2543_4861);
    word("sel", &[a, b, c, d], 0x2503_4650);
    word("pfirst", &[a, Reg(140), a], 0x2558_c180);
    word("pfalse", &[Reg(137)], 0x2518_e409);
    word("ptest", &[Reg(142), c], 0x2550_f840);
    word("punpklo", &[b, d], 0x0530_4061);
    word("punpkhi", &[b, d], 0x0531_4061);
    word("setffr", &[], 0x252c_9000);
    word("wrffr", &[Reg(142)], 0x2528_91c0);
    word("rdffr", &[Reg(141)], 0x2519_f00d);
    word("rdffr", &[Reg(141), Reg(139)], 0x2518_f16d);
    word("rdffrs", &[Reg(141), Reg(139)], 0x2558_f16d);
    for name in ["brka", "brkb", "mov"] {
        assert_eq!(select(P, 0, name, &[a, b, c], None), Err(Error::Context));
    }
}

#[test]
fn partition_breaks_require_explicit_policy() {
    // LLVM MC 21.1.0, -triple=aarch64 -mattr=+sve -show-encoding.
    use sve::{Op, Policy::*};
    let args = [sve::p(6).unwrap(), sve::p(15).unwrap(), sve::p(2).unwrap()];
    for (op, policy, expected) in [
        (Op::brka(Merge), Merge, 0x2510_7c56u32),
        (Op::brka(Zero), Zero, 0x2510_7c46),
        (Op::brkb(Merge), Merge, 0x2590_7c56),
        (Op::brkb(Zero), Zero, 0x2590_7c46),
    ] {
        let op = op.unwrap();
        for p in [A64.with_options(SVE), A64.with_options(SME)] {
            let item = sve::assemble(p, 0, op, &args).unwrap();
            let mut raw = [0; 4];
            assert_eq!(encode(&item, 0, &mut raw), Ok(4));
            assert_eq!(raw, expected.to_le_bytes());
            let info = sve::info(&item).unwrap();
            assert_eq!(info.policy, policy);
            assert_eq!(info.predicate_written, 1 << 6);
            assert_eq!(
                info.predicate_read,
                0x8004 | (u16::from(policy == Merge) << 6)
            );
            assert_eq!(
                select(p, 0, item.mnemonic, &args, Option::None),
                Err(Error::Context)
            );
        }
        assert_eq!(sve::assemble(A64, 0, op, &args), Err(Error::Profile));
        assert_eq!(
            sve::assemble(P, 0, op, &[args[0], args[1], Reg(144)]),
            Err(Error::Range)
        );
    }
    for policy in [None, Select, Filter] {
        assert_eq!(Op::brka(policy), Err(Error::Operand));
        assert_eq!(Op::brkb(policy), Err(Error::Operand));
    }
}

#[test]
fn counts_default_to_all_once() {
    word("cntw", &[Reg(34)], 0x04a0_e3e2);
    word("inch", &[Reg(97)], 0x0470_c3e1);
    word("decw", &[Reg(44), Imm(4), Imm(9)], 0x04b8_e48c);
    word("sqincw", &[Reg(36), Reg(4), Imm(1), Imm(3)], 0x04a2_f024);
    word("sqdecw", &[Reg(105)], 0x04a0_cbe9);
    word("uqincd", &[Reg(5)], 0x04e0_f7e5);
    word("uqdecd", &[Reg(45)], 0x04f0_ffed);
    for pat in [0, 1, 7, 9, 13, 31] {
        let f = |a: &[Operand<'_>]| select(P, 0, "sqincw", a, None).unwrap();
        let base = f(&[Reg(32), Reg(0), Imm(pat)]);
        assert_eq!(base, f(&[Reg(32), Reg(0), Imm(pat), Imm(1)]));
        if pat == 31 {
            assert_eq!(base, f(&[Reg(32), Reg(0)]));
        }
    }
}

#[test]
fn shared_names_do_not_change_register_families() {
    // All three families are enabled in P. LLVM MC 21.1.0, -mattr=+all.
    let [x, y, z] = [Reg(32), Reg(33), Reg(34)];
    let [d, n, m] = [0, 1, 2].map(|index| simd::reg(FpView::V16B, index).unwrap());
    for (name, args, expected) in [
        ("and", &[x, y, z][..], 0x8a02_0020u32),
        ("mov", &[x, y], 0xaa01_03e0),
        ("and", &[d, n, m], 0x4e22_1c20),
        ("mov", &[d, n], 0x4ea1_1c20),
        ("not", &[d, n], 0x6e20_5820),
    ] {
        let i = select(P, 0, name, args, None).unwrap();
        let mut out = [0; 4];
        assert_eq!(encode(&i, 0, &mut out), Ok(4));
        assert_eq!(out, expected.to_le_bytes());
        assert_eq!(select(A64, 0, name, args, None).unwrap().code, i.code);
    }
    word("mov", &[Reg(128), Reg(129)], 0x2581_4420);
    word("cntd", &[Reg(XZR), Imm(13), Imm(16)], 0x04ef_e1bf);
    word("rdvl", &[Reg(32), Signed(1)], 0x04bf_5020);
}

#[test]
fn malformed_known_names_are_operand_errors() {
    for (name, args) in [
        ("cntw", &[Reg(128)][..]),
        ("incd", &[Reg(143)]),
        ("uqinch", &[Reg(128), Imm(31)]),
        ("BrKa", &[]),
        ("brkns", &[Reg(32)]),
        ("brkb", &[Reg(97), Reg(128), Reg(129)]),
        ("movs", &[Reg(32), Reg(33)]),
        ("nands", &[]),
        ("nots", &[Reg(96), Reg(128), Reg(129)]),
        ("sel", &[Reg(96), Reg(128), Reg(97), Reg(98)]),
        // A Z register carries no element size. Do not interpret the
        // mask as a scalar logical immediate and report a range error.
        ("and", &[Reg(96), Reg(96), Imm(0x3_ffff_ffff)]),
        ("orr", &[Reg(96), Reg(96), Imm(0x3_ffff_ffff)]),
        ("eor", &[Reg(96), Reg(96), Imm(0x3_ffff_ffff)]),
    ] {
        for p in [P, A64] {
            assert_eq!(
                select(p, 0, name, args, None),
                Err(Error::Operand),
                "{name}"
            );
        }
    }
    for (name, args) in [
        ("rdvl", &[Reg(32), Imm(1)][..]),
        ("addsvl", &[Reg(32), Reg(33), Imm(1)]),
        ("cntd", &[Reg(32), Signed(1)]),
        ("sqincw", &[Reg(32), Reg(0), Imm(31), Signed(1)]),
    ] {
        assert_eq!(
            select(P, 0, name, args, None),
            Err(Error::Operand),
            "{name}"
        );
    }
    assert_eq!(
        select(P, 0, "brkc", &[Reg(128)], None),
        Err(Error::Unsupported)
    );
}

#[test]
fn malformed_and_incomplete_requests() {
    let invalid: &[(&str, &[Operand<'_>])] = &[
        ("smstop", &[Imm(0)]),
        ("smstart", &[Imm(4)]),
        ("zero", &[Imm(256)]),
        ("zero", &[Reg(32)]),
        ("ctermeq", &[Reg(1), Reg(32)]),
        ("rdvl", &[Reg(32), Signed(-33)]),
        ("addsvl", &[Reg(32), Reg(33), Signed(32)]),
        ("sqincw", &[Reg(36), Reg(5)]),
        ("incb", &[Reg(101)]),
        ("cntd", &[Reg(3)]),
        ("incd", &[Reg(34), Imm(32)]),
        ("decw", &[Reg(34), Imm(0), Imm(17)]),
        ("brkn", &[Reg(128), Reg(129), Reg(130), Reg(131)]),
        ("wrffr", &[Reg(34)]),
        ("pfirst", &[Reg(128), Reg(129), Reg(130)]),
        ("movprfx", &[Reg(96), Reg(128), Reg(97)]),
    ];
    for &(name, args) in invalid {
        assert!(
            matches!(
                select(P, 0, name, args, None),
                Err(Error::Operand | Error::Range)
            ),
            "{name} {args:?}"
        );
    }
    assert_eq!(
        select(P, 0, "cntz", &[Reg(35)], None),
        Err(Error::Unsupported)
    );
    assert_eq!(
        select(A64.with_options(SME), 0, "setffr", &[], None),
        Err(Error::Profile)
    );
    assert_eq!(
        select(A64.with_options(SME), 0, "zero", &[Reg(sme::ZT0)], None),
        Err(Error::Profile)
    );
    assert!(select(A64.with_options(SME), 0, "cntd", &[Reg(35)], None).is_ok());
}
