#![cfg(feature = "asm")]
use std::collections::BTreeSet;
use varcha_arm::*;
use varcha_core::{
    Error, Instruction,
    Operand::{self, Imm, Reg},
    State,
};

fn same(i: Instruction<'_>) {
    let name = i.mnemonic.to_ascii_uppercase();
    let made = select(i.profile, i.ip, &name, i.operands(), None)
        .unwrap_or_else(|e| panic!("{i:?} {e:?}"));
    assert_eq!(
        i,
        Instruction {
            bytes: i.bytes,
            ..made
        }
    );
    assert_eq!(
        select(i.profile, i.ip, &name, i.operands(), Some(0)),
        Err(Error::Operand)
    );
    let mut before = [0; 4];
    let mut after = [0; 4];
    assert_eq!(encode(&made, i.ip, &mut after), Ok(4));
    assert_eq!(encode(&i, i.ip, &mut before), Ok(4));
    assert_eq!(after, before);
}

#[test]
fn system_forms_and_dsb_overlap() {
    let mut count = 0;
    for form in system::forms() {
        let i = form.example().unwrap();
        if form.extensions() == ext::XS {
            assert_eq!(
                select(i.profile, 0, "dsb", i.operands(), None),
                Err(Error::Context)
            );
        } else {
            same(i);
        }
        count += 1;
    }
    assert_eq!(count, 36);
    for option in 0..=15 {
        let p = A64.with_extensions(ext::XS);
        let args = [Imm(option)];
        let ordinary = select(A64, 0, "dsb", &args, None).unwrap();
        let with_xs = select(p, 0, "dsb", &args, None);
        if matches!(option, 2 | 6 | 10 | 14) {
            assert_eq!(with_xs, Err(Error::Context));
        } else {
            assert_eq!(with_xs.unwrap().code, ordinary.code);
        }
    }
    // #16, #20, #24 and #28 name DSB OSHNXS, NSHNXS, ISHNXS and SYNXS.
    for (option, crm) in [(16, 2), (20, 6), (24, 10), (28, 14)] {
        let p = A64.with_extensions(ext::XS);
        let nxs = select(p, 0, "dsb", &[Imm(option)], None).unwrap();
        let mut out = [0; 4];
        assert_eq!(encode(&nxs, 0, &mut out), Ok(4));
        assert_eq!(u32::from_le_bytes(out), 0xd503_323f | crm << 8);
        assert_eq!(nxs.operands(), [Imm(u64::from(crm))]);
        assert_eq!(
            select(A64, 0, "dsb", &[Imm(option)], None),
            Err(Error::Profile)
        );
    }
    assert_eq!(
        select(A64.with_extensions(ext::XS), 0, "dsb", &[Imm(17)], None),
        Err(Error::Range)
    );
    for name in ["isb", "clrex"] {
        assert_eq!(
            select(A64, 0, name, &[], None),
            select(A64, 0, name, &[Imm(15)], None)
        );
        assert!(select(A64, 0, name, &[], None).is_ok());
    }
    assert_eq!(
        select(A64, 0, "msr", &[Imm(2), Imm(16)], None),
        Err(Error::Range)
    );
    assert_eq!(
        select(A64, 0, "msr", &[Imm(44), Imm(0)], None),
        Err(Error::Operand)
    );
    let sys = select(A64, 0, "sys", &[Imm(1), Imm(2), Imm(3), Imm(4)], None).unwrap();
    assert_eq!(sys.operands()[4], Reg(XZR));
    same(sys);
}

#[test]
fn all_hint_values_and_assigned_spellings() {
    for number in 0..=127 {
        let h = system::Hint::from_immediate(number).unwrap();
        let i = h.assemble(A64, 0).unwrap();
        same(i);
        assert_eq!(select(A64, 0, "hint", &[Imm(number.into())], None), Ok(i));
        if let Some((name, "")) = h.spelling() {
            assert_eq!(select(A64, 0, name, &[], None), Ok(i));
        }
    }
    assert_eq!(select(A64, 0, "hint", &[Imm(128)], None), Err(Error::Range));
    assert_eq!(
        select(A64, 0, "hint", &[Imm(u64::MAX)], None),
        Err(Error::Range)
    );
    assert_eq!(select(A64, 0, "hint", &[], None), Err(Error::Operand));
    assert_eq!(
        select(A64, 0, "chkfeat", &[Reg(48)], None),
        select(A64, 0, "hint", &[Imm(40)], None)
    );
    assert_eq!(
        select(A64, 0, "chkfeat", &[Reg(47)], None),
        Err(Error::Operand)
    );
}

#[test]
fn extensions_use_checked_forms() {
    let mut counts = [0; 4];
    for f in pauth::forms().filter(|f| !f.writeback()) {
        let i = f.example().unwrap();
        same(i);
        assert_eq!(
            select(A64, i.ip, i.mnemonic, i.operands(), None),
            Err(Error::Profile)
        );
        counts[0] += 1;
    }
    for f in mte::forms().filter(|f| matches!(f.address(), None | Some(mte::Address::Offset))) {
        let i = f.example();
        same(i);
        assert_eq!(
            select(A64, i.ip, i.mnemonic, i.operands(), None),
            Err(Error::Profile)
        );
        counts[1] += 1;
    }
    for f in mops::forms() {
        let i = f.example();
        same(i);
        assert_eq!(check_move(&i), Err(Error::Context));
        assert_eq!(
            select(A64, 0, i.mnemonic, i.operands(), None),
            Err(Error::Profile)
        );
        counts[2] += 1;
    }
    let mut names = BTreeSet::new();
    for op in crypto::forms() {
        assert!(names.insert(op.mnemonic()));
        let word = op.code(A64).unwrap().to_le_bytes();
        let (i, _) = decode(
            A64.with_options(op.options()),
            &word,
            0,
            Default::default(),
            true,
        )
        .unwrap();
        assert_eq!(i.mnemonic, op.mnemonic());
        assert_eq!(crypto::operation(&i), Some(op));
        same(i);
        assert_eq!(
            select(A64, 0, i.mnemonic, i.operands(), None),
            Err(Error::Profile)
        );
        counts[3] += 1;
    }
    assert_eq!(counts, [49, 15, 132, 41]);
    let p = A64.with_options(MTE);
    let irg = select(p, 0, "irg", &[Reg(32), Reg(SP)], None).unwrap();
    assert_eq!(irg.operands(), &[Reg(32), Reg(SP), Reg(XZR)]);
    assert_eq!(
        select(p, 0, "irg", &[Reg(32), Operand::None], None),
        Err(Error::Operand)
    );
}

#[test]
fn apple_amx_by_name() {
    let p = A64.with_options(APPLE_AMX);
    let mut count = 0;
    for word in (0x0020_1000u32..0x0020_1300).step_by(32) {
        let bytes = (word | 3).to_le_bytes();
        let Ok((i, _)) = decode(p, &bytes, 0, State::default(), true) else {
            continue;
        };
        let Some(op) = apple::operation(&i) else {
            continue;
        };
        let xt = op.has_register().then_some(3);
        let expected = apple::assemble(p, 0, op, xt).unwrap();
        let name = op.mnemonic().to_ascii_uppercase();
        let args: &[Operand<'_>] = if xt.is_some() { &[Reg(35)] } else { &[] };
        assert_eq!(select(p, 0, &name, args, None), Ok(expected), "{name}");
        assert_eq!(select(A64, 0, &name, args, None), Err(Error::Profile));
        count += 1;
    }
    // AMXSET and AMXCLR share selector 17, which needs the low bits.
    for (name, code) in [("amxset", 0x0020_1220u32), ("amxclr", 0x0020_1221)] {
        let i = select(p, 0, name, &[], None).unwrap();
        assert_eq!(i.code, code);
        assert_eq!(select(p, 0, name, &[Reg(35)], None), Err(Error::Operand));
    }
    assert_eq!(count, 22);
}
