#![cfg(feature = "asm")]
use std::collections::BTreeSet;
use varcha_arm::{
    atomic::{self, Form, Operation, Order, Size},
    *,
};
use varcha_core::{Error, Instruction, State};

#[test]
fn catalog_maps_each_valid_selector_to_one_example() {
    let mut ids = BTreeSet::new();
    let mut selectors = BTreeSet::new();
    for f in atomic::forms() {
        let code = f.code().unwrap();
        assert!(ids.insert(code));
        assert!(selectors.insert((
            f.operation as u8,
            f.order as u8,
            f.element_bits(),
            f.elements()
        )));
        assert_eq!(Form::from_code(code), Some(f));
        assert_eq!(Form::from_code(code | (1 << 5)), None);
        let i = f.example().unwrap();
        assert_eq!(i.profile, A64.with_options(f.options()));
        assert!(i.available && i.bytes.is_empty());
        assert_eq!(atomic::form(&i), Some(f));
        assert_eq!(i.code, code);
        let info = atomic::info(&i).unwrap();
        assert!(!info.constrained);
        assert_eq!(info.effective_order, f.order);
        assert_eq!(
            (info.element_bits, info.elements),
            (f.element_bits(), f.elements())
        );
        assert_eq!(atomic::assemble(i.profile, 0, f, i.operands()), Ok(i));
        assert_eq!(select(i.profile, 0, i.mnemonic, i.operands(), None), Ok(i));
        assert_eq!(
            select(i.profile, 0, i.mnemonic, i.operands(), Some(0)),
            Err(Error::Operand)
        );
        let mut bytes = [0; 4];
        assert_eq!(encode(&i, 0, &mut bytes), Ok(4));
        let decoded = decode(i.profile, &bytes, 0, State::default(), true)
            .unwrap()
            .0;
        assert_eq!(decoded.operands, i.operands);
        assert_eq!(decoded.effects, i.effects);
        if f.options() != 0 {
            let minimal = decode(A64, &bytes, 0, State::default(), true).unwrap().0;
            assert_eq!(atomic::form(&minimal), Some(f));
            assert!(!minimal.available);
            assert_eq!(
                select(A64, 0, i.mnemonic, i.operands(), None),
                Err(Error::Profile)
            );
            assert_eq!(
                atomic::assemble(A64, 0, f, i.operands()),
                Err(Error::Profile)
            );
        }
    }
    assert_eq!(ids.len(), 237);
    assert_eq!(Form::from_code(0xd503201f), None);
    let invalid = Form {
        operation: Operation::Store,
        order: Order::Acquire,
        size: Size::PairDouble,
    };
    assert_eq!(invalid.example(), Err(Error::Operand));
}

#[test]
fn select_extension_catalogs_without_writeback() {
    fn check(i: Instruction<'static>) {
        assert_eq!(i.modifiers & WRITEBACK, 0);
        let name = i.mnemonic.to_ascii_uppercase();
        assert_eq!(
            select(i.profile, 0, &name, i.operands(), None),
            Ok(i),
            "{i:?}"
        );
        assert_eq!(
            select(A64, 0, &name, i.operands(), None),
            Err(Error::Profile),
            "{i:?}"
        );
        assert_eq!(
            select(i.profile, 0, &name, i.operands(), Some(0)),
            Err(Error::Operand)
        );
    }
    let mut counts = [0; 4];
    for form in fpatomic::forms() {
        let p = A64.with_extensions(ext::LSFE);
        check(
            form.assemble(p, 0, 2, form.access.returns_old().then_some(4), 31)
                .unwrap(),
        );
        counts[0] += 1;
    }
    for form in rcw::forms() {
        let p = A64.with_extensions(form.extensions());
        check(form.assemble(p, 0, 2, 4, 31).unwrap());
        counts[1] += 1;
    }
    for form in ordered::forms().filter(|f| !f.writeback()) {
        check(form.example());
        counts[2] += 1;
    }
    for form in lsui::forms().filter(|f| !f.writeback()) {
        check(form.example());
        counts[3] += 1;
    }
    assert_eq!(counts, [120, 64, 19, 56]);
}

#[test]
fn reject_implicit_base_updates_and_invalid_store_aliases() {
    use varcha_core::{
        Memory,
        Operand::{Mem, Reg},
    };
    let p = A64
        .with_options(LSE128)
        .with_extensions(ext::LRCPC3 | ext::LSUI);
    for f in ordered::forms().filter(|f| f.writeback()) {
        let i = f.example();
        assert!(
            select(p, 0, i.mnemonic, i.operands(), None).is_err(),
            "{i:?}"
        );
    }
    for f in lsui::forms().filter(|f| f.writeback()) {
        let i = f.example();
        let other = select(p, 0, i.mnemonic, i.operands(), None).unwrap();
        assert_ne!(other.code, i.code);
        assert_eq!(other.modifiers & WRITEBACK, 0);
    }
    let args = [
        Reg(32),
        Mem(Memory {
            base: SP,
            width: 64,
            ..Memory::default()
        }),
    ];
    for name in [
        "stadda", "staddal", "sttadda", "sttaddal", "stswp", "stclrp",
    ] {
        assert_eq!(select(p, 0, name, &args, None), Err(Error::Unsupported));
    }
    for name in ["stadd", "sttaddl"] {
        let i = select(p, 0, name, &args, None).unwrap();
        assert_eq!(i.operands(), &[args[0], Reg(XZR), args[1]]);
        assert_eq!(select(p, 0, name, i.operands(), None), Err(Error::Operand));
    }
}
