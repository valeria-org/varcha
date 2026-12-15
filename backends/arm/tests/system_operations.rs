//! Check the named subset independently of the generic system fields.
#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use varcha_arm::{
    system::{self, Arguments, Operation},
    *,
};
use varcha_core::{Error, State};

const P: varcha_core::Profile = A64.with_extensions(ext::SYSINSTR128);

#[test]
fn assigned_selectors() {
    let mut families = std::collections::BTreeMap::new();
    let mut unique = std::collections::BTreeSet::new();
    let mut nxs = 0;
    for op in system::operations() {
        assert_eq!(Operation::from_code(op.code()), Some(op));
        assert_eq!(Operation::from_code(op.code() | 1), None);
        assert!(unique.insert((op.mnemonic(), op.option(), op.nxs())));
        *families.entry(op.mnemonic()).or_insert(0) += 1;
        nxs += usize::from(op.nxs());
        for rt in [0u32, 1, 4, 30, 31] {
            let raw = (op.code() | rt).to_le_bytes();
            let found = decode(P, &raw, 0, State::default(), true);
            let odd = op.arguments() == Arguments::Pair && rt == 1;
            let ignored = op.arguments() == Arguments::Omitted && rt != 31;
            #[cfg(feature = "asm")]
            let built = op.assemble(P, 0, rt as u8);
            if odd {
                assert_eq!(found, Err(Error::Invalid));
                #[cfg(feature = "asm")]
                assert_eq!(built, Err(Error::Operand));
                continue;
            }
            let (i, _) = found.unwrap();
            assert!(i.available);
            assert_eq!(Operation::of(&i), (!ignored).then_some(op));
            #[cfg(feature = "asm")]
            if ignored {
                assert_eq!(built, Err(Error::Operand));
            } else {
                let j = built.unwrap();
                assert_eq!(i.operands, j.operands);
                assert_eq!(i.effects, j.effects);
                assert_eq!(Operation::of(&j), Some(op));
                let mut out = [0; 4];
                assert_eq!(encode(&j, 0, &mut out), Ok(4));
                assert_eq!(raw, out);
                assert_eq!(op.assemble(A32, 0, rt as u8), Err(Error::Profile));
                if op.arguments() == Arguments::Pair {
                    assert_eq!(op.assemble(A64, 0, rt as u8), Err(Error::Profile));
                }
            }
        }
    }
    assert_eq!(unique.len(), 444);
    assert_eq!(nxs, 168);
    assert_eq!(families.len(), 23);
    for (name, count) in [
        ("dc", 40),
        ("ic", 3),
        ("tlbi", 166),
        ("tlbip", 120),
        ("plbi", 54),
        ("gic", 25),
        ("at", 17),
        ("gsb", 2),
    ] {
        assert_eq!(families[name], count, "{name}");
    }
}

#[test]
fn unassigned_selectors_keep_full_fields() {
    for word in [
        0xd5080000u32 | 0x348c << 5 | 31, // PAALLOS has no NXS spelling.
        0xd5480000 | 0x043a << 5 | 4,     // ASIDE1 has no pair spelling.
        0xd5080000 | 0x060e << 5 | 4,     // gap within GIC
        0xd5080000 | 0x0388 << 5 | 4,     // would lose Rt with IC IALLUIS
        0xd5280000 | 0x1ba1 << 5 | 4,     // opposite direction of DC ZVA
    ] {
        let raw = word.to_le_bytes();
        let (i, _) = decode(P, &raw, 0, State::default(), true).unwrap();
        assert_eq!(Operation::of(&i), None);
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 4];
            encode(&i, 0, &mut out).unwrap();
            assert_eq!(raw, out);
        }
    }
}

#[cfg(feature = "format")]
#[test]
fn selectors_and_register_order() {
    use varcha_core::printing::{Options, Printer};
    for (word, preferred, base) in [
        (0xd508_7804u32, "at s1e1r, x4", "sys #0, c7, c8, #0, x4"),
        (0xd528_c308, "gicr x8, cdia", "sysl x8, #0, c12, c3, #0"),
        (0xd508_af1f, "plbi vmalle1nxs", "sys #0, c10, c15, #0, xzr"),
        (
            0xd548_9724,
            "tlbip vae1nxs, x4, x5",
            "sysp #0, c9, c7, #1, x4, x5",
        ),
        (0xd508_c01f, "gsb sys", "sys #0, c12, c0, #0, xzr"),
        (0xd52b_773f, "gcspopm", "sysl xzr, #3, c7, c7, #1"),
    ] {
        let raw = word.to_le_bytes();
        let (i, _) = decode(P, &raw, 0, State::default(), true).unwrap();
        for (no_aliases, expected) in [(false, preferred), (true, base)] {
            let mut text = String::new();
            let options = Options {
                no_aliases,
                ..Default::default()
            };
            render(&i, &mut Printer::new(&mut text, options, None, None)).unwrap();
            assert_eq!(text, expected);
        }
    }
}
