//! The reviewed external inventory also pins each public profile offline.
#![cfg(feature = "targets")]
use std::collections::{BTreeMap, BTreeSet};
use varcha::*;

#[test]
fn profiles_match_the_reviewed_inventory() {
    let source = include_str!("../../../coverage/native-presets.csv");
    let mut actual = BTreeMap::new();
    for target in [Target::X86, Target::Arm] {
        for &(name, profile) in presets(target) {
            assert_eq!(profile.target, target);
            assert!(actual.insert(name, profile).is_none());
        }
    }

    for line in source.lines().skip(1) {
        let fields = line.split(',').collect::<Vec<_>>();
        assert_eq!(fields.len(), 16, "{line}");
        let name = fields[0];
        let profile = actual.remove(name).expect(name);
        let number = |n: usize| fields[n].parse::<u64>().expect(name);
        assert_eq!(profile.target as u64, number(1), "{name}");
        assert_eq!(u64::from(profile.mode), number(2), "{name}");
        assert_eq!(profile.options, number(3), "{name}");
        assert_eq!(profile.extensions, number(4), "{name}");
        assert_eq!(profile.extensions_1, number(5), "{name}");
        assert_eq!(profile.extensions_2, number(6), "{name}");
        assert!(number(7) > 0 && number(8) >= number(7));
        assert!(number(9) > 0 && number(9) <= number(8));
        assert_eq!(number(9), (10..14).map(number).sum::<u64>(), "{name}");
        for hash in &fields[14..] {
            assert_eq!(hash.len(), 64);
            assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
        }
    }
    assert!(actual.is_empty(), "missing {actual:?}");
}

#[test]
fn public_feature_names_match_the_sdk_ledger() {
    // The positions, not the discovery order, are part of a stored profile.
    let mut lines = include_str!("../../../consumers/examples/profile-bits.csv").lines();
    assert_eq!(
        lines.next(),
        Some(concat!(
            "bit,x86.options,x86.extensions,x86.extensions_1,x86.extensions_2,",
            "arm.options,arm.extensions,arm.extensions_1,arm.extensions_2,",
            "mips.options,mips.extensions,mips.extensions_1,mips.extensions_2,",
            "power.options,power.extensions,power.extensions_1,power.extensions_2,",
            "cil.options,cil.extensions,cil.extensions_1,cil.extensions_2,",
            "evm.options,evm.extensions,evm.extensions_1,evm.extensions_2,",
            "lua.options,lua.extensions,lua.extensions_1,lua.extensions_2,",
            "cpython.options,cpython.extensions,cpython.extensions_1,cpython.extensions_2,",
            "wasm.options,wasm.extensions,wasm.extensions_1,wasm.extensions_2,",
            "riscv.options,riscv.extensions,riscv.extensions_1,riscv.extensions_2"
        ))
    );
    let rows: Vec<_> = lines
        .enumerate()
        .map(|(bit, line)| {
            let cells = line.split(',').collect::<Vec<_>>();
            assert_eq!(cells.len(), 41, "{line}");
            assert_eq!(cells[0], bit.to_string());
            cells
        })
        .collect();
    assert_eq!(rows.len(), 64);

    let words = |p: Profile| [p.options, p.extensions, p.extensions_1, p.extensions_2];
    for (target, column, total, outside) in [
        (Target::X86, 1, 207, 42),
        (Target::Arm, 5, 134, 91),
        (Target::Mips, 9, 18, 8),
        (Target::Power, 13, 7, 1),
        (Target::Cil, 17, 2, 1),
        (Target::Evm, 21, 0, 0),
        (Target::Lua, 25, 2, 2),
        (Target::CPython, 29, 2, 0),
        (Target::Wasm, 33, 9, 0),
        (Target::Riscv, 37, 30, 23),
    ] {
        let mut names = BTreeSet::new();
        let mut unselected = 0;
        for (index, entries) in [
            profile_options(target),
            profile_extensions(target),
            profile_extensions_1(target),
            profile_extensions_2(target),
        ]
        .iter()
        .enumerate()
        {
            let mut observed = BTreeMap::new();
            for &(name, mask) in *entries {
                assert!(!name.is_empty() && mask.is_power_of_two());
                assert!(names.insert(name), "{target:?} duplicate feature {name}");
                assert!(
                    observed.insert(mask, name).is_none(),
                    "{target:?} mask reused for {name}"
                );
            }
            let enabled = presets(target)
                .iter()
                .fold(0, |bits, &(_, p)| bits | words(p)[index]);
            for (bit, row) in rows.iter().enumerate() {
                let name = row[column + index];
                let mask = 1u64 << bit;
                let found = observed.remove(&mask);
                let label = format!("{target:?} word {index} bit {bit}");
                if name == "-" {
                    assert_eq!(found, None, "{label}");
                    assert_eq!(enabled & mask, 0, "{label}");
                    let mut bad = default_profile(target).unwrap();
                    let word = [
                        &mut bad.options,
                        &mut bad.extensions,
                        &mut bad.extensions_1,
                        &mut bad.extensions_2,
                    ];
                    *word[index] |= mask;
                    assert_eq!(check_profile(bad), Err(Error::Profile), "{label}");
                } else {
                    assert_eq!(found, Some(name), "{label}");
                    unselected += usize::from(enabled & mask == 0);
                }
            }
            assert!(observed.is_empty());
        }
        assert_eq!((names.len(), unselected), (total, outside), "{target:?}");
    }
}
