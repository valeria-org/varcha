//! The reviewed family inventory ledger, FAMILIES.psv. See FAMILIES.md.
//!
//! The external client check_families counts each category against this
//! file. This test needs no external data. It checks the structure of every
//! row and that each example still decodes to the recorded Varcha mnemonic
//! in the recorded family, so a decoder change to a reviewed behavior fails.
use std::collections::BTreeSet;
use varcha_core::State;
use varcha_x86::*;

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2) && !s.is_empty(), "{s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn ledger_examples_decode_as_recorded() {
    let text = include_str!("../FAMILIES.psv");
    let mut lines = text.lines();
    assert_eq!(
        lines.next(),
        Some("id|family|kind|count|direction|mode|bytes|varcha|reference|reason|evidence")
    );
    let mut ids = BTreeSet::new();
    let mut rows = 0;
    for line in lines {
        let cells: Vec<_> = line.split('|').collect();
        assert_eq!(cells.len(), 11, "{line}");
        assert!(ids.insert(cells[0]), "{line}");
        assert!(cells[3].parse::<usize>().unwrap() > 0, "{line}");
        assert!(["convention", "difference", "out-of-scope"].contains(&cells[2]));
        assert!(!cells[9].is_empty() && !cells[10].is_empty(), "{line}");
        let mut p = DEFAULT;
        p.mode = cells[5].parse().unwrap();
        let bytes = hex(cells[6]);
        let (i, _) = decode(p, &bytes, 0, State::default(), true).unwrap();
        assert_eq!(i.bytes, &bytes[..], "{line}");
        assert_eq!(i.mnemonic, cells[7], "{line}");
        assert_eq!(cells[1], "padlock");
        assert!(padlock_info(&i).is_some(), "{line}");
        rows += 1;
    }
    assert_eq!(rows, 4);
}
