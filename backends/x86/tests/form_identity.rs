//! Form-ID identity lock for the frozen 0.1 API.
//!
//! FORMS.psv lists every x86 form ID with its mode, the first dialect
//! profile that has it and the mnemonic of its representative. Rows are
//! append-only: a published form ID keeps its meaning and is never reused,
//! so a row may be added but never changed or removed. The ordinary test
//! resolves every row again. The ignored release-mode walk enumerates
//! `forms` for every dialect and mode and reports forms that are not locked
//! yet. Set VARCHA_LOCK_APPEND to append them to the end of the file.
#![cfg(feature = "encode")]
use std::collections::{BTreeMap, BTreeSet};
use varcha_core::Profile;
use varcha_x86::*;

const LOCK: &str = include_str!("../FORMS.psv");
const HEADER: &str = "mode|form|dialect|mnemonic";

/// The dialect profiles of the effects ledger, in priority order.
fn dialects(mode: u32) -> Vec<(&'static str, Profile)> {
    let mut base = DEFAULT;
    base.mode = mode;
    let hi = |p: Profile, bits| p.with_extensions_hi(p.extensions_hi | bits);
    let mut out = vec![
        ("default", base),
        ("mpx", hi(base, MPX)),
        ("reserved-nop", hi(base, FORCE_RESERVED_NOP)),
        ("historical", hi(base, HISTORICAL | OLD_FPU | MOV_TR)),
        (
            "amd",
            hi(
                base.with_options(base.options | AMD_BRANCHES | AMD_PREFETCH)
                    .with_extensions(base.extensions | ALT_MOV_CR8 | SHORT_UD0),
                AMD_SEGMENT_LOAD,
            ),
        ),
        ("no-hints", hi(base, NO_PAUSE | NO_WBNOINVD)),
    ];
    if mode != 64 {
        out.push(("cyrix", hi(base, CYRIX | CYRIX_DMI | CYRIX_SMINT_0F7E)));
        out.push(("p5", hi(base, P5_REP)));
    }
    if mode == 16 {
        out.push((
            "early",
            base.with_extensions_2(base.extensions_2 | EARLY_16),
        ));
    }
    if mode == 64 {
        out.push(("knc", KNIGHTS_CORNER));
    }
    // Early 486 CMPXCHG; HISTORICAL selects XBTS for the same opcodes.
    out.push(("cmpxchg486a", hi(base, CMPXCHG486A)));
    out
}

fn profile(mode: u32, dialect: &str) -> Profile {
    let found = dialects(mode).into_iter().find(|d| d.0 == dialect);
    found
        .unwrap_or_else(|| panic!("unknown dialect {dialect}"))
        .1
}

/// The mnemonic of the form's representative, as in the effects ledger.
fn name(p: Profile, code: u32) -> Option<&'static str> {
    [OperandShape::Register, OperandShape::Memory]
        .into_iter()
        .find_map(|shape| representative(p, code, shape).ok())
        .map(|i| i.mnemonic)
}

type Lock = BTreeMap<(u32, u32), (&'static str, &'static str)>;

fn locked() -> Lock {
    let mut lines = LOCK.lines();
    assert_eq!(lines.next(), Some(HEADER));
    let mut out = BTreeMap::new();
    for line in lines {
        let f: Vec<&str> = line.split('|').collect();
        assert_eq!(f.len(), 4, "{line}");
        let mode = f[0].parse().unwrap();
        let code = u32::from_str_radix(f[1], 16).unwrap();
        assert!(
            out.insert((mode, code), (f[2], f[3])).is_none(),
            "duplicate {line}"
        );
    }
    out
}

#[test]
fn locked_forms_keep_their_meaning() {
    let lock = locked();
    assert!(!lock.is_empty());
    for (&(mode, code), &(dialect, mnemonic)) in &lock {
        assert_eq!(
            name(profile(mode, dialect), code),
            Some(mnemonic),
            "{mode}-bit form {code:08x} ({dialect}) changed; form IDs are append-only"
        );
    }
}

#[test]
#[ignore = "release-mode walk of every form of every dialect"]
fn every_form_is_locked() {
    let lock = locked();
    let mut missing = BTreeSet::new();
    for mode in [16, 32, 64] {
        let mut seen = BTreeSet::new();
        for (dialect, p) in dialects(mode) {
            for code in forms(p) {
                if seen.insert(code) && !lock.contains_key(&(mode, code)) {
                    let mnemonic = name(p, code).unwrap_or_else(|| panic!("{code:08x}"));
                    missing.insert((mode, code, dialect, mnemonic));
                }
            }
        }
    }
    if missing.is_empty() {
        return;
    }
    if std::env::var_os("VARCHA_LOCK_APPEND").is_some() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/FORMS.psv");
        let mut text = std::fs::read_to_string(path).unwrap();
        for (mode, code, dialect, mnemonic) in &missing {
            text.push_str(&format!("{mode}|{code:08x}|{dialect}|{mnemonic}\n"));
        }
        std::fs::write(path, text).unwrap();
        return;
    }
    let (mode, code, ..) = missing.first().unwrap();
    panic!(
        "{} forms are not locked, the first is {mode}-bit {code:08x}; set VARCHA_LOCK_APPEND",
        missing.len()
    );
}
