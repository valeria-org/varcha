//! Form-ID identity lock for `varcha-cpython`.
//!
//! `FORMS.psv` lists every named physical opcode slot across all five pinned
//! CPython profiles (`311`, `312`, `311-adaptive`, `312-adaptive`, and
//! `312-monitored`) with a representative byte sequence and mnemonic. Rows are
//! append-only: a published `(profile, form)` keeps its meaning and is never
//! reused, so a row may be added but never changed or removed. Set
//! `VARCHA_LOCK_APPEND` to append missing forms to the end of the file.
use std::collections::BTreeMap;
use varcha_core::{Error, Profile, State};
use varcha_cpython::*;

const LOCK: &str = include_str!("../FORMS.psv");
const HEADER: &str = "profile|form|bytes|mnemonic";

const PROFILES: [(&str, Profile, usize); 5] = [
    ("311", PY311, 110),
    ("312", PY312, 111),
    ("311-adaptive", PY311_ADAPTIVE, 181),
    ("312-adaptive", PY312_ADAPTIVE, 175),
    ("312-monitored", PY312_MONITORED, 193),
];

fn profile_by_name(name: &str) -> Profile {
    PROFILES
        .iter()
        .find(|(label, _, _)| *label == name)
        .unwrap_or_else(|| panic!("unknown profile label: {name}"))
        .1
}

fn decode_hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length: {text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn parse_lock(text: &'static str) -> BTreeMap<(&'static str, u8), (Vec<u8>, &'static str)> {
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default();
    assert_eq!(first, HEADER, "unexpected header: {first}");
    let mut out = BTreeMap::new();
    for line in lines {
        let cols: Vec<&str> = line.split('|').collect();
        assert_eq!(cols.len(), 4, "bad row: {line}");
        let form = u8::from_str_radix(cols[1], 16).unwrap();
        let bytes = decode_hex(cols[2]);
        assert!(
            out.insert((cols[0], form), (bytes, cols[3])).is_none(),
            "duplicate lock row: {line}"
        );
    }
    out
}

fn expected_forms() -> BTreeMap<(&'static str, u8), (Vec<u8>, &'static str)> {
    let mut out = BTreeMap::new();
    for (label, profile, expected_count) in PROFILES {
        let mut count = 0;
        for code in 0u8..=255 {
            let Some(mnemonic) = name_for(profile, code) else {
                continue;
            };
            let mut bytes = vec![code, 0];
            bytes.resize(2 + cache_words_for(profile, code) * 2, 0);
            out.insert((label, code), (bytes, mnemonic));
            count += 1;
        }
        assert_eq!(count, expected_count, "slot count changed for {label}");
    }
    assert_eq!(out.len(), 770);
    out
}

#[test]
fn locked_forms_keep_their_meaning() {
    let lock = parse_lock(LOCK);
    assert!(lock.len() >= 770);
    for (&(label, form), (bytes, mnemonic)) in &lock {
        let profile = profile_by_name(label);
        let word = word_for(profile, bytes, true)
            .unwrap_or_else(|e| panic!("{label} form {form:02x} word_for failed: {e:?}"));
        assert_eq!(
            (word.opcode, word.name),
            (form, *mnemonic),
            "{label} form {form:02x} changed; form IDs are append-only"
        );
        let decoded = decode(profile, bytes, 0, State::default(), true);
        match baseline_opcode(profile, form) {
            None => assert_eq!(decoded, Err(Error::Context), "{label} {form:02x}"),
            Some(0) => assert_eq!(decoded, Err(Error::Invalid), "{label} {form:02x}"),
            Some(17) if profile.mode == 312 => {
                assert_eq!(decoded, Err(Error::Invalid), "{label} {form:02x}")
            }
            Some(144) => assert_eq!(decoded, Err(Error::Truncated), "{label} {form:02x}"),
            Some(_) => {
                let (inst, _) = decoded
                    .unwrap_or_else(|e| panic!("{label} form {form:02x} decode failed: {e:?}"));
                assert_eq!(
                    (inst.code, inst.mnemonic, inst.bytes),
                    (u32::from(form), *mnemonic, bytes.as_slice()),
                    "{label} form {form:02x} changed; form IDs are append-only"
                );
            }
        }
    }
}

#[test]
fn every_operator_form_is_locked() {
    let lock = parse_lock(LOCK);
    let expected = expected_forms();
    let missing: Vec<_> = expected
        .iter()
        .filter(|(k, _)| !lock.contains_key(*k))
        .collect();
    if missing.is_empty() {
        return;
    }
    if std::env::var_os("VARCHA_LOCK_APPEND").is_some() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/FORMS.psv");
        let mut text = std::fs::read_to_string(path).unwrap();
        for ((label, form), (bytes, mnemonic)) in missing {
            text.push_str(&format!(
                "{label}|{form:02x}|{}|{mnemonic}\n",
                encode_hex(bytes)
            ));
        }
        std::fs::write(path, text).unwrap();
        return;
    }
    let ((label, form), _) = missing[0];
    panic!(
        "{} operator forms are not locked, the first is {label} {form:02x}; set VARCHA_LOCK_APPEND",
        missing.len()
    );
}
