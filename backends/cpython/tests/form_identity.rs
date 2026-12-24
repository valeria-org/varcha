//! Form-ID identity lock for `varcha-cpython`.
//!
//! `FORMS.psv` lists every named physical opcode slot across all five pinned
//! CPython profiles (`311`, `312`, `311-adaptive`, `312-adaptive`, and
//! `312-monitored`) with a representative byte sequence and mnemonic. Rows are
//! append-only: a published `(profile, form)` keeps its meaning and is never
//! reused, so a row may be added but never changed or removed. Set
//! `VARCHA_LOCK_APPEND` to append missing forms to the end of the file.
#[path = "../../../tools/test_support.rs"]
mod test_support;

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

fn expected_forms() -> BTreeMap<(&'static str, u32), (Vec<u8>, &'static str)> {
    let mut out = BTreeMap::new();
    for (label, profile, expected_count) in PROFILES {
        let mut count = 0;
        for code in 0u8..=255 {
            let Some(mnemonic) = name_for(profile, code) else {
                continue;
            };
            let mut bytes = vec![code, 0];
            bytes.resize(2 + cache_words_for(profile, code) * 2, 0);
            out.insert((label, u32::from(code)), (bytes, mnemonic));
            count += 1;
        }
        assert_eq!(count, expected_count, "slot count changed for {label}");
    }
    assert_eq!(out.len(), 770);
    out
}

#[test]
fn locked_forms_keep_their_meaning() {
    let lock = test_support::parse_lock_str(LOCK, HEADER);
    assert!(lock.len() >= 770);
    for (&(label, form), (bytes, mnemonic)) in &lock {
        let form = form as u8;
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
    let lock = test_support::parse_lock_str(LOCK, HEADER);
    let expected = expected_forms();
    test_support::check_or_append_lock(
        &lock,
        &expected,
        concat!(env!("CARGO_MANIFEST_DIR"), "/FORMS.psv"),
        "operator",
        |&(label, form), bytes, mnemonic| {
            format!(
                "{label}|{form:02x}|{}|{mnemonic}",
                test_support::encode_hex(bytes)
            )
        },
    );
}
