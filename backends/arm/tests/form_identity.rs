//! Form-ID identity lock for the frozen 0.1 API.
//!
//! FORMS.psv lists every A64 form ID with a representative word and the
//! mnemonic that word decodes to. Rows are append-only: a published form ID
//! keeps its meaning and is never reused, so a row may be added but never
//! changed or removed. The ordinary tests decode every row again and require
//! every form of the effects ledger, which its own sweep keeps complete, to
//! be locked. Set VARCHA_LOCK_APPEND to append missing forms to the end of
//! the file.
#[path = "../../../tools/test_support.rs"]
mod test_support;

use std::collections::{BTreeMap, BTreeSet};
use varcha_arm::*;
use varcha_core::{Profile, State};

const LOCK: &str = include_str!("../FORMS.psv");
const LEDGER: &str = include_str!("../EFFECTS.psv");
const HEADER: &str = "form|word|mnemonic";

// The effects ledger's profile: every non-conflicting option and extension.
const FULL: Profile = A64
    .with_options(0xffff_1fff_fcff_ffc8 | APPLE_M1_SYS | APPLE_AMX)
    .with_extensions(0x7fff_c03f_ffff_ffff);

/// Form, word and mnemonic from the first three columns of each row.
fn rows(text: &'static str, header: &str) -> BTreeMap<u32, (u32, &'static str)> {
    test_support::parse_hex_word_rows(text, header)
}

#[test]
fn locked_forms_keep_their_meaning() {
    let lock = rows(LOCK, HEADER);
    assert!(!lock.is_empty());
    for (&form, &(word, mnemonic)) in &lock {
        let bytes = word.to_le_bytes();
        let (i, _) = decode(FULL, &bytes, 0, State::default(), true)
            .unwrap_or_else(|e| panic!("{form:08x}: {word:08x} no longer decodes: {e:?}"));
        assert_eq!(
            (i.code, i.mnemonic),
            (form, mnemonic),
            "form {form:08x} (word {word:08x}) changed; form IDs are append-only"
        );
    }
}

#[test]
fn every_ledger_form_is_locked() {
    let lock = rows(LOCK, HEADER);
    let ledger = rows(LEDGER, HEADER);
    let missing: BTreeSet<_> = ledger
        .iter()
        .filter(|(f, _)| !lock.contains_key(f))
        .collect();
    if missing.is_empty() {
        return;
    }
    if std::env::var_os("VARCHA_LOCK_APPEND").is_some() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/FORMS.psv");
        let mut text = std::fs::read_to_string(path).unwrap();
        for (form, (word, mnemonic)) in &missing {
            text.push_str(&format!("{form:08x}|{word:08x}|{mnemonic}\n"));
        }
        std::fs::write(path, text).unwrap();
        return;
    }
    let (form, _) = missing.first().unwrap();
    panic!(
        "{} ledger forms are not locked, the first is {form:08x}; set VARCHA_LOCK_APPEND",
        missing.len()
    );
}
