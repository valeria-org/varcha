//! Form-ID identity lock for `varcha-evm`.
//!
//! `FORMS.psv` lists every active `(fork, byte)` assignment across all eleven
//! legacy EVM forks (Frontier mode `0` through Osaka mode `10`), including
//! the dedicated `INVALID` (`0xfe`) trap and the Paris `DIFFICULTY` ->
//! `PREVRANDAO` rename at `0x44`. Rows are append-only: a published
//! `(profile, form)` keeps its meaning and is never reused, so a row may be
//! added but never changed or removed. Set `VARCHA_LOCK_APPEND` to append
//! missing forms to the end of the file.

use std::collections::BTreeMap;
use varcha_core::{Profile, State, Target};
use varcha_evm::{FORKS, decode, opcode, push_width};

const LOCK: &str = include_str!("../FORMS.psv");
const HEADER: &str = "profile|form|bytes|mnemonic";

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

fn parse_lock(text: &'static str) -> BTreeMap<(u32, u32), (Vec<u8>, &'static str)> {
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default();
    assert_eq!(first, HEADER, "unexpected header: {first}");
    let mut out = BTreeMap::new();
    for line in lines {
        let cols: Vec<&str> = line.split('|').collect();
        assert_eq!(cols.len(), 4, "bad row: {line}");
        let mode: u32 = cols[0].parse().unwrap();
        let form = u32::from_str_radix(cols[1], 16).unwrap();
        let bytes = decode_hex(cols[2]);
        assert!(
            out.insert((mode, form), (bytes, cols[3])).is_none(),
            "duplicate lock row: {line}"
        );
    }
    out
}

fn witness(byte: u8) -> Vec<u8> {
    let width = push_width(u32::from(byte)).unwrap_or(0);
    let mut out = Vec::with_capacity(1 + width);
    out.push(byte);
    out.resize(1 + width, 0);
    out
}

fn expected_forms() -> BTreeMap<(u32, u32), (Vec<u8>, &'static str)> {
    let mut out = BTreeMap::new();
    for version in FORKS {
        for byte in 0u8..=255 {
            if let Some(op) = opcode(byte, version)
                && version >= op.introduced
            {
                out.insert((version as u32, u32::from(byte)), (witness(byte), op.name));
            }
        }
    }
    // 1545 non-INVALID active pairs plus 11 dedicated 0xfe INVALID traps.
    assert_eq!(out.len(), 1556);
    out
}

#[test]
fn locked_forms_keep_their_meaning() {
    let lock = parse_lock(LOCK);
    assert!(lock.len() >= 1556);
    for (&(mode, form), (bytes, mnemonic)) in &lock {
        let profile = Profile::new(Target::Evm, mode);
        let (inst, _) = decode(profile, bytes, 0, State::default(), true)
            .unwrap_or_else(|e| panic!("mode {mode} form {form:02x} failed to decode: {e:?}"));
        assert!(
            inst.available,
            "mode {mode} form {form:02x} should be available"
        );
        assert_eq!(
            (inst.code, inst.mnemonic, inst.bytes),
            (form, *mnemonic, bytes.as_slice()),
            "mode {mode} form {form:02x} changed; form IDs are append-only"
        );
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
        for ((mode, form), (bytes, mnemonic)) in missing {
            text.push_str(&format!(
                "{mode}|{form:02x}|{}|{mnemonic}\n",
                encode_hex(bytes)
            ));
        }
        std::fs::write(path, text).unwrap();
        return;
    }
    let ((mode, form), _) = missing[0];
    panic!(
        "{} operator forms are not locked, the first is mode {mode} {form:02x}; set VARCHA_LOCK_APPEND",
        missing.len()
    );
}
