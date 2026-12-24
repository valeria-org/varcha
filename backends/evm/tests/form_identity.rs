//! Form-ID identity lock for `varcha-evm`.
//!
//! `FORMS.psv` lists every active `(fork, byte)` assignment across all eleven
//! legacy EVM forks (Frontier mode `0` through Osaka mode `10`), including
//! the dedicated `INVALID` (`0xfe`) trap and the Paris `DIFFICULTY` ->
//! `PREVRANDAO` rename at `0x44`. Rows are append-only: a published
//! `(profile, form)` keeps its meaning and is never reused, so a row may be
//! added but never changed or removed. Set `VARCHA_LOCK_APPEND` to append
//! missing forms to the end of the file.

#[path = "../../../tools/test_support.rs"]
mod test_support;

use std::collections::BTreeMap;
use varcha_core::{Profile, State, Target};
use varcha_evm::{FORKS, decode, opcode, push_width};

const LOCK: &str = include_str!("../FORMS.psv");
const HEADER: &str = "profile|form|bytes|mnemonic";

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
    let lock = test_support::parse_lock_u32(LOCK, HEADER);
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
    let lock = test_support::parse_lock_u32(LOCK, HEADER);
    let expected = expected_forms();
    test_support::check_or_append_lock(
        &lock,
        &expected,
        concat!(env!("CARGO_MANIFEST_DIR"), "/FORMS.psv"),
        "operator",
        |&(mode, form), bytes, mnemonic| {
            format!(
                "{mode}|{form:02x}|{}|{mnemonic}",
                test_support::encode_hex(bytes)
            )
        },
    );
}
