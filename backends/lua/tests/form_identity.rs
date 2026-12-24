//! Form-ID identity lock for `varcha-lua`.
//!
//! `FORMS.psv` lists every assigned opcode across all six Lua and LuaJIT
//! dialects (`mode` 51, 52, 53, 54, 210, and 211 — 409 pairs total) with a
//! representative 4-byte little-endian word and decoded mnemonic. Rows are
//! append-only: a published `(profile, form)` keeps its meaning and is never
//! reused, so a row may be added but never changed or removed. Set
//! `VARCHA_LOCK_APPEND` to append missing forms to the end of the file.
#[path = "../../../tools/test_support.rs"]
mod test_support;

use std::collections::BTreeMap;
use varcha_core::{Profile, State, Target};
use varcha_lua::*;

const LOCK: &str = include_str!("../FORMS.psv");
const HEADER: &str = "profile|form|bytes|mnemonic";

fn extra_code(mode: u32) -> Option<u32> {
    match mode {
        52 => Some(39),
        53 => Some(46),
        54 => Some(82),
        _ => None,
    }
}

fn requires_companion(mode: u32, op: u8) -> bool {
    matches!(
        (mode, op),
        (51, 34) | (52, 2 | 36) | (53, 2 | 43) | (54, 4 | 19)
    )
}

fn expected_forms() -> BTreeMap<(u32, u32), (Vec<u8>, &'static str)> {
    let mut out = BTreeMap::new();
    let mut per_dialect = [0usize; 6];
    for (idx, d) in DIALECTS.into_iter().enumerate() {
        let slots = 1u16 << d.opcode_bits();
        for op in 0..slots {
            if let Some(form) = d.form(op as u8) {
                let bytes = (op as u32).to_le_bytes().to_vec();
                out.insert((d as u32, d.form_id(op as u8)), (bytes, form.name));
                per_dialect[idx] += 1;
            }
        }
    }
    assert_eq!(per_dialect, [38, 40, 47, 83, 97, 104]);
    assert_eq!(out.len(), 409);
    out
}

#[test]
fn locked_forms_keep_their_meaning() {
    let lock = test_support::parse_lock_u32(LOCK, HEADER);
    assert!(lock.len() >= 409);
    for (&(mode, form), (bytes, mnemonic)) in &lock {
        let op = form as u8;
        let raw_profile = Profile::new(Target::Lua, mode).with_options(RAW_WORDS);
        let (inst, _) = decode(raw_profile, bytes, 0, State::default(), true)
            .unwrap_or_else(|e| panic!("mode {mode} form {form:04x} failed to decode: {e:?}"));
        assert_eq!(
            (inst.code, inst.mnemonic, inst.bytes),
            (form, *mnemonic, bytes.as_slice()),
            "mode {mode} form {form:04x} changed; form IDs are append-only"
        );
        let raw_be = raw_profile.with_options(RAW_WORDS | BIG_ENDIAN);
        let word = u32::from_le_bytes(bytes.as_slice().try_into().unwrap());
        let be_bytes = word.to_be_bytes();
        let (be_inst, _) = decode(raw_be, &be_bytes, 0, State::default(), true).unwrap();
        assert_eq!((be_inst.code, be_inst.mnemonic), (form, *mnemonic));

        let grouped = Profile::new(Target::Lua, mode);
        if extra_code(mode) == Some(u32::from(op)) {
            assert_eq!(
                decode(grouped, bytes, 0, State::default(), true),
                Err(varcha_core::Error::Context)
            );
        } else if requires_companion(mode, op) {
            let payload = if mode == 51 {
                0u32
            } else {
                extra_code(mode).unwrap()
            };
            let mut pair = [0u8; 8];
            pair[..4].copy_from_slice(bytes);
            pair[4..].copy_from_slice(&payload.to_le_bytes());
            let (plain, _) = decode(grouped, &pair, 0, State::default(), true).unwrap();
            assert_eq!(
                (plain.code, plain.mnemonic, plain.bytes),
                (form, *mnemonic, pair.as_slice())
            );
        } else {
            let (plain, _) = decode(grouped, bytes, 0, State::default(), true).unwrap();
            assert_eq!(
                (plain.code, plain.mnemonic, plain.bytes),
                (form, *mnemonic, bytes.as_slice())
            );
        }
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
                "{mode}|{form:04x}|{}|{mnemonic}",
                test_support::encode_hex(bytes)
            )
        },
    );
}
