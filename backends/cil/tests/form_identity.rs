//! Form-ID identity lock for `varcha-cil`.
//!
//! `FORMS.psv` lists every standard ECMA-335 opcode (`mode` 335) and every
//! profile-local Mono `F0` assignment across the eight pinned Mono profiles,
//! with a representative byte sequence and decoded mnemonic. Rows are
//! append-only: a published `(profile, form)` keeps its meaning and is never
//! reused, so a row may be added but never changed or removed. Set
//! `VARCHA_LOCK_APPEND` to append missing forms to the end of the file.
use std::collections::BTreeMap;
use varcha_cil::*;
use varcha_core::{Profile, State, Target};

const LOCK: &str = include_str!("../FORMS.psv");
const HEADER: &str = "profile|form|bytes|mnemonic";

const MONO_PROFILES: [Profile; 8] = [
    MONO_JUL_2002,
    MONO_MAR_2004,
    MONO_MAY_2004,
    MONO_JUN_2018,
    MONO_SEP_2018,
    MONO_612,
    MONO,
    MONO_RUNTIME,
];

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

fn witness(op: Operator) -> Vec<u8> {
    let mut out = if op.code > 0xff {
        vec![(op.code >> 8) as u8, op.code as u8]
    } else {
        vec![op.code as u8]
    };
    match op.argument {
        Argument::None => {}
        Argument::Signed => out.extend(std::iter::repeat_n(0u8, usize::from(op.width))),
        Argument::FloatBits => out.extend(std::iter::repeat_n(0u8, usize::from(op.width))),
        Argument::Variable => out.extend(std::iter::repeat_n(0u8, usize::from(op.width))),
        Argument::Target => out.extend(std::iter::repeat_n(0u8, usize::from(op.width))),
        Argument::Switch => out.extend([0, 0, 0, 0]),
        Argument::Token => {
            let tag = match op.token.unwrap() {
                TokenKind::Type | TokenKind::Handle => 0x02,
                TokenKind::Method => 0x06,
                TokenKind::Field => 0x04,
                TokenKind::String => 0x70,
                TokenKind::Signature | TokenKind::LocalSignature => 0x11,
            };
            out.extend([0x01, 0x00, 0x00, tag]);
        }
        Argument::Alignment => out.push(4),
        Argument::Checks => out.push(1),
        Argument::Conversion => out.push(0x01),
        Argument::RuntimeIndex => out.extend([0x01, 0x00, 0x00, 0x00]),
    }
    out
}

fn expected_forms() -> BTreeMap<(u32, u32), (Vec<u8>, &'static str)> {
    let mut out = BTreeMap::new();
    for op in operators(DEFAULT).unwrap() {
        out.insert((DEFAULT.mode, op.code), (witness(op), op.mnemonic));
    }
    assert_eq!(out.len(), 219);
    for p in MONO_PROFILES {
        for op in operators(p)
            .unwrap()
            .filter(|o| (0xf000..=0xf0ff).contains(&o.code))
        {
            out.insert((p.mode, op.code), (witness(op), op.mnemonic));
        }
    }
    assert_eq!(out.len(), 414);
    out
}

#[test]
fn locked_forms_keep_their_meaning() {
    let lock = parse_lock(LOCK);
    assert!(lock.len() >= 414);
    for (&(mode, form), (bytes, mnemonic)) in &lock {
        let profile = Profile::new(Target::Cil, mode).with_options(RAW_PREFIXES);
        let (inst, _) = decode(profile, bytes, 0, State::default(), true)
            .unwrap_or_else(|e| panic!("mode {mode} form {form:04x} failed to decode: {e:?}"));
        assert_eq!(
            (inst.code, inst.mnemonic, inst.bytes),
            (form, *mnemonic, bytes.as_slice()),
            "mode {mode} form {form:04x} changed; form IDs are append-only"
        );
        if !matches!(form, 0xfe12..=0xfe14 | 0xfe16 | 0xfe19 | 0xfe1e) {
            let grouped = Profile::new(Target::Cil, mode);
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
                "{mode}|{form:04x}|{}|{mnemonic}\n",
                encode_hex(bytes)
            ));
        }
        std::fs::write(path, text).unwrap();
        return;
    }
    let ((mode, form), _) = missing[0];
    panic!(
        "{} operator forms are not locked, the first is mode {mode} {form:04x}; set VARCHA_LOCK_APPEND",
        missing.len()
    );
}
