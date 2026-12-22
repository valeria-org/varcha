//! Form-ID identity lock for `varcha-wasm`.
//!
//! `FORMS.psv` lists all 566 assigned WebAssembly operator identities: the 172
//! Core 1.0 MVP operators under mode `1`, and the remaining 394 Core 2.0,
//! Core 3.0, SIMD, relaxed SIMD, threads/atomics, tail call, exception,
//! function-reference, and GC operators under mode `2` (all option bits set).
//! Rows are append-only: a published `(profile, form)` keeps its meaning and
//! is never reused. Set `VARCHA_LOCK_APPEND=1` to append missing forms.
use std::collections::BTreeMap;
use varcha_core::{Operand, Profile, State};
use varcha_wasm::{Argument as A, *};

const LOCK: &str = include_str!("../FORMS.psv");
const HEADER: &str = "profile|form|bytes|mnemonic";

fn full() -> Profile {
    DEFAULT.with_options(opt::MASK)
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

fn witness_bytes(op: Operator) -> Vec<u8> {
    let mut out = Vec::new();
    let push_uleb = |buf: &mut Vec<u8>, mut v: u64| {
        while v >= 128 {
            buf.push((v as u8) | 128);
            v >>= 7;
        }
        buf.push(v as u8);
    };
    if op.code < 0x100 {
        out.push(op.code as u8);
    } else if matches!(op.code, 0xfd0100..=0xfd0113) {
        out.push(0xfd);
        push_uleb(&mut out, u64::from(op.code & 0xffff));
    } else {
        out.push((op.code >> 8) as u8);
        push_uleb(&mut out, u64::from(op.code & 0xff));
    }
    if op.code == 0xfe03 {
        // atomic.fence carries one literal zero byte.
        out.push(0);
        return out;
    }
    for role in op.arguments {
        match role {
            A::Block => out.push(0x40),
            A::Depth => out.push(0),
            A::Depths => out.extend([1, 0]),
            A::Catches => out.extend([1, 2, 0]),
            A::ValueType => out.extend([1, 0x7f]),
            A::Type
            | A::Function
            | A::Global
            | A::Local
            | A::Table
            | A::Memory
            | A::Element
            | A::Data
            | A::Tag
            | A::Field
            | A::Count
            | A::Lane
            | A::Integer
            | A::CastFlags => out.push(0),
            A::Alignment => out.push(op.max_align.unwrap_or(0)),
            A::Offset => {
                // Alignment was already pushed; memory index is implicit 0 when flags < 64.
                out.push(0);
            }
            A::Vector => out.extend([0; 16]),
            A::Shuffle => out.extend(0u8..16),
            A::FloatBits => {
                let n = if op.code == 0x43 { 4 } else { 8 };
                out.extend(std::iter::repeat_n(0u8, n));
            }
            A::Heap => out.push(0x70),
        }
        // Memory role is encoded inside memarg flags (< 64 => implicit memory 0).
        if matches!(role, A::Memory) && !matches!(op.code, 0x3f | 0x40 | 0xfc08 | 0xfc0a | 0xfc0b) {
            out.pop();
        }
    }
    // Verify the witness satisfies the descriptor's own operand shape.
    let p = full();
    let (decoded, _) = decode(p, &out, 0, State::default(), true)
        .unwrap_or_else(|e| panic!("witness failed for {op:?}: {out:02x?}: {e:?}"));
    assert_eq!(decoded.code, op.code, "witness code mismatch for {op:?}");
    assert_eq!(
        decoded.bytes,
        out.as_slice(),
        "trailing witness bytes for {op:?}"
    );
    assert!(decoded.available, "witness unavailable for {op:?}");
    for operand in decoded.operands() {
        assert!(!matches!(operand, Operand::None));
    }
    out
}

fn expected_forms() -> BTreeMap<(u32, u32), (Vec<u8>, &'static str)> {
    let mut mvp_codes = std::collections::BTreeSet::new();
    let mut mvp_count = 0usize;
    for op in operators(MVP).unwrap() {
        if op.available {
            mvp_codes.insert(op.code);
            mvp_count += 1;
        }
    }
    assert_eq!(mvp_count, 172);
    let mut out = BTreeMap::new();
    for op in operators(full()).unwrap() {
        let mode = if mvp_codes.contains(&op.code) { 1 } else { 2 };
        out.insert((mode, op.code), (witness_bytes(op), op.mnemonic));
    }
    assert_eq!(out.len(), 566);
    out
}

#[test]
fn locked_forms_keep_their_meaning() {
    let lock = parse_lock(LOCK);
    assert!(
        lock.len() >= 566,
        "expected >= 566 locked forms, got {}",
        lock.len()
    );
    let mut mvp_count = 0usize;
    for (&(mode, form), (bytes, mnemonic)) in &lock {
        let profile = if mode == 1 { MVP } else { full() };
        let (inst, _) = decode(profile, bytes, 0, State::default(), true)
            .unwrap_or_else(|e| panic!("mode {mode} form {form:04x} failed to decode: {e:?}"));
        assert_eq!(
            (inst.code, inst.mnemonic, inst.bytes, inst.available),
            (form, *mnemonic, bytes.as_slice(), true),
            "mode {mode} form {form:04x} changed; form IDs are append-only"
        );
        if mode == 1 {
            mvp_count += 1;
            let (in_full, _) = decode(full(), bytes, 0, State::default(), true).unwrap();
            assert_eq!(
                (
                    in_full.code,
                    in_full.mnemonic,
                    in_full.bytes,
                    in_full.available
                ),
                (form, *mnemonic, bytes.as_slice(), true)
            );
        }
    }
    assert_eq!(mvp_count, 172);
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
