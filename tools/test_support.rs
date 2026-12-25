//! Shared helpers for backend integration tests (`FORMS.psv` locks and hex codecs).
#![allow(dead_code)]
use std::collections::BTreeMap;
use std::fmt::Debug;

/// Decode a hexadecimal string with no whitespace into bytes.
pub fn decode_hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length: {text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// Decode a hexadecimal string after skipping ASCII whitespace.
pub fn decode_hex_spaced(text: &str) -> Vec<u8> {
    let clean: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    decode_hex(&clean)
}

/// Decode a hexadecimal string, returning an empty vector for `"-"`.
pub fn decode_hex_or_dash(text: &str) -> Vec<u8> {
    if text == "-" {
        Vec::new()
    } else {
        decode_hex(text)
    }
}

/// Parse a `hex_form|hex_word|mnemonic` table with at least three columns.
pub fn parse_hex_word_rows(
    text: &'static str,
    header_prefix: &str,
) -> BTreeMap<u32, (u32, &'static str)> {
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default();
    assert!(first.starts_with(header_prefix), "{first}");
    let mut out = BTreeMap::new();
    for line in lines {
        let cols: Vec<&str> = line.split('|').collect();
        assert!(cols.len() >= 3, "{line}");
        let form = u32::from_str_radix(cols[0], 16).unwrap();
        let word = u32::from_str_radix(cols[1], 16).unwrap();
        assert!(
            out.insert(form, (word, cols[2])).is_none(),
            "duplicate {line}"
        );
    }
    out
}

/// Format bytes as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Parse a 4-column `u32|hex_form|hex_bytes|mnemonic` lock file.
pub fn parse_lock_u32(
    text: &'static str,
    header: &str,
) -> BTreeMap<(u32, u32), (Vec<u8>, &'static str)> {
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default();
    assert_eq!(first, header, "unexpected header: {first}");
    let mut out = BTreeMap::new();
    for line in lines {
        let cols: Vec<&str> = line.split('|').collect();
        assert_eq!(cols.len(), 4, "bad row: {line}");
        let scope: u32 = cols[0].parse().unwrap();
        let form = u32::from_str_radix(cols[1], 16).unwrap();
        let bytes = decode_hex(cols[2]);
        assert!(
            out.insert((scope, form), (bytes, cols[3])).is_none(),
            "duplicate lock row: {line}"
        );
    }
    out
}

/// Parse a 4-column `scope|hex_form|hex_bytes|mnemonic` lock file with string scope keys.
pub fn parse_lock_str(
    text: &'static str,
    header: &str,
) -> BTreeMap<(&'static str, u32), (Vec<u8>, &'static str)> {
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default();
    assert_eq!(first, header, "unexpected header: {first}");
    let mut out = BTreeMap::new();
    for line in lines {
        let cols: Vec<&str> = line.split('|').collect();
        assert_eq!(cols.len(), 4, "bad row: {line}");
        let form = u32::from_str_radix(cols[1], 16).unwrap();
        let bytes = decode_hex(cols[2]);
        assert!(
            out.insert((cols[0], form), (bytes, cols[3])).is_none(),
            "duplicate lock row: {line}"
        );
    }
    out
}

/// Assert every key in `expected` is locked, or append missing lines when `VARCHA_LOCK_APPEND` is set.
pub fn check_or_append_lock<K: Ord + Debug>(
    lock: &BTreeMap<K, (Vec<u8>, &'static str)>,
    expected: &BTreeMap<K, (Vec<u8>, &'static str)>,
    path: &str,
    label: &str,
    mut format_row: impl FnMut(&K, &[u8], &str) -> String,
) {
    let missing: Vec<_> = expected
        .iter()
        .filter(|(k, _)| !lock.contains_key(*k))
        .collect();
    if missing.is_empty() {
        return;
    }
    if std::env::var_os("VARCHA_LOCK_APPEND").is_some() {
        let mut text = std::fs::read_to_string(path).unwrap();
        for (key, (bytes, mnemonic)) in missing {
            text.push_str(&format_row(key, bytes, mnemonic));
            text.push('\n');
        }
        std::fs::write(path, text).unwrap();
        return;
    }
    let (first, _) = missing[0];
    panic!(
        "{} {label} forms are not locked, the first is {first:?}; set VARCHA_LOCK_APPEND",
        missing.len()
    );
}

/// Parse a 4-column `u32|hex_form|label|mnemonic` lock file.
pub fn parse_lock_u32_label(
    text: &'static str,
    header: &str,
) -> BTreeMap<(u32, u32), (&'static str, &'static str)> {
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default();
    assert_eq!(first, header, "unexpected header: {first}");
    let mut out = BTreeMap::new();
    for line in lines {
        let cols: Vec<&str> = line.split('|').collect();
        assert_eq!(cols.len(), 4, "bad row: {line}");
        let scope: u32 = cols[0].parse().unwrap();
        let form = u32::from_str_radix(cols[1], 16).unwrap();
        assert!(
            out.insert((scope, form), (cols[2], cols[3])).is_none(),
            "duplicate lock row: {line}"
        );
    }
    out
}

/// Append `missing` formatted PSV lines when `VARCHA_LOCK_APPEND` is set, else panic.
pub fn append_or_panic_lines(path: &str, header: &str, missing: &[String], label: &str) {
    if missing.is_empty() {
        return;
    }
    if std::env::var_os("VARCHA_LOCK_APPEND").is_some() {
        let mut text = if std::path::Path::new(path).exists() {
            std::fs::read_to_string(path).unwrap()
        } else {
            format!("{header}\n")
        };
        for line in missing {
            text.push_str(line);
            text.push('\n');
        }
        std::fs::write(path, text).unwrap();
        return;
    }
    panic!(
        "{} {label} forms are not locked (first: {}); set VARCHA_LOCK_APPEND",
        missing.len(),
        missing[0]
    );
}
