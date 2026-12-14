//! The reviewed x86 decoder difference ledger, DIFFERENCES.psv.
//!
//! Each row names one category of remaining difference from Intel XED,
//! iced or LLVM, its per-mode count, a reason and a reference. The
//! external clients (check_xed_operands, check_decoder and check_llvm_x86)
//! count their categories and fail unless the counts equal this file.
//! This test needs no external data. It checks the structure of every row
//! and that each example still decodes to the recorded Varcha listing or
//! error, so a decoder change that alters a documented behavior fails here.
#![cfg(feature = "format")]
use std::collections::BTreeSet;
use varcha_core::{Error, Profile, State, Syntax};
use varcha_x86::*;

const SOURCES: [&str; 3] = ["xed-operands", "iced-decoder", "llvm-mc"];
const KINDS: [&str; 5] = [
    "convention",
    "implicit",
    "difference",
    "error-class",
    "out-of-scope",
];

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2) && !s.is_empty(), "{s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn profile(mode: u32, spec: &str) -> Profile {
    let mut p = DEFAULT;
    p.mode = mode;
    for token in spec.split_whitespace() {
        match token {
            "default" => {}
            "strict" => p.options |= STRICT_ENCODING,
            "+mpx" => p.extensions_hi |= MPX,
            "+force-reserved-nop" => p.extensions_hi |= FORCE_RESERVED_NOP,
            "+no-pause" => p.extensions_hi |= NO_PAUSE,
            "+no-wbnoinvd" => p.extensions_hi |= NO_WBNOINVD,
            "+no-lahf-sahf64" => p.extensions_hi |= NO_LAHF_SAHF64,
            "+knc" => p = KNIGHTS_CORNER,
            "-bmi1" => p.options &= !BMI1,
            "-lzcnt" => p.options &= !LZCNT,
            _ => panic!("unknown profile token {token}"),
        }
    }
    p
}

fn error(name: &str) -> Error {
    match name {
        "Invalid" => Error::Invalid,
        "Truncated" => Error::Truncated,
        "Unsupported" => Error::Unsupported,
        _ => panic!("unknown error {name}"),
    }
}

#[test]
fn ledger_rows_are_reviewed_and_reproducible() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(root.join("DIFFERENCES.psv")).unwrap();
    let mut lines = text.lines();
    assert_eq!(
        lines.next(),
        Some("id|source|kind|counts|mode|profile|bytes|varcha|reference|reason|evidence")
    );
    let mut ids = BTreeSet::new();
    let mut rows = 0;
    for line in lines {
        let f: Vec<_> = line.split('|').collect();
        assert_eq!(f.len(), 11, "{line}");
        let [
            id,
            source,
            kind,
            counts,
            mode,
            spec,
            bytes,
            varcha,
            reference,
            reason,
            evidence,
        ] = f[..]
        else {
            unreachable!()
        };
        assert!(ids.insert(id), "duplicate id {id}");
        assert!(
            id.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
            "{id}"
        );
        assert!(SOURCES.contains(&source), "{id}: source {source}");
        assert!(KINDS.contains(&kind), "{id}: kind {kind}");
        let counts: Vec<usize> = counts.split('/').map(|n| n.parse().unwrap()).collect();
        assert_eq!(counts.len(), 3, "{id}");
        assert!(counts.iter().sum::<usize>() > 0, "{id}: empty category");
        assert!(!reference.is_empty(), "{id}: missing reference listing");
        assert!(reason.len() > 40 && reason.ends_with('.'), "{id}: reason");
        let mut cited = 0;
        for link in evidence.split_whitespace() {
            if link.starts_with("https://") {
                cited += 1;
            } else {
                let path = link.split('#').next().unwrap();
                assert!(root.join(path).is_file(), "{id}: missing document {link}");
                cited += 1;
            }
        }
        assert!(cited > 0, "{id}: no evidence");
        let mode: u32 = mode.parse().unwrap();
        let mode_slot = [16, 32, 64].iter().position(|m| *m == mode).unwrap();
        assert!(counts[mode_slot] > 0, "{id}: example mode has no count");
        let p = profile(mode, spec);
        let input = hex(bytes);
        let result = decode(p, &input, 0x1000, State::default(), true);
        if let Some(name) = varcha.strip_prefix("error:") {
            assert_eq!(result.err(), Some(error(name)), "{id}");
        } else {
            let (i, _) = result.unwrap_or_else(|e| panic!("{id}: {e:?}"));
            assert_eq!(i.bytes, &input[..], "{id}: span");
            let mut listing = String::new();
            format(&i, Syntax::Intel, &mut listing).unwrap();
            assert_eq!(listing, varcha, "{id}");
        }
        rows += 1;
    }
    assert!(rows >= 28, "ledger shrank to {rows} rows");
}
