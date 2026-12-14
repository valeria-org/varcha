//! A64 scalar memory forms. Sweep fixed selectors with independent
//! LLVM acceptance and reassembly checks. No inspected bytes are run.
#![cfg(all(feature = "asm", feature = "format"))]
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Write as _;
use std::process::{Command, Stdio};
use varcha_arm::{load::Op, *};
use varcha_core::{Error, Instruction, State};

#[path = "load_inventory/lsui.rs"]
mod lsui_checks;
#[path = "load_inventory/selection.rs"]
mod selection;

fn inventory() -> Vec<(u32, Option<String>)> {
    let mut cases = Vec::new();
    let mut forms = BTreeSet::new();
    let mut add = |word: u32| {
        let bytes = word.to_le_bytes();
        let text = match decode(A64, &bytes, 0, State::default(), true) {
            Ok((i, _)) => {
                let op = Op::of(&i).unwrap();
                forms.insert(op.code());
                let rebuilt = op.assemble(A64, 0, i.operands()).unwrap();
                assert_eq!(
                    i,
                    Instruction {
                        bytes: &bytes,
                        ..rebuilt
                    }
                );
                let mut out = [0; 4];
                assert_eq!(encode(&rebuilt, 0, &mut out), Ok(4));
                assert_eq!(out, bytes);
                let mut text = String::new();
                format(&i, Default::default(), &mut text).unwrap();
                Some(text)
            }
            Err(Error::Invalid) => None,
            result => panic!("{word:08x} {result:?}"),
        };
        cases.push((word, text));
    };
    for (t, n, m) in [(0, 1, 2), (4, 31, 0), (8, 9, 31), (21, 25, 15)] {
        let low = t | n << 5;
        for size in 0..4 {
            add(0x1800_0000 | size << 30 | m << 10 | low);
            for opc in 0..4 {
                let data = size << 30 | opc << 22 | low;
                add(0x3900_0000 | data | m << 16);
                for mode in 0..4 {
                    add(0x3800_0000 | data | m << 16 | mode << 10);
                }
                for ext in 0..16 {
                    add(0x3820_0800 | data | m << 16 | ext << 12);
                }
            }
        }
        // Exclude non-base STGP and unprivileged pairs.
        for opc in 0..3 {
            for mode in 0..4 {
                for load in 0..2 {
                    if opc == 1 && mode != 0 && load == 0 {
                        continue;
                    }
                    add(0x2800_0000
                        | opc << 30
                        | mode << 23
                        | load << 22
                        | 5 << 15
                        | m << 10
                        | low);
                }
            }
        }
    }
    assert_eq!(forms.len(), 202);
    assert_eq!(cases.iter().filter(|(_, s)| s.is_some()).count(), 808);
    assert_eq!(cases.len(), 1444);
    cases
}

#[test]
fn all_form_ids() {
    inventory();
}

fn llvm(input: String, disassemble: bool) -> std::process::Output {
    llvm_features(input, disassemble, "")
}

fn llvm_features(input: String, disassemble: bool, features: &str) -> std::process::Output {
    let mut cmd = Command::new("llvm-mc");
    if !features.is_empty() {
        cmd.arg(format!("-mattr={features}"));
    }
    cmd.args(["-triple=aarch64", "-show-encoding"]);
    if disassemble {
        cmd.arg("-disassemble");
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let thread = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let output = child.wait_with_output().unwrap();
    thread.join().unwrap().unwrap();
    output
}

fn encodings(out: &[u8]) -> Vec<u32> {
    std::str::from_utf8(out)
        .unwrap()
        .lines()
        .filter_map(|line| {
            let (_, raw) = line.split_once("encoding: [")?;
            let mut bytes = raw
                .split_once(']')
                .unwrap()
                .0
                .split(',')
                .map(|s| u8::from_str_radix(s.trim().trim_start_matches("0x"), 16).unwrap());
            Some(u32::from_le_bytes(core::array::from_fn(|_| {
                bytes.next().unwrap()
            })))
        })
        .collect()
}

#[test]
#[ignore = "Requires llvm-mc with AArch64"]
fn llvm_load_decisions_and_reassembly() {
    let mut input = String::new();
    let mut source = String::new();
    let mut expected = Vec::new();
    let mut rejected = BTreeSet::new();
    for (idx, (word, text)) in inventory().into_iter().enumerate() {
        let [a, b, c, d] = word.to_le_bytes();
        writeln!(input, "[{a:#04x} {b:#04x} {c:#04x} {d:#04x}]").unwrap();
        if let Some(text) = text {
            writeln!(source, "{text}").unwrap();
            expected.push(word);
        } else {
            rejected.insert(idx + 1);
        }
    }
    let out = llvm(input, true);
    let warnings = String::from_utf8(out.stderr).unwrap();
    assert!(matches!(out.status.code(), Some(0 | 1)) && !warnings.contains("error:"));
    let invalid: BTreeSet<usize> = warnings
        .lines()
        .filter(|s| s.contains("warning: invalid instruction encoding"))
        .map(|s| s.split(':').nth(1).unwrap().parse().unwrap())
        .collect();
    assert_eq!(invalid, rejected);
    assert_eq!(encodings(&out.stdout), expected);
    let out = llvm(source, false);
    assert!(
        out.status.success() && out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr[..out.stderr.len().min(1200)])
    );
    assert_eq!(encodings(&out.stdout), expected);
}

#[test]
#[ignore = "Requires llvm-mc for A64 RPRFM"]
fn llvm_rprfm() {
    let p = A64.with_extensions(ext::RPRFM);
    let mut input = String::new();
    let mut source = String::new();
    let mut words = Vec::new();
    for option in [2, 3, 6, 7] {
        for s in 0..2 {
            for rm in 0..32 {
                for rn in 0..32 {
                    for rt in 24..32 {
                        let w: u32 = 0xf8a0_0800 | rm << 16 | option << 13 | s << 12 | rn << 5 | rt;
                        let raw = w.to_le_bytes();
                        let (i, _) = decode(p, &raw, 0, State::default(), true).unwrap();
                        let f = Op::of(&i).unwrap();
                        assert_eq!(f, Op::RPRFM);
                        let built = f.assemble(p, 0, i.operands()).unwrap();
                        let mut out = [0; 4];
                        encode(&built, 0, &mut out).unwrap();
                        assert_eq!(out, raw);
                        let [a, b, c, d] = raw;
                        writeln!(input, "[{a:#04x} {b:#04x} {c:#04x} {d:#04x}]").unwrap();
                        format(&i, Default::default(), &mut source).unwrap();
                        source.push('\n');
                        words.push(w);
                    }
                }
            }
        }
    }
    assert_eq!(words.len(), 65536);
    let listing = llvm(input, true);
    assert!(listing.status.success() && listing.stderr.is_empty());
    assert_eq!(encodings(&listing.stdout), words);
    let listing = String::from_utf8(listing.stdout).unwrap();
    let mut lines = listing.lines().filter_map(|s| s.split_once("encoding: ["));
    for expected in source.lines() {
        let line = lines.next().unwrap().0.trim_end().trim_end_matches("//");
        assert!(
            line.split_whitespace().eq(expected.split_whitespace()),
            "{expected} vs {line}"
        );
    }
    let built = llvm(source, false);
    assert!(
        built.status.success() && built.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&built.stderr[..built.stderr.len().min(500)])
    );
    assert_eq!(encodings(&built.stdout), words);
}

#[test]
#[ignore = "Requires llvm-mc for A64 FEAT_LRCPC3"]
fn llvm_rcpc3() {
    let p = A64.with_extensions(ext::LRCPC3);
    let mut input = String::new();
    let mut source = String::new();
    let mut words = Vec::new();
    let mut valid = Vec::new();
    let mut spellings = Vec::new();
    let mut ids = BTreeSet::new();
    let mut add = |word: u32| {
        let raw = word.to_le_bytes();
        let i = decode(p, &raw, 0, State::default(), true).unwrap().0;
        let f = ordered::Form::of(&i).unwrap();
        ids.insert(i.code);
        let [a, b, c, d] = raw;
        writeln!(input, "[{a:#04x} {b:#04x} {c:#04x} {d:#04x}]").unwrap();
        words.push(word);
        let mut text = String::new();
        format(&i, Default::default(), &mut text).unwrap();
        let made = f.assemble(p, 0, i.operands());
        if i.available {
            let mut out = [0; 4];
            encode(&made.unwrap(), 0x8000, &mut out).unwrap();
            assert_eq!(out, raw);
            writeln!(source, "{text}").unwrap();
            valid.push(word);
        } else {
            assert_eq!(made, Err(Error::Operand));
        }
        spellings.push(text);
    };
    for dir in [0, 1 << 22] {
        for size in [0, 1 << 30] {
            for t in 0..32 {
                for n in 0..32 {
                    let fields = dir | size | n << 5 | t;
                    add(0x9980_0800 | fields);
                    add(0x0d01_8400 | fields);
                    if matches!(n, 7 | 31) {
                        for t2 in 0..32 {
                            add(0x9900_0800 | fields | t2 << 16);
                            add(0x9900_1800 | fields | t2 << 16);
                        }
                    }
                }
            }
        }
        for size in [0, 1 << 30, 2 << 30, 3 << 30, 1 << 23] {
            for fields in [0, 31 << 5 | 31, 9 << 5 | 7] {
                for off in 0..512 {
                    add(0x1d00_0800 | dir | size | fields | off << 12);
                }
            }
        }
    }
    assert_eq!(ids.len(), 24);
    assert_eq!(words.len(), 39936);
    let listing = llvm_features(input, true, "+rcpc3");
    assert!(listing.status.success() && listing.stderr.is_empty());
    assert_eq!(encodings(&listing.stdout), words);
    let listing = String::from_utf8(listing.stdout).unwrap();
    let mut lines = listing.lines().filter_map(|s| s.split_once("encoding: ["));
    for expected in &spellings {
        let line = lines.next().unwrap().0.trim_end().trim_end_matches("//");
        let collapse = |text: &str| text.split_whitespace().collect::<String>();
        assert_eq!(collapse(line), collapse(expected));
    }
    let built = llvm_features(source, false, "+rcpc3");
    assert!(
        built.status.success() && built.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&built.stderr[..built.stderr.len().min(600)])
    );
    assert_eq!(encodings(&built.stdout), valid);
    println!(
        "{} supported, {} constrained overlaps",
        valid.len(),
        words.len() - valid.len()
    );
}

#[test]
#[ignore = "Requires llvm-mc for A64 LS64 and GCS"]
fn llvm_ls64_and_gcs() {
    let p = A64.with_extensions(ext::LS64_ACCDATA | ext::GCS);
    let mut input = String::new();
    let mut source = String::new();
    let mut valid = Vec::new();
    let mut invalid = BTreeSet::new();
    let mut count = 0;
    for fixed in [
        0xf83f_d000u32,
        0xf83f_9000,
        0xf820_a000,
        0xf820_b000,
        0xd91f_0c00,
        0xd91f_1c00,
    ] {
        let status = matches!(fixed, 0xf820_a000 | 0xf820_b000);
        for fields in 0..if status { 32768 } else { 1024 } {
            let word = fixed | (fields & 1023) | ((fields >> 10) << 16);
            let raw = word.to_le_bytes();
            let [a, b, c, d] = raw;
            writeln!(input, "[{a:#04x} {b:#04x} {c:#04x} {d:#04x}]").unwrap();
            count += 1;
            let parsed = decode(p, &raw, 0, State::default(), true);
            if fixed >> 24 == 0xf8 && (fields & 1 != 0 || fields & 31 >= 24) {
                assert_eq!(parsed, Err(Error::Invalid));
                invalid.insert(count);
                continue;
            }
            let i = parsed.unwrap().0;
            assert!(i.available);
            let form = Op::of(&i).unwrap();
            assert_eq!(form.code(), fixed);
            let made = form.assemble(p, 4, i.operands()).unwrap();
            let mut out = [0; 4];
            encode(&made, 0x1000, &mut out).unwrap();
            assert_eq!(out, raw);
            format(&i, Default::default(), &mut source).unwrap();
            source.push('\n');
            valid.push(word);
        }
    }
    assert_eq!(valid.len(), 27392);
    assert_eq!(invalid.len(), 42240);
    let list = llvm_features(input, true, "+ls64,+gcs");
    let diag = String::from_utf8(list.stderr).unwrap();
    assert!(!diag.contains("error:"));
    let rejected: BTreeSet<usize> = diag
        .lines()
        .filter(|s| s.contains("warning: invalid instruction encoding"))
        .map(|s| s.split(':').nth(1).unwrap().parse().unwrap())
        .collect();
    assert_eq!(rejected.len(), invalid.len());
    assert_eq!(rejected, invalid);
    assert_eq!(encodings(&list.stdout), valid);
    let listing = String::from_utf8(list.stdout).unwrap();
    let mut lines = listing.lines().filter_map(|s| s.split_once("encoding: ["));
    for expected in source.lines() {
        let text = lines.next().unwrap().0.trim_end().trim_end_matches("//");
        assert!(
            text.split_whitespace().eq(expected.split_whitespace()),
            "{expected} vs {text}"
        );
    }
    let built = llvm_features(source, false, "+ls64,+gcs");
    assert!(
        built.status.success() && built.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&built.stderr[..built.stderr.len().min(500)])
    );
    assert_eq!(encodings(&built.stdout), valid);
}
