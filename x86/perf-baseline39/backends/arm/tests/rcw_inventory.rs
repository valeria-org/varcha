//! Optional independent LLVM listing and llvm-mc comparisons. The test only
//! assembles and disassembles, and never executes the inspected instructions.
#![cfg(all(feature = "asm", feature = "format"))]
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write as _;
use std::process::{Command, Stdio};
use varcha_arm::{rcw::Form, *};
use varcha_core::{Error, Profile, State};

const P: Profile = A64.with_extensions(ext::THE | ext::D128);

fn parse_word(s: &str) -> u32 {
    let (_, values) = s.split_once("encoding: [").unwrap();
    let bytes: Vec<_> = values
        .split_once(']')
        .unwrap()
        .0
        .split(',')
        .map(|s| u8::from_str_radix(s.trim().strip_prefix("0x").unwrap(), 16).unwrap())
        .collect();
    u32::from_le_bytes(bytes.try_into().unwrap())
}

fn normalize(asm: &str) -> String {
    asm.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn check(word: u32, text: &str) -> (u32, bool, String) {
    let b = word.to_le_bytes();
    let i = decode(P, &b, 0, State::default(), true)
        .unwrap_or_else(|e| panic!("{word:08x} {text} {e:?}"))
        .0;
    let meta = rcw::info(&i).unwrap();
    let mut shown = String::new();
    format(&i, Default::default(), &mut shown).unwrap();
    assert_eq!(shown, text, "{word:08x}");
    let count = if i.operands[4] == varcha_core::Operand::None {
        3
    } else {
        5
    };
    let form = Form::of(&i).unwrap();
    let rebuilt = rcw::assemble(P, 0, form, &i.operands[..count]);
    let mut out = [0; 4];
    if meta.constrained {
        assert!(!i.available);
        assert_eq!(encode(&i, 4, &mut out), Err(Error::Operand));
        assert_eq!(rebuilt, Err(Error::Operand));
    } else {
        assert!(i.available);
        assert_eq!(encode(&rebuilt.unwrap(), 4, &mut out), Ok(4));
        assert_eq!(out, b);
        assert_eq!(encode(&i, 8, &mut out), Ok(4));
        assert_eq!(out, b);
    }
    (i.code, meta.constrained, shown)
}

#[test]
#[ignore = "VARCHA_LLVM_AARCH64 with Armv8.9-A THE listings"]
fn llvm_arm_files_rcw() {
    let root = std::path::PathBuf::from(std::env::var_os("VARCHA_LLVM_AARCH64").unwrap());
    let file = std::fs::read_to_string(root.join("armv8.9a-the.s")).unwrap();
    let mut words = BTreeSet::new();
    let mut counts = BTreeMap::new();
    let mut lines = file.lines();
    // The pinned file puts CHECK and encoding on one line. An alternate
    // checkout puts identical expectations in two adjacent CHECK lines.
    while let Some(line) = lines.next() {
        let (asm, encoding) = if let Some((_, rest)) = line.split_once("// CHECK:") {
            if !rest.trim_start().starts_with("rcw") {
                continue;
            }
            rest.split_once("//").unwrap()
        } else if let Some((_, asm)) = line.split_once("// CHECK-INST:") {
            if !asm.trim_start().starts_with("rcw") {
                continue;
            }
            (asm, lines.next().unwrap())
        } else {
            continue;
        };
        let word = parse_word(encoding);
        assert!(words.insert(word));
        let (code, constrained, _) = check(word, &normalize(asm));
        assert!(!constrained);
        *counts.entry(code).or_insert(0) += 1;
    }
    assert_eq!(words.len(), 128);
    assert_eq!(counts.len(), 64);
    assert!(counts.values().all(|&count| count == 2));
}

fn llvm(input: String, words: Option<&[u32]>, features: &str) -> Vec<(u32, String)> {
    let mut cmd = Command::new("llvm-mc");
    cmd.args([
        "--triple=aarch64",
        "--show-encoding",
        &format!("-mattr={features}"),
    ]);
    if words.is_some() {
        cmd.arg("--disassemble");
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    let messages = String::from_utf8_lossy(&output.stderr);
    let valid = if words.is_some() {
        matches!(output.status.code(), Some(0 | 1))
            && !messages.contains("error:")
            && !messages.contains("not a recognized feature")
    } else {
        output.status.success() && messages.is_empty()
    };
    assert!(valid, "{}", messages.chars().take(400).collect::<String>());
    let rows: Vec<_> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| {
            let (text, _) = line.split_once("// encoding: [")?;
            Some((parse_word(line), normalize(text)))
        })
        .collect();
    if let Some(words) = words {
        // Account for every input line, including an explicit diagnostic for
        // each reserved encoding. Missing or extra output is a test failure.
        let mut rejected = BTreeSet::new();
        for line in messages.lines().filter(|s| s.contains("warning:")) {
            let n: usize = line
                .strip_prefix("<stdin>:")
                .unwrap()
                .strip_suffix(":1: warning: invalid instruction encoding")
                .unwrap()
                .parse()
                .unwrap();
            assert!((1..=words.len()).contains(&n) && rejected.insert(n));
        }
        let mut decoded = rows.iter();
        for (index, word) in words.iter().enumerate() {
            if !rejected.contains(&(index + 1)) {
                assert_eq!(decoded.next().map(|(w, _)| w), Some(word));
            }
        }
        assert!(decoded.next().is_none());
    }
    rows
}

fn source(words: &[u32]) -> String {
    let mut input = String::new();
    for word in words {
        let [a, b, c, d] = word.to_le_bytes();
        writeln!(input, "0x{a:02x} 0x{b:02x} 0x{c:02x} 0x{d:02x}").unwrap();
    }
    input
}

// Independent selectors from DDI0602. Include registers in both encoded
// orders, all odd CASP starts, constrained overlaps and reserved XZR uses.
fn selectors() -> impl Iterator<Item = u32> {
    [
        0x1920_0800,
        0x1920_0c00,
        0x3820_9000,
        0x3820_a000,
        0x3820_b000,
        0x1920_9000,
        0x1920_a000,
        0x1920_b000,
    ]
    .into_iter()
    .flat_map(|base| (0..8).map(move |bits| base | (bits & 4) << 28 | (bits & 3) << 22))
}

#[test]
#[ignore = "requires llvm-mc with AArch64 THE and D128"]
fn llvm_rcw_order_width_and_register_matrix() {
    let mut words = Vec::new();
    for code in selectors() {
        for high in 0..32 {
            for low in 0..32 {
                for base in [11, 31] {
                    words.push(code | high << 16 | base << 5 | low);
                }
            }
        }
    }
    assert_eq!(words.len(), 131072);
    let features = "+the,+d128";
    let mut disassembly: BTreeMap<_, _> = llvm(source(&words), Some(&words), features)
        .into_iter()
        .collect();
    let mut rejected = 0;
    let mut constrained = 0;
    let mut roundtrip = Vec::new();
    let mut input = String::new();
    for word in words {
        if let Some(text) = disassembly.remove(&word) {
            let (_, overlap, shown) = check(word, &text);
            constrained += usize::from(overlap);
            writeln!(input, "{shown}").unwrap();
            roundtrip.push(word);
        } else {
            assert_eq!(
                decode(P, &word.to_le_bytes(), 0, State::default(), true),
                Err(Error::Invalid),
                "{word:08x}"
            );
            rejected += 1;
        }
    }
    assert!(disassembly.is_empty());
    assert_eq!(
        (roundtrip.len(), constrained, rejected),
        (115760, 1488, 15312)
    );
    let assembled = llvm(input, None, features);
    assert_eq!(assembled.len(), roundtrip.len());
    for (word, (actual, text)) in roundtrip.into_iter().zip(assembled) {
        assert_eq!(word, actual, "{text}");
    }
}

#[test]
#[ignore = "requires llvm-mc with AArch64 THE and D128"]
fn llvm_rcw_feature_gates() {
    let words: Vec<_> = selectors().map(|code| code | 0x0002_03e4).collect();
    for (features, extensions, count) in [
        ("-the,-d128", 0, 0),
        ("-the,+d128", ext::D128, 0),
        ("+the,-d128", ext::THE, 32),
        ("+the,+d128", ext::THE | ext::D128, 64),
    ] {
        let accepted: BTreeMap<_, _> = llvm(source(&words), Some(&words), features)
            .into_iter()
            .collect();
        assert_eq!(accepted.len(), count);
        let p = A64.with_extensions(extensions);
        for &word in &words {
            let bytes = word.to_le_bytes();
            let i = decode(p, &bytes, 0, State::default(), true).unwrap().0;
            assert_eq!(
                i.available,
                accepted.contains_key(&word),
                "{features} {word:08x}"
            );
        }
    }
}
