//! A64 encoding-index field inventory with an independent LLVM MC oracle.
#![cfg(all(feature = "encode", feature = "format"))]
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write;
use std::process::{Command, Stdio};
use varcha_arm::*;
use varcha_core::{
    Error, State,
    printing::{Options, Printer},
};

const FULL: varcha_core::Profile = A64.with_options(LSE | LSE128 | LOR | LRCPC | LRCPC2);

// Enumerate fixed bits from the A64 load/store encoding diagrams without
// consulting the implementation's Form, operation names or size selectors.
fn inventory() -> Vec<(u32, u64)> {
    let mut cases = Vec::new();
    for (rs, rt, rt2, rn, off) in [
        (2u32, 4u32, 5u32, 6u32, 0u32),
        (18, 16, 30, 31, 255),
        (0, 30, 31, 20, 256),
        (30, 0, 9, 0, 511),
    ] {
        let regs = rn << 5 | rt;
        for sz in 0u32..4 {
            let base = sz << 30 | regs;
            for order in [0, 0x8000] {
                cases.push((base | 0x0800_7c00 | rs << 16 | order, 0));
                cases.push((base | 0x085f_7c00 | order, 0));
                if sz >= 2 {
                    cases.push((base | 0x0820_0000 | rs << 16 | rt2 << 10 | order, 0));
                    cases.push((base | 0x087f_0000 | rt2 << 10 | order, 0));
                }
            }
            cases.push((base | 0x089f_fc00, 0));
            cases.push((base | 0x08df_fc00, 0));
            cases.push((base | 0x089f_7c00, LOR));
            cases.push((base | 0x08df_7c00, LOR));
            cases.push((base | 0x38bf_c000, LRCPC));
            for opcode in 0..[4, 4, 3, 2][sz as usize] {
                cases.push((base | 0x1900_0000 | opcode << 22 | off << 12, LRCPC2));
            }
            for cas in [0, 0x0040_0000, 0x8000, 0x0040_8000] {
                let w = base | 0x08a0_7c00 | rs << 16 | cas;
                cases.push((w, LSE));
                if sz < 2 {
                    cases.push((w ^ 0x0080_0000, LSE));
                }
            }
            for order in 0..4 {
                for op in 0..9 {
                    cases.push((base | 0x3820_0000 | order << 22 | rs << 16 | op << 12, LSE));
                }
            }
        }
        for order in 0..4 {
            for op in [1, 3, 8] {
                cases.push((
                    0x1920_0000 | order << 22 | rs << 16 | op << 12 | regs,
                    LSE128,
                ));
            }
        }
    }
    // Discard the result in every scalar LSE variant. These 160 inputs
    // include the 64 preferred ST aliases, which hide operand 1.
    for sz in 0u32..4 {
        for order in 0..4 {
            for op in 0..9 {
                cases.push((sz << 30 | 0x3823_03ff | order << 22 | op << 12, LSE));
            }
        }
        for cas in [0, 0x0040_0000, 0x8000, 0x0040_8000] {
            cases.push((sz << 30 | 0x08bf_7fe5 | cas, LSE));
        }
    }
    cases
}

fn text(i: &varcha_core::Instruction<'_>, no_aliases: bool) -> String {
    let mut s = String::new();
    let options = Options {
        no_aliases,
        ..Options::default()
    };
    render(i, &mut Printer::new(&mut s, options, None, None)).unwrap();
    s
}

#[test]
fn all_atomic_forms() {
    let mut forms = BTreeMap::<_, BTreeSet<_>>::new();
    let mut words = BTreeSet::new();
    let mut aliases = 0;
    let mut names = BTreeSet::new();
    for (word, option) in inventory() {
        assert!(words.insert(word));
        let b = word.to_le_bytes();
        let p = A64.with_options(option);
        let (i, state) = decode(p, &b, 0x2000, State::default(), true)
            .unwrap_or_else(|e| panic!("{word:08x} {e:?}"));
        assert_eq!(state, State::default());
        let meta = atomic::info(&i).unwrap();
        assert_eq!(meta.options, option);
        assert!(i.available && !meta.constrained, "{word:08x}");
        forms.entry(option).or_default().insert(i.code);
        names.insert(i.mnemonic);
        if text(&i, false) != text(&i, true) {
            aliases += 1;
        }
        let mut out = [0; 4];
        assert_eq!(encode(&i, 0x3000, &mut []), Err(Error::Capacity(4)));
        assert_eq!(encode(&i, 0x3000, &mut out), Ok(4));
        assert_eq!(out, b);
        #[cfg(feature = "asm")]
        {
            let f = atomic::form(&i).unwrap();
            let built = atomic::assemble(p, 0, f, i.operands()).unwrap();
            assert!(built.bytes.is_empty());
            assert_eq!(built.advance, 4);
            assert_eq!(i.operands, built.operands);
            assert_eq!(i.effects, built.effects);
            assert_eq!(atomic::info(&built), Some(meta));
            let printed = text(&i, false);
            if printed != text(&i, true) {
                let name = printed.split_whitespace().next().unwrap();
                let [source, _, mem] = i.operands() else {
                    panic!("{printed}")
                };
                assert_eq!(
                    select(p, 0, name, &[*source, *mem], None),
                    Ok(built),
                    "{printed}"
                );
            }
            assert_eq!(encode(&built, 0, &mut out), Ok(4));
            assert_eq!(out, b);
        }
        if option != 0 {
            let (mut disabled, _) = decode(A64, &b, 0, State::default(), true).unwrap();
            assert_eq!(disabled.bytes, b);
            assert_eq!(atomic::info(&disabled), Some(meta));
            assert!(!disabled.available);
            assert_eq!(text(&i, false), text(&disabled, false));
            disabled.available = true;
            out = [0xcc; 4];
            assert_eq!(encode(&disabled, 0, &mut out), Err(Error::Profile));
            assert_eq!(out, [0xcc; 4]);
        }
    }
    assert_eq!(words.len(), 1108);
    assert_eq!(aliases, 64);
    for (option, count) in [
        (0, 32),
        (LOR, 8),
        (LRCPC, 4),
        (LRCPC2, 13),
        (LSE, 168),
        (LSE128, 12),
    ] {
        assert_eq!(forms[&option].len(), count);
    }
    assert_eq!(names.len(), 176);
}

fn run_llvm(input: String, mode: &str) -> std::process::Output {
    let mut child = Command::new("llvm-mc")
        .args([
            "-triple=aarch64",
            "-mattr=+lse,+lor,+rcpc,+rcpc-immo,+lse128",
            mode,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    output
}

fn llvm(input: String, mode: &str) -> String {
    let output = run_llvm(input, mode);
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(1600)])
    );
    String::from_utf8(output.stdout).unwrap()
}

fn compare(words: impl Iterator<Item = u32>, expected_counts: (usize, usize)) {
    let mut binary = String::new();
    let mut assembly = String::new();
    let mut texts = Vec::new();
    let mut encodings = Vec::new();
    for word in words {
        let b = word.to_le_bytes();
        let (i, _) = decode(FULL, &b, 0, State::default(), true).unwrap();
        let bytes = b.map(|x| format!("0x{x:02x}"));
        writeln!(binary, "{}", bytes.join(" ")).unwrap();
        let preferred = text(&i, false);
        let canonical = text(&i, true);
        writeln!(assembly, "{preferred}").unwrap();
        encodings.push(bytes.join(","));
        if preferred != canonical {
            writeln!(assembly, "{canonical}").unwrap();
            encodings.push(bytes.join(","));
        }
        texts.push(preferred);
    }
    let listing = llvm(binary, "-disassemble");
    let mut lines = listing
        .lines()
        .map(|s| s.split_once("//").map_or(s, |(left, _)| left).trim())
        .filter(|s| !s.is_empty() && !s.starts_with('.'));
    for expected in &texts {
        let line = lines.next().unwrap();
        assert!(
            line.split_whitespace().eq(expected.split_whitespace()),
            "LLVM {line}, Varcha {expected}"
        );
    }
    assert!(lines.next().is_none());
    let listing = llvm(assembly, "-show-encoding");
    let mut bytes = listing
        .lines()
        .filter_map(|line| line.split_once("encoding: ["))
        .map(|(_, tail)| tail.split_once(']').unwrap().0);
    for expected in &encodings {
        assert_eq!(bytes.next(), Some(expected.as_str()));
    }
    assert!(bytes.next().is_none());
    assert_eq!((texts.len(), encodings.len()), expected_counts);
    println!(
        "LLVM matched {} disassemblies and {} assemblies",
        texts.len(),
        encodings.len()
    );
}

#[test]
#[ignore = "Requires LLVM MC with AArch64 LSE128, LOR and RCpc support"]
fn llvm_atomics() {
    compare(inventory().into_iter().map(|(w, _)| w), (1108, 1172));
}

fn offsets() -> Vec<u32> {
    let mut cases = Vec::new();
    for size in 0u32..4 {
        for opcode in 0..[4, 4, 3, 2][size as usize] {
            for displacement in -256i64..=255 {
                let word =
                    size << 30 | 0x1900_02ad | opcode << 22 | (displacement as u32 & 511) << 12;
                let b = word.to_le_bytes();
                let (i, _) = decode(FULL, &b, 0, State::default(), true).unwrap();
                assert!(i.available);
                let varcha_core::Operand::Mem(mem) = i.operands[1] else {
                    panic!()
                };
                assert_eq!(
                    (mem.base, mem.width, mem.displacement),
                    (32 + 21, 8 << size, displacement)
                );
                let mut out = [0; 4];
                assert_eq!(encode(&i, 0, &mut out), Ok(4));
                assert_eq!(out, b);
                cases.push(word);
            }
        }
    }
    cases
}

fn invalid_words() -> Vec<u32> {
    let mut words = Vec::new();
    for order in [0u32, 0x0040_0000, 0x8000, 0x0040_8000] {
        for size in 0..4 {
            let cas = 0x08a4_0106 | size << 30 | order;
            // Reserved Rt2 selectors in CAS and CASP.
            for rt2 in 0..31 {
                words.push(cas | rt2 << 10);
                if size < 2 {
                    words.push((cas ^ 0x0080_0000) | rt2 << 10);
                }
            }
            if size < 2 {
                // Every odd CASP pair start in either field.
                for odd in (1..32).step_by(2) {
                    words.push(0x0820_7d06 | size << 30 | order | odd << 16);
                    words.push(0x0824_7d00 | size << 30 | order | odd);
                }
            }
        }
    }
    // Neither LSE128 register can be XZR.
    for order in 0..4 {
        for selector in [1, 3, 8] {
            words.push(0x193f_0106 | order << 22 | selector << 12);
            words.push(0x1924_011f | order << 22 | selector << 12);
        }
    }
    // All unallocated integer size/opc combinations in unscaled transfers.
    for base in [0x99c0_02ad, 0xd980_02ad, 0xd9c0_02ad] {
        for off in 0..512 {
            words.push(base | off << 12);
        }
    }
    words
}

#[test]
fn complete_unscaled_offsets_and_negative_fields() {
    assert_eq!(offsets().len(), 6656);
    let words = invalid_words();
    assert_eq!(words.len(), 2560);
    assert_eq!(words.iter().collect::<BTreeSet<_>>().len(), words.len());
    for word in words {
        assert!(
            decode(FULL, &word.to_le_bytes(), 0, State::default(), true).is_err(),
            "{word:08x}"
        );
    }
}

#[test]
#[ignore = "Requires LLVM MC with AArch64 LSE128 and RCpc support"]
fn llvm_atomic_boundaries() {
    compare(offsets().into_iter(), (6656, 6656));
    let mut input = String::new();
    for word in invalid_words() {
        let [a, b, c, d] = word.to_le_bytes();
        writeln!(input, "{a} {b} {c} {d}").unwrap();
    }
    let output = run_llvm(input, "-disassemble");
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .all(|l| l.trim().is_empty() || l.trim().starts_with('.'))
    );
    let errors = String::from_utf8(output.stderr).unwrap();
    let mut warnings = errors.lines().filter(|l| l.starts_with("<stdin>:"));
    for n in 1..=2560 {
        let line = warnings.next().unwrap();
        assert!(
            line.starts_with(&format!("<stdin>:{n}:"))
                && line.contains("invalid instruction encoding"),
            "{line}"
        );
    }
    assert!(warnings.next().is_none());
    println!("LLVM rejected all 2560 invalid encodings");
}
