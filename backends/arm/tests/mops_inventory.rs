//! Assembly-first independent comparison. Only LLVM MC parses example
//! source. No instruction in the corpus is ever executed.
#![cfg(all(feature = "asm", feature = "format"))]
use std::{
    collections::BTreeSet,
    fmt::Write,
    io::Write as _,
    process::{Command, Stdio},
};
use varcha_arm::{mops, *};
use varcha_core::{Error, Instruction, Profile, State};

const P: Profile = A64.with_options(MTE).with_extensions(ext::MOPS);
type Row = ([u8; 4], String);

fn llvm(triple: &str, source: String, disassemble: bool) -> (Vec<Row>, String, bool) {
    let mut command = Command::new("llvm-mc");
    command.args(["--triple", triple, "--show-encoding", "-mattr=+mops,+mte"]);
    if disassemble {
        command.arg("--disassemble");
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(source.as_bytes()));
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    let rows = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| {
            let (assembly, raw) = line.split_once("// encoding: [")?;
            let data: Vec<_> = raw
                .split_once(']')
                .unwrap()
                .0
                .split(',')
                .map(|x| u8::from_str_radix(x.trim().trim_start_matches("0x"), 16).unwrap())
                .collect();
            Some((
                data.try_into().unwrap(),
                assembly.split_whitespace().collect::<Vec<_>>().join(" "),
            ))
        })
        .collect();
    (
        rows,
        String::from_utf8(output.stderr).unwrap(),
        output.status.success(),
    )
}

fn accepted(triple: &str, source: String, disassemble: bool) -> Vec<Row> {
    let (rows, notes, ok) = llvm(triple, source, disassemble);
    assert!(
        ok && notes.is_empty(),
        "{}",
        notes.lines().take(6).collect::<Vec<_>>().join("\n")
    );
    rows
}

fn raw_text(target: &mut String, bytes: &[u8; 4]) {
    for b in bytes {
        write!(target, "0x{b:02x} ").unwrap();
    }
    target.push('\n');
}

// These are independent assembly spellings. Cycle every X register in
// each legal role, including an additional XZR fill for every set stage.
fn sources() -> String {
    let mut out = String::new();
    for d in 0..31 {
        let n = (d + 9) % 31;
        let s = (d + 5) % 31;
        for head in ["cpyf", "cpy"] {
            for privilege in ["", "wt", "rt", "t"] {
                for cache in ["", "wn", "rn", "n"] {
                    for phase in ["p", "m", "e"] {
                        writeln!(
                            out,
                            "{head}{phase}{privilege}{cache} [x{d}]!, [x{s}]!, x{n}!"
                        )
                        .unwrap();
                    }
                }
            }
        }
        for head in ["set", "setg"] {
            for suffix in ["", "t", "n", "tn"] {
                for phase in ["p", "m", "e"] {
                    writeln!(out, "{head}{phase}{suffix} [x{d}]!, x{n}!, x{s}").unwrap();
                }
            }
        }
    }
    for head in ["set", "setg"] {
        for suffix in ["", "t", "n", "tn"] {
            for phase in ["p", "m", "e"] {
                writeln!(out, "{head}{phase}{suffix} [x13]!, x25!, xzr").unwrap();
            }
        }
    }
    out
}

#[test]
#[ignore = "requires llvm-mc 21 on PATH"]
fn llvm_mops_triplets() {
    let input = sources();
    let oracle = accepted("aarch64", input.clone(), false);
    assert_eq!(oracle.len(), 3744);
    // AArch64 instruction endianness stays little-endian for a BE data ABI.
    assert_eq!(accepted("aarch64_be", input, false), oracle);
    let mut forms = BTreeSet::new();
    let mut printed = String::new();
    let mut dis = String::new();
    for triplet in oracle.as_chunks::<3>().0 {
        let mut bytes = [0; 12];
        for (pair, slot) in triplet.iter().zip(bytes.as_chunks_mut::<4>().0) {
            slot.copy_from_slice(&pair.0);
            raw_text(&mut dis, &pair.0);
        }
        let group = mops::decode_group(P, &bytes, 0x1000, true).unwrap();
        let initial = mops::info(&group[0]).unwrap();
        let built = initial.form.sequence(P, 0x2000, initial.registers).unwrap();
        for ((i, j), (_, expected)) in group.iter().zip(&built).zip(triplet) {
            assert!(i.available);
            let f = mops::Form::of(i).unwrap();
            let template = f.assemble(P, i.ip, i.operands()).unwrap();
            assert_eq!(template, Instruction { bytes: &[], ..*i });
            assert_eq!(mops::info(i), mops::info(j));
            let mut shown = String::new();
            format(i, Default::default(), &mut shown).unwrap();
            assert_eq!(&shown, expected);
            writeln!(printed, "{shown}").unwrap();
            forms.insert(i.code);
        }
        for input in [group, built] {
            let mut out = [0; 12];
            assert_eq!(encode_group(&input, 0x3000, &mut out), Ok(12));
            assert_eq!(out, bytes);
        }
    }
    assert_eq!(forms.len(), 120);
    assert_eq!(accepted("aarch64", printed, false), oracle);
    assert_eq!(accepted("aarch64", dis, true), oracle);
    eprintln!(
        "{} source rows in {} triplets, {} forms",
        oracle.len(),
        oracle.len() / 3,
        forms.len()
    );
}

#[test]
#[ignore = "requires llvm-mc 21 on PATH"]
fn llvm_mops_invalid_and_constrained() {
    let mut reserved = String::new();
    let mut overlaps = String::new();
    let mut zero_count = String::new();
    let mut bad_source = String::new();
    let check = |word: u32, text: &mut String, hard: bool| {
        let bytes = word.to_le_bytes();
        raw_text(text, &bytes);
        let got = decode(P, &bytes, 0, State::default(), true);
        if hard {
            assert_eq!(got, Err(Error::Invalid));
        } else {
            let (i, _) = got.unwrap();
            assert!(!i.available && mops::info(&i).unwrap().constrained);
            assert_eq!(i.bytes, bytes);
            assert_eq!(encode(&i, 0, &mut []), Err(Error::Operand));
        }
    };
    for hi in [0x1900_0400u32, 0x1d00_0400] {
        for shift in 0..4 {
            for flags in 0..16 {
                let base = hi | shift << 22 | flags << 12;
                if shift == 3 && flags >= 12 {
                    check(base | 0x10040, &mut reserved, true);
                    continue;
                }
                for size in 1..4 {
                    check(base | 0x10040 | size << 30, &mut reserved, true);
                }
                for registers in [2 << 5, 1 << 16, 1 << 16 | 1 << 5] {
                    check(base | registers, &mut overlaps, false);
                }
                // LLVM 21 admits XZR count operands. Arm constrains R31
                // writeback to NOP or UNDEF, so only replay is supported.
                let word = base | 1 << 16 | 31 << 5;
                check(word, &mut zero_count, false);
                let mut shown = String::new();
                let bytes = word.to_le_bytes();
                let (i, _) = decode(P, &bytes, 0, State::default(), true).unwrap();
                format(&i, Default::default(), &mut shown).unwrap();
                writeln!(bad_source, "{shown}").unwrap();
            }
        }
    }
    for (input, count) in [(reserved, 368), (overlaps, 360)] {
        let (rows, notes, _) = llvm("aarch64", input, true);
        assert!(rows.is_empty(), "{:?}", rows.first());
        assert_eq!(notes.matches("invalid instruction encoding").count(), count);
    }
    let dubious = accepted("aarch64", zero_count, true);
    assert_eq!(dubious.len(), 120);
    assert_eq!(accepted("aarch64", bad_source, false), dubious);
    eprintln!("368 reserved, 360 overlaps, 120 XZR counts");
}
