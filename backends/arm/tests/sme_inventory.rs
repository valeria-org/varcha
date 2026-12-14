//! LLVM's AArch64 MC data files exercise every covered family with
//! independent source/destination choices, including aliases and boundaries.
#![cfg(all(feature = "asm", feature = "format"))]
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use varcha_arm::*;
use varcha_core::{
    Error, Instruction, Profile, State,
    printing::{Options, Printer},
};

const FULL: Profile = A64.with_options(
    SME2 | SME_I16I64 | SME_F64F64 | SME_B16B16 | SVE_B16B16 | SVE_BFSCALE | SME_F16F16,
);

#[path = "sme_inventory/late.rs"]
mod late;
#[path = "sme_inventory/outer.rs"]
mod outer;

fn text(i: &Instruction<'_>, no_aliases: bool) -> String {
    let mut s = String::new();
    let options = Options {
        no_aliases,
        ..Default::default()
    };
    render(i, &mut Printer::new(&mut s, options, None, None)).unwrap();
    s
}
fn compact(s: &str) -> String {
    s.split_whitespace()
        .collect::<String>()
        .to_ascii_lowercase()
}
fn word(bytes: &str) -> u32 {
    let mut iter = bytes
        .split(',')
        .map(|x| u8::from_str_radix(x.trim().trim_start_matches("0x"), 16).unwrap());
    let w = u32::from_le_bytes(core::array::from_fn(|_| iter.next().unwrap()));
    assert_eq!(iter.next(), None);
    w
}

fn verify(w: u32, i: &Instruction<'_>) {
    let meta = sme::info(i).unwrap();
    let built = sme::assemble(FULL, 0x1000, sme::Op::of(i).unwrap(), i.operands())
        .unwrap_or_else(|e| panic!("{w:08x} {e} {i:?}"));
    assert_eq!(built.effects, i.effects);
    assert_eq!(sme::info(&built), Some(meta));
    let bytes = w.to_le_bytes();
    let mut out = [0; 4];
    assert_eq!(encode(&built, 0x1234, &mut out), Ok(4));
    assert_eq!(out, bytes);
    let disabled = decode(A64, &bytes, 0, State::default(), true).unwrap().0;
    assert!(!disabled.available);
    assert_eq!(sme::info(&disabled), Some(meta));
    assert_eq!(encode(&disabled, 0, &mut []), Err(Error::Profile));
    let allowed = decode(
        A64.with_options(meta.options),
        &bytes,
        0,
        State::default(),
        true,
    )
    .unwrap()
    .0;
    assert!(allowed.available);
}
#[test]
#[ignore = "VARCHA_LLVM_AARCH64 with the pinned SME and SME2 MC test directories"]
fn llvm_arm_files_sme() {
    let root = PathBuf::from(std::env::var_os("VARCHA_LLVM_AARCH64").unwrap());
    let mut seen = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut codes = BTreeMap::<u64, BTreeSet<u32>>::new();
    let mut mismatches = 0;
    for dir in ["SME", "SME2"] {
        let mut files = 0;
        let mut checks = 0;
        for entry in std::fs::read_dir(root.join(dir)).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap();
            if !name.ends_with(".s")
                || [
                    "diagnostic",
                    "directive",
                    "feature",
                    "streaming-",
                    "fa64-",
                    "system-regs-mpam",
                ]
                .iter()
                .any(|marker| name.contains(marker))
            {
                continue;
            }
            files += 1;
            let source = std::fs::read_to_string(&path).unwrap();
            let mut last = None;
            for line in source.lines() {
                if let Some(inst) = line.strip_prefix("// CHECK-INST:") {
                    last = Some(inst.trim());
                    continue;
                }
                let Some(data) = line.strip_prefix("// CHECK-ENCODING:") else {
                    continue;
                };
                let Some(reference) = last.take() else {
                    continue;
                };
                let w = word(
                    data.trim()
                        .trim_start_matches('[')
                        .split_once(']')
                        .unwrap()
                        .0,
                );
                let bytes = w.to_le_bytes();
                checks += 1;
                let Ok((i, _)) = decode(FULL, &bytes, 0, State::default(), true) else {
                    if mismatches < 25 {
                        println!("missing {w:08x} {reference}")
                    }
                    mismatches += 1;
                    continue;
                };
                let line = text(&i, false);
                // One FileCheck uses just a mnemonic prefix. The dedicated
                // smstart.s file spells the complete instruction.
                let reference = if name == "system-regs.s" && w == 0xd503437f {
                    "smstart sm"
                } else {
                    reference
                };
                if compact(&line) != compact(reference) {
                    if mismatches < 25 {
                        println!("{w:08x} reference {reference} actual {line}")
                    }
                    mismatches += 1;
                }
                let mut out = [0; 4];
                assert_eq!(encode(&i, 0, &mut out), Ok(4), "{reference}");
                assert_eq!(out, bytes);
                seen.insert(w);
                names.insert(i.mnemonic);
                if i.modifiers & MATRIX != 0 {
                    verify(w, &i);
                    codes
                        .entry(sme::info(&i).unwrap().options)
                        .or_default()
                        .insert(i.code);
                } else if i.mnemonic == "movprfx" {
                    let built =
                        sve::assemble(FULL, 0, sve::Op::of(&i).unwrap(), i.operands()).unwrap();
                    assert_eq!(sve::info(&i), sve::info(&built));
                } else {
                    assert!(matches!(i.mnemonic, "mrs" | "msr"))
                }
            }
        }
        println!("{dir} {files} files {checks} rows");
        assert_eq!(
            (files, checks),
            if dir == "SME" {
                (50, 1479)
            } else {
                (117, 8901)
            }
        );
    }
    for (feature, words) in &codes {
        println!("mask {feature:x} {} forms", words.len())
    }
    println!(
        "{} words {} names {} forms",
        seen.len(),
        names.len(),
        codes.values().map(BTreeSet::len).sum::<usize>()
    );
    assert_eq!(mismatches, 0);
    assert_eq!(
        (
            seen.len(),
            names.len(),
            codes.values().map(BTreeSet::len).sum::<usize>()
        ),
        (6397, 137, 806)
    );
}

const FEATURES: &str =
    "-mattr=+sme2,+sme-i16i64,+sme-f64f64,+sme-b16b16,+sve-b16b16,+sve-bfscale,+sme-f16f16";
fn llvm(mode: &str, input: String) -> std::process::Output {
    llvm_with(FEATURES, mode, input)
}
fn llvm_with(features: &str, mode: &str, input: String) -> std::process::Output {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let mut child = Command::new("llvm-mc")
        .args(["-triple=aarch64", features, mode])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let h = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let output = child.wait_with_output().unwrap();
    h.join().unwrap().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(1200)])
    );
    output
}

#[test]
#[ignore = "Requires llvm-mc with AArch64 SME2"]
fn llvm_sme_decisions() {
    let totals = decisions(
        FULL,
        FEATURES,
        &[0x80, 0x81, 0xa0, 0xa1, 0xc0, 0xc1, 0xe0, 0xe1],
        &[],
        |_, _, _| {},
    );
    assert_eq!(totals, (26017, 759389, 276899, 717, 112));
}

fn decisions(
    profile: Profile,
    features: &str,
    tops: &[u32],
    extra: &[u32],
    mut accepted: impl FnMut(u32, &Instruction<'_>, &str),
) -> (usize, usize, usize, usize, usize) {
    use std::fmt::Write;
    let mut counts = [0usize; 5];
    let mut newer = 0;
    let mut issues = BTreeMap::new();
    let mut codes = BTreeMap::new();
    let mut names = BTreeSet::new();
    for &top in tops {
        let mut words = vec![];
        // All high subselectors, including all Zm fields. For C0/C1
        // take a second pass over additional low alignment and operation bits.
        for key in 0u32..1 << 14 {
            for low in [0, 0x11, 0x2a, 0x3ff]
                .into_iter()
                .chain(extra.iter().copied())
            {
                words.push(top << 24 | key << 10 | low)
            }
        }
        if top == 0xc0 || top == 0xc1 {
            for key in 0u32..1 << 11 {
                for low in 0..128 {
                    words.push(
                        top << 24
                            | (key >> 7) << 20
                            | (key >> 3 & 15) << 15
                            | (key & 7) << 10
                            | low,
                    )
                }
            }
        }
        words.sort_unstable();
        words.dedup();
        for chunk in words.chunks(16384) {
            let mut input = String::new();
            for w in chunk {
                let [a, b, c, d] = w.to_le_bytes();
                writeln!(input, "0x{a:02x} 0x{b:02x} 0x{c:02x} 0x{d:02x}").unwrap();
            }
            let out = llvm_with(features, "-disassemble", input);
            let mut bad = vec![false; chunk.len()];
            for line in String::from_utf8_lossy(&out.stderr)
                .lines()
                .filter(|s| s.contains("warning: invalid instruction"))
            {
                let n = line.split(':').nth(1).unwrap().parse::<usize>().unwrap() - 1;
                bad[n] = true;
            }
            let output = String::from_utf8(out.stdout).unwrap();
            let mut lines = output
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('.'));
            for (&w, reject) in chunk.iter().zip(bad) {
                let expected = (!reject).then(|| lines.next().unwrap());
                let bytes = w.to_le_bytes();
                let i = decode(profile, &bytes, 0, State::default(), true)
                    .ok()
                    .map(|(i, _)| i);
                // Later matrix and grouped-vector extensions remain
                // recognizable when outside the selected profile.
                let i = i.filter(|i| {
                    if !i.available {
                        let m = sme::info(i).unwrap();
                        assert_ne!(m.extensions | (m.options & !profile.options), 0);
                        assert_eq!(encode(i, 0, &mut []), Err(Error::Profile));
                        newer += 1;
                    }
                    i.available
                });
                let label = match (i.as_ref(), expected) {
                    (None, None) => {
                        counts[0] += 1;
                        continue;
                    }
                    (Some(i), None) => {
                        counts[1] += 1;
                        ("extra", i.mnemonic.to_string())
                    }
                    (None, Some(line)) => {
                        counts[2] += 1;
                        (
                            "missing",
                            line.split_whitespace().next().unwrap().to_string(),
                        )
                    }
                    (Some(i), Some(line)) => {
                        accepted(w, i, line);
                        names.insert(i.mnemonic);
                        codes.insert(i.code, w);
                        if compact(line) == compact(&text(i, false)) {
                            counts[3] += 1;
                            continue;
                        }
                        counts[4] += 1;
                        ("changed", i.mnemonic.to_string())
                    }
                };
                issues.entry(label).or_insert_with(|| {
                    format!(
                        "{w:08x} {expected:?} {:?}",
                        i.as_ref().map(|i| text(i, false))
                    )
                });
            }
            assert!(lines.next().is_none());
        }
    }
    for (k, v) in &issues {
        println!("{k:?} {v}")
    }
    println!(
        "categories {counts:?}, {} forms, {} names",
        codes.len(),
        names.len()
    );
    println!("{newer} structural decodes outside this profile");
    assert!(issues.is_empty());
    (newer, counts[0], counts[3], codes.len(), names.len())
}

// Collect each distinct encoding separately, including the classes shared
// with SVE2.1, the three SVCR selectors, and both forms of group addressing.
// No product selector table is imported.
fn forms() -> BTreeSet<u32> {
    let mut ids = BTreeSet::new();
    let mut record = |w: u32| {
        let bytes = w.to_le_bytes();
        if let Ok((i, _)) = decode(FULL, &bytes, 0, State::default(), true)
            && i.modifiers & MATRIX != 0
            && i.available
        {
            ids.insert(i.code);
        }
    };
    for top in [
        0x04, 0x05, 0x25, 0x44, 0x80, 0x81, 0xa0, 0xa1, 0xc0, 0xc1, 0xe0, 0xe1,
    ] {
        for key in 0..1 << 14 {
            let high = top << 24 | key << 10;
            if top == 0xc1 && high & 0x208000 == 0x208000 {
                for k in 0..1024 {
                    record(high | k)
                }
            } else if top == 0xc1 && key & 0x18 == 0 {
                for k in 0..128 {
                    record(high | k)
                }
            } else if top != 0xc1 {
                for k in [0, 1, 8, 16, 17, 24, 0x200, 0x3e0] {
                    record(high | k)
                }
            }
        }
    }
    record(0xd503_427f);
    record(0xd503_437f);
    ids
}

fn samples() -> BTreeSet<u32> {
    let ids = forms();
    let mut sample = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut features = BTreeMap::<u64, usize>::new();
    for code in ids.iter().copied() {
        let word = if matches!(code, 0xd503417f | 0xd503407f) {
            code | 0x200
        } else {
            code
        };
        let bytes = word.to_le_bytes();
        let i = decode(FULL, &bytes, 0, State::default(), true).unwrap().0;
        names.insert(i.mnemonic);
        *features.entry(sme::info(&i).unwrap().options).or_default() += 1;
        // Discover the fields independently by toggling one bit at a time
        // and requiring the identity to stay fixed.
        let mut mask = 0;
        for bit in 0..32 {
            let w = word ^ (1 << bit);
            let bytes = w.to_le_bytes();
            if let Ok((j, _)) = decode(FULL, &bytes, 0, State::default(), true)
                && j.code == code
            {
                mask |= 1 << bit;
            }
        }
        if word != code {
            mask |= 0x200;
        }
        for pattern in [0, 0x0153_55aa, u32::MAX] {
            let w = code | (mask & pattern);
            sample.insert(if word != code && w == code { word } else { w });
        }
    }
    println!(
        "{} forms {} samples {} names {features:x?}",
        ids.len(),
        sample.len(),
        names.len()
    );
    assert_eq!((ids.len(), sample.len(), names.len()), (970, 2908, 146));
    sample
}

#[test]
fn roundtrip() {
    for w in samples() {
        let bytes = w.to_le_bytes();
        let i = decode(FULL, &bytes, 0, State::default(), true).unwrap().0;
        verify(w, &i);
    }
}
#[test]
#[ignore = "Requires llvm-mc with AArch64 SME2"]
fn llvm_sme_forms() {
    use std::fmt::Write;
    let mut binary = String::new();
    let mut assembly = String::new();
    let mut rendered = vec![];
    let mut expected = vec![];
    for w in samples() {
        let bytes = w.to_le_bytes();
        let i = decode(FULL, &bytes, 0, State::default(), true).unwrap().0;
        let [a, b, c, d] = bytes;
        writeln!(binary, "0x{a:02x} 0x{b:02x} 0x{c:02x} 0x{d:02x}").unwrap();
        let preferred = text(&i, false);
        let canonical = text(&i, true);
        writeln!(assembly, "{preferred}").unwrap();
        expected.push(w);
        if preferred != canonical {
            writeln!(assembly, "{canonical}").unwrap();
            expected.push(w);
        }
        rendered.push((w, preferred));
    }
    let out = llvm("-disassemble", binary);
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr[..out.stderr.len().min(1300)])
    );
    let out = String::from_utf8(out.stdout).unwrap();
    let mut lines = out
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('.'));
    for (w, ours) in &rendered {
        let line = lines.next().unwrap();
        assert_eq!(compact(line), compact(ours), "{w:08x} {line} {ours}");
    }
    assert!(lines.next().is_none());
    let out = llvm("-show-encoding", assembly);
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr[..out.stderr.len().min(1300)])
    );
    let out = String::from_utf8(out.stdout).unwrap();
    let mut result = out
        .lines()
        .filter_map(|s| s.split_once("encoding: ["))
        .map(|(_, b)| word(b.split_once(']').unwrap().0));
    for &w in &expected {
        assert_eq!(result.next(), Some(w), "{w:08x}")
    }
    assert!(result.next().is_none());
    println!("{} reassemblies", expected.len());
    assert_eq!(expected.len(), 3082);
}

#[test]
#[ignore = "Requires llvm-mc with AArch64 SME2"]
fn llvm_sme_movprfx() {
    use std::fmt::Write;
    let mut source = String::new();
    let mut expected = vec![];
    for (s, suffix) in ["b", "h", "s", "d"].into_iter().enumerate() {
        for policy in ["z", "m"] {
            let w = 0x0410_2ce0u32 | (s as u32) << 22 | (u32::from(policy == "m") << 16);
            let bytes = w.to_le_bytes();
            let i = decode(FULL, &bytes, 0, State::default(), true).unwrap().0;
            let name = format!("movprfx z0.{suffix}, p3/{policy}, z7.{suffix}");
            assert_eq!(text(&i, false), name);
            writeln!(
                source,
                "{name}\nadd z0.{suffix}, p3/m, z0.{suffix}, z3.{suffix}"
            )
            .unwrap();
            expected.push(w);
        }
    }
    source.push_str("movprfx z23, z27\nsclamp z23.s, z3.s, z4.s\n");
    expected.push(0x0420_bf77);
    for (w, reference) in expected.iter().zip(source.lines().step_by(2)) {
        let bytes = w.to_le_bytes();
        let i = decode(FULL, &bytes, 0, State::default(), true).unwrap().0;
        assert_eq!(text(&i, false), reference);
        let rebuilt = sve::assemble(FULL, 0, sve::Op::of(&i).unwrap(), i.operands()).unwrap();
        let mut out = [0; 4];
        encode(&rebuilt, 0, &mut out).unwrap();
        assert_eq!(out, bytes);
    }
    let out = llvm("-show-encoding", source);
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = String::from_utf8(out.stdout).unwrap();
    let observed: Vec<_> = out
        .lines()
        .filter_map(|s| s.split_once("encoding: ["))
        .step_by(2)
        .map(|(_, b)| word(b.split_once(']').unwrap().0))
        .collect();
    assert_eq!(observed, expected);
}
