//! A reproducible form census and optional LLVM assembly cross-check.
//! All test cases live in memory. No generated sources or fixture files.
#![cfg(all(feature = "encode", feature = "format"))]
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::process::{Command, Stdio};
use varcha_arm::*;
use varcha_core::{Profile, State, Syntax};
const FULL: Profile = A64.with_options(
    FP16 | CRYPTO_EXT | RDM | DOTPROD | FHM | FCMA | BF16 | I8MM | JSCVT | FRINTTS | CRC32,
);
const VECTOR_PREFIXES: &[u32] = &[
    0x0e, 0x2e, 0x4e, 0x6e, 0x5e, 0x7e, 0x0f, 0x2f, 0x4f, 0x6f, 0x5f, 0x7f, 0xce,
];
const ATTR: &str = "-mattr=+v8.6a,+crypto,+sha3,+sm4,+fullfp16,+dotprod,+bf16,+i8mm,+complxnum,+fp16fml,+rdm,+crc,+jsconv,+fptoint";

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Group {
    Scalar,
    Vector,
    Transfer,
}

#[test]
#[ignore = "Optional independent LLVM decoder comparison"]
fn llvm_candidates() {
    use std::fmt::Write as _;
    let mut source = String::new();
    let mut words = Vec::new();
    for &prefix in VECTOR_PREFIXES.iter().chain(&[
        0x1e, 0x1f, 0x9e, 0x0c, 0x4c, 0x0d, 0x4d, 0x3c, 0x7c, 0xbc, 0xfc,
    ]) {
        for k in 0u32..16384 {
            let w = prefix << 24 | k << 10 | 0x20;
            let [a, b, c, d] = w.to_le_bytes();
            writeln!(source, "{a} {b} {c} {d}").unwrap();
            words.push(w);
        }
    }
    let mut proc = Command::new("llvm-mc")
        .args(["-triple=aarch64", ATTR, "-disassemble"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = proc.stdin.take().unwrap();
    let writer = std::thread::spawn(move || input.write_all(source.as_bytes()));
    let out = proc.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(out.status.success());
    let mut valid = vec![true; words.len()];
    let err = String::from_utf8(out.stderr).unwrap();
    for line in err.lines().filter(|l| l.starts_with("<stdin>:")) {
        assert!(line.contains("invalid instruction encoding"), "{line}");
        let n = line.split(':').nth(1).unwrap().parse::<usize>().unwrap();
        valid[n - 1] = false;
    }
    let text = String::from_utf8(out.stdout).unwrap();
    let mut listing = text
        .lines()
        .filter(|s| !s.trim().is_empty() && !s.trim().starts_with('.'));
    let mut misses = BTreeMap::<String, (u32, u32)>::new();
    let mut accepted = 0;
    for (&word, &llvm) in words.iter().zip(&valid) {
        let bytes = word.to_le_bytes();
        let v = decode(FULL, &bytes, 0, State::default(), true);
        let name = if llvm {
            accepted += 1;
            listing
                .next()
                .unwrap()
                .split_ascii_whitespace()
                .next()
                .unwrap()
        } else {
            "invalid"
        };
        // The fixed v8.6-A profile predates LSFE, LRCPC3 and mixed precision extensions. Varcha also decodes
        // these newer selectors structurally, with available=false.
        if llvm != v.as_ref().is_ok_and(|(i, _)| i.available) {
            let other = v.map_or("?", |p| p.0.mnemonic);
            misses
                .entry(format!("{name}/{other}"))
                .or_insert((0, word))
                .0 += 1;
        }
    }
    assert!(listing.next().is_none());
    for (name, (n, w)) in &misses {
        println!("{name} {n} {w:08x}")
    }
    println!("{} words, {accepted} valid", words.len());
    assert!(misses.is_empty());
    assert_eq!((words.len(), accepted), (393_216, 104_466));
}

struct Sample {
    word: u32,
    text: String,
    name: &'static str,
    group: Group,
}

fn inventory(profile: Profile, all_words: bool) -> BTreeMap<u32, Sample> {
    let mut forms = BTreeMap::new();
    let mut sbz = 0;
    for (group, prefixes) in [
        (Group::Scalar, &[0x1eu32, 0x9e, 0x1f][..]),
        (Group::Vector, VECTOR_PREFIXES),
        (
            Group::Transfer,
            &[
                0x1c, 0x5c, 0x9c, 0xdc, 0x2c, 0x2d, 0x6c, 0x6d, 0xac, 0xad, 0xec, 0xed, 0x3c, 0x3d,
                0x7c, 0x7d, 0xbc, 0xbd, 0xfc, 0xfd, 0x0c, 0x4c, 0x0d, 0x4d,
            ],
        ),
    ] {
        for &prefix in prefixes {
            // Exercise every combination of bits 23..10. Vary low fields
            // for FCMP, FCCMP and FMOV. The pair sweep includes Rt == Rt2.
            let low: &[u32] = match (group, prefix) {
                (Group::Scalar, 0x1e) => &[0x20, 0x30, 0x28, 0x38, 0x01],
                (Group::Transfer, _) => &[0x41],
                _ => &[0x20],
            };
            for upper in 0..16384 {
                for &tail in low {
                    let word = prefix << 24 | upper << 10 | tail;
                    let bytes = word.to_le_bytes();
                    let Ok((i, _)) = decode(profile, &bytes, 0, State::default(), true) else {
                        continue;
                    };
                    if !i.available {
                        if i.modifiers & FP_SBZ != 0 {
                            assert_eq!(group, Group::Scalar);
                            assert_eq!(word & 0xff20_fc0f, 0x1e20_2008);
                            assert_ne!(word >> 16 & 31, 0);
                            assert!(!simd::scalar::status(&i).unwrap().available);
                            assert_eq!(encode(&i, 0, &mut []), Err(varcha_core::Error::Operand));
                            sbz += 1;
                            continue;
                        }
                        // Size 3 selects LSUI. Those pairs have their own
                        // constraints and are disabled on this profile.
                        if group == Group::Transfer
                            && lsui::Form::of(&i).is_none()
                            && load::effects(&i).is_some_and(|m| m.constrained)
                        {
                            assert_eq!(word & 0x3e40_0000, 0x2c40_0000);
                            assert_eq!(word & 31, word >> 10 & 31);
                            assert_eq!(encode(&i, 0, &mut []), Err(varcha_core::Error::Operand));
                            continue;
                        }
                        let enabled = varcha_core::Instruction {
                            profile: FULL,
                            available: true,
                            ..i
                        };
                        assert!(
                            simd::scalar::info(&i).is_some()
                                || fpatomic::Form::of(&i).is_some()
                                || ordered::Form::of(&i).is_some()
                                || simd::mixed::Form::of(&i).is_some()
                                || group == Group::Vector
                                    && decode(FULL, &bytes, 0, State::default(), true)
                                        .is_ok_and(|(active, _)| active == enabled)
                                || lsui::Form::of(&i).is_some_and(|f| f.vector()),
                            "{word:08x} {i:?}"
                        );
                        assert_eq!(encode(&i, 0, &mut []), Err(varcha_core::Error::Profile));
                        continue;
                    }
                    let mut out = [0; 4];
                    assert_eq!(encode(&i, 0, &mut out), Ok(4), "{word:08x} {i:?}");
                    assert_eq!(out, bytes, "{i:?}");
                    if group == Group::Scalar {
                        let info = simd::scalar::info(&i).unwrap();
                        let status = simd::scalar::status(&i).unwrap();
                        assert!(status.available);
                        if info.condition_passed.is_none() {
                            assert_eq!(info.effects, i.effects);
                            assert_eq!(Some(info.registers), simd::effects(&i));
                        }
                        #[cfg(feature = "asm")]
                        {
                            let built = simd::scalar::assemble(
                                profile,
                                0,
                                i.mnemonic,
                                i.operands(),
                                condition(&i),
                            )
                            .unwrap_or_else(|e| panic!("{word:08x} {e:?} {i:?}"));
                            assert_eq!(
                                (built.code, built.modifiers, built.effects),
                                (i.code, i.modifiers, i.effects)
                            );
                            assert_eq!(simd::scalar::info(&built), Some(info));
                            assert_eq!(simd::scalar::status(&built), Some(status));
                        }
                    }
                    let key = if all_words { word } else { i.code };
                    forms.entry(key).or_insert_with(|| {
                        #[cfg(feature = "asm")]
                        if !all_words {
                            let op = simd::Op::of(&i).unwrap_or_else(|| panic!("{word:08x} {i:?}"));
                            let rebuilt = simd::assemble(profile, 0, op, i.operands())
                                .unwrap_or_else(|e| panic!("{word:08x} {e:?} {i:?}"));
                            assert_eq!(
                                (rebuilt.modifiers, rebuilt.effects),
                                (i.modifiers, i.effects)
                            );
                        }
                        let mut text = String::new();
                        format(&i, Syntax::Default, &mut text)
                            .unwrap_or_else(|_| panic!("{word:08x} {i:?}"));
                        Sample {
                            word: word
                                ^ (((i.modifiers & COPY_UNUSED) >> 32) as u32)
                                    << if i.mnemonic == "dup" { 16 } else { 11 },
                            text,
                            name: i.mnemonic,
                            group,
                        }
                    });
                }
            }
        }
    }
    assert_eq!(sbz, 6 * 31); // All nonzero Rm fields for six compares against zero.
    forms
}

#[test]
fn count_forms_and_names() {
    for (profile, expected, groups, total) in [
        (A64, [140, 1389, 487], [42, 253, 20], 284),
        (A64.with_options(FP16), [208, 1563, 487], [42, 253, 20], 284),
        (FULL, [218, 1689, 487], [48, 309, 20], 342),
    ] {
        let all = inventory(profile, false);
        for ((group, forms), mnemonics) in [Group::Scalar, Group::Vector, Group::Transfer]
            .into_iter()
            .zip(expected)
            .zip(groups)
        {
            let sample = all.values().filter(|s| s.group == group);
            let names: BTreeSet<_> = sample.clone().map(|s| s.name).collect();
            println!(
                "{profile:?} {group:?} {} forms {} names",
                sample.clone().count(),
                names.len()
            );
            assert_eq!((sample.count(), names.len()), (forms, mnemonics));
        }
        let names: BTreeSet<_> = all.values().map(|s| s.name).collect();
        println!("{} total forms, {} base names", all.len(), names.len());
        assert_eq!(names.len(), total);
    }
}

#[test]
#[ignore = "Optional external check requires llvm-mc with AArch64 SIMD and crypto extensions"]
fn llvm_assembles_each_form() {
    let samples = inventory(FULL, true);
    assert_eq!(samples.len(), 309_852);
    assert_eq!(
        samples
            .values()
            .filter(|s| s.group == Group::Scalar)
            .count(),
        36_109
    );
    let mut ignored = [0; 2];
    for (&word, sample) in &samples {
        if word != sample.word {
            let n = match sample.name {
                "dup" => 0,
                "ins" => 1,
                _ => panic!("unexpected ignored bits {word:08x}"),
            };
            ignored[n] += 1;
        }
    }
    assert_eq!(ignored, [51, 140]);
    let mut source = String::new();
    for s in samples.values() {
        source.push_str(&s.text);
        source.push('\n');
    }
    let mut child = Command::new("llvm-mc")
        .args(["-triple=aarch64", ATTR, "-show-encoding"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || input.write_all(source.as_bytes()));
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr[..out.stderr.len().min(1200)])
    );
    let text = String::from_utf8(out.stdout).unwrap();
    let words: Vec<_> = text
        .lines()
        .filter_map(|line| {
            let (_, tail) = line.split_once("encoding: [")?;
            let raw = tail.split_once(']').unwrap().0;
            let mut bytes = raw
                .split(',')
                .map(|s| u8::from_str_radix(s.trim().trim_start_matches("0x"), 16).unwrap());
            Some(u32::from_le_bytes(core::array::from_fn(|_| {
                bytes.next().unwrap()
            })))
        })
        .collect();
    assert_eq!(words.len(), samples.len());
    for (word, sample) in words.into_iter().zip(samples.values()) {
        assert_eq!(
            word, sample.word,
            "{} => {word:08x}, expected {:08x}",
            sample.text, sample.word
        );
    }
    println!("LLVM matched {} representative encodings", samples.len());
}
