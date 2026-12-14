//! Independent A64 word probes for DDI0602 SIMD&FP classes. LLVM MC
//! disassembles the complete matrix and reassembles Varcha's rendered text.
//! Neither operation executes the supplied instructions.
#![cfg(all(feature = "asm", feature = "format"))]
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::process::{Command, Stdio};
use varcha_arm::{simd::mixed::Form, *};
use varcha_core::State;

const ALL: u64 = FPRCVT | LUT | FAMINMAX | FP8 | FP8DOT2 | FP8DOT4 | FP8FMA | F8F16MM | F8F32MM;

fn probes() -> BTreeSet<u32> {
    let mut set = BTreeSet::new();
    for regs in [0x020, 0x046, 0x3ff] {
        // Both integer widths, all float precision fields and all 12
        // scalar operations. Same-width and reserved ftype are negative.
        for sf in 0..2 {
            for ty in 0..4 {
                for key in [10, 11, 18, 19, 20, 21, 22, 23, 26, 27, 28, 29] {
                    set.insert(0x1e20_0000 | sf << 31 | ty << 22 | key << 16 | regs);
                }
            }
        }
        for q in 0..2 {
            let pair = q << 30 | regs;
            for ty in 0..4 {
                set.insert(0x2e21_7800 | ty << 22 | pair);
            }
            // Three-same H/S/D and FP8 (including reserved 64-bit D
            // and short matrix widths), all values of the Rm field.
            for rm in 0..32 {
                let w = pair | rm << 16;
                for selector in [
                    0x0ec0_1c00,
                    0x2ec0_1c00,
                    0x2ec0_3c00,
                    0x0ea0_dc00,
                    0x2ea0_dc00,
                    0x2ea0_fc00,
                    0x0ee0_dc00,
                    0x2ee0_dc00,
                    0x2ee0_fc00,
                    0x0e00_f400,
                    0x0e40_f400,
                    0x0e00_fc00,
                    0x0e40_fc00,
                    0x0ec0_fc00,
                    0x0e00_c400,
                    0x0e40_c400,
                    0x2e00_ec00,
                    0x2e80_ec00,
                ] {
                    set.insert(w | selector);
                }
                // Vary the high lane bit H and L independently. M and
                // Rm[3] are register or element bits depending on form.
                for h in 0..2 {
                    for l in 0..2 {
                        for class in [
                            0x0f00_0000,
                            0x0f40_0000,
                            0x0fc0_0000,
                            0x2f00_8000,
                            0x2f40_8000,
                        ] {
                            set.insert(w | class | h << 11 | l << 21);
                        }
                    }
                }
            }
        }
    }
    // Table width and segment fields include reserved combinations and
    // both Q values. Test every starting register including a V31/V0 pair.
    for q in 0..2 {
        for op2 in 1..4 {
            for segment in 0..8 {
                for rn in 0..32 {
                    for dm in [0x0002_0000, 0x001f_001f] {
                        set.insert(
                            0x0e00_0000 | q << 30 | op2 << 22 | segment << 12 | rn << 5 | dm,
                        );
                    }
                }
            }
        }
    }
    set
}

fn llvm(source: String, disassemble: bool, features: &str) -> Vec<(u32, String)> {
    let mut cmd = Command::new("llvm-mc");
    cmd.args([
        "--triple=aarch64",
        "--show-encoding",
        &format!("-mattr={features}"),
    ]);
    if disassemble {
        cmd.arg("--disassemble");
    }
    let mut process = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = process.stdin.take().unwrap();
    let writer = std::thread::spawn(move || input.write_all(source.as_bytes()));
    let output = process.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    let notes = String::from_utf8_lossy(&output.stderr);
    if disassemble {
        assert!(
            matches!(output.status.code(), Some(0 | 1))
                && !notes.contains("error:")
                && !notes.contains("not a recognized feature"),
            "{}",
            notes.chars().take(500).collect::<String>()
        );
    } else {
        assert!(
            output.status.success() && notes.is_empty(),
            "{}",
            notes.chars().take(500).collect::<String>()
        );
    }
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| {
            let (asm, encoding) = line.split_once("// encoding: [")?;
            let bytes: Vec<_> = encoding
                .split_once(']')
                .unwrap()
                .0
                .split(',')
                .map(|s| u8::from_str_radix(s.trim().strip_prefix("0x").unwrap(), 16).unwrap())
                .collect();
            let word = u32::from_le_bytes(bytes.try_into().unwrap());
            let shown = asm
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .replace("{ ", "{")
                .replace(" }", "}");
            Some((word, shown))
        })
        .collect()
}

#[test]
#[ignore = "Uses LLVM MC 21.1.0 with AArch64"]
fn llvm_mixed_precision_and_table_fields() {
    let version = Command::new("llvm-mc").arg("--version").output().unwrap();
    assert!(String::from_utf8_lossy(&version.stdout).contains("LLVM version 21.1.0"));
    let candidates = probes();
    let mut hex = String::new();
    for word in &candidates {
        let [a, b, c, d] = word.to_le_bytes();
        hex.push_str(&format!("[0x{a:02x} 0x{b:02x} 0x{c:02x} 0x{d:02x}]\n"));
    }
    let reference: BTreeMap<_, _> = llvm(hex, true, "+all").into_iter().collect();
    let mut ids = BTreeSet::new();
    let mut assembly = BTreeMap::<u64, (String, Vec<u32>)>::new();
    for w in &candidates {
        let raw = w.to_le_bytes();
        let candidate = decode(A64.with_options(ALL), &raw, 0, State::default(), true);
        let Some(text) = reference.get(w) else {
            assert!(
                candidate.is_err(),
                "LLVM rejected {w:08x}, Varcha {candidate:?}"
            );
            continue;
        };
        let i = candidate
            .unwrap_or_else(|e| panic!("{w:08x} {text}: {e:?}"))
            .0;
        let f = Form::of(&i).unwrap_or_else(|| panic!("{w:08x} {text} not in typed catalog"));
        ids.insert(i.code);
        let mut shown = String::new();
        format(&i, Default::default(), &mut shown).unwrap();
        assert_eq!(&shown, text, "{w:08x}");
        let mut output = [0; 4];
        encode(&i, 4, &mut output).unwrap();
        assert_eq!(output, raw);
        let rebuilt = simd::assemble(
            A64.with_options(f.feature()),
            8,
            simd::Op::of(&i).unwrap(),
            i.operands(),
        )
        .unwrap();
        assert_eq!(rebuilt.effects, i.effects);
        assert!(rebuilt.bytes.is_empty());
        encode(&rebuilt, 12, &mut output).unwrap();
        assert_eq!(output, raw);
        let (source, expected) = assembly.entry(f.feature()).or_default();
        source.push_str(&shown);
        source.push('\n');
        expected.push(*w);
    }
    println!(
        "{} fields: {} accepted, {} rejected, {} IDs",
        candidates.len(),
        reference.len(),
        candidates.len() - reference.len(),
        ids.len()
    );
    assert_eq!(ids.len(), 101);
    assert_eq!(assembly.len(), 9);
    for (feature, (source, expected)) in assembly {
        let flag = match feature {
            FPRCVT => "fprcvt",
            LUT => "lut",
            FAMINMAX => "faminmax",
            FP8 => "fp8",
            FP8FMA => "fp8fma",
            FP8DOT2 => "fp8dot2",
            FP8DOT4 => "fp8dot4",
            F8F16MM => "f8f16mm",
            F8F32MM => "f8f32mm",
            _ => panic!(),
        };
        let actual = llvm(source, false, &format!("+{flag},-fullfp16"));
        assert_eq!(actual.len(), expected.len());
        for ((got, text), want) in actual.into_iter().zip(expected) {
            assert_eq!(got, want, "{text}");
        }
    }
    assert_eq!((candidates.len(), reference.len()), (10680, 8136));
}

#[test]
#[ignore = "VARCHA_LLVM_AARCH64 with the pinned FP8 and Armv9.6-A scalar fixtures"]
fn llvm_arm_files_mixed() {
    let root = std::path::PathBuf::from(std::env::var_os("VARCHA_LLVM_AARCH64").unwrap());
    let profile = A64.with_options(ALL);
    let compact = |text: &str| {
        text.split_whitespace()
            .collect::<String>()
            .to_ascii_lowercase()
    };
    let mut ids = BTreeSet::new();
    let mut words = BTreeSet::new();
    for (name, count) in [
        ("armv9.6a-fcvt.s", 40),
        ("FP8/dot.s", 9),
        ("FP8/faminmax.s", 30),
        ("FP8/fmmla.s", 2),
        ("FP8/luti2.s", 4),
        ("FP8/luti4.s", 4),
        ("FP8/miscellaneous-fp8.s", 51),
        ("FP8/mla.s", 13),
    ] {
        let file = std::fs::read_to_string(root.join(name)).unwrap();
        let mut expected = None;
        let mut seen = 0;
        for line in file.lines().map(str::trim) {
            if let Some(asm) = line.strip_prefix("// CHECK-INST:") {
                assert!(expected.replace(asm).is_none());
            }
            if let Some(bytes) = line.strip_prefix("// CHECK-ENCODING:") {
                let raw: Vec<_> = bytes
                    .trim()
                    .trim_matches(['[', ']'])
                    .split(',')
                    .map(|x| u8::from_str_radix(x.trim().strip_prefix("0x").unwrap(), 16).unwrap())
                    .collect();
                let i = decode(profile, &raw, 0, State::default(), true).unwrap().0;
                let form = Form::of(&i).unwrap();
                let mut shown = String::new();
                format(&i, Default::default(), &mut shown).unwrap();
                assert_eq!(
                    compact(&shown),
                    compact(expected.take().unwrap()),
                    "{name}: {bytes}"
                );
                let rebuilt =
                    simd::assemble(profile, 0, simd::Op::of(&i).unwrap(), i.operands()).unwrap();
                let mut out = [0; 4];
                assert_eq!(encode(&rebuilt, 4, &mut out), Ok(4));
                assert_eq!(out.as_slice(), raw.as_slice());
                ids.insert(form.code());
                words.insert(out);
                seen += 1;
            }
        }
        assert!(expected.is_none());
        assert_eq!(seen, count, "{name}");
    }
    assert_eq!((words.len(), ids.len()), (153, 93));
    println!(
        "153 LLVM CHECK pairs: {} distinct words, {} form IDs",
        words.len(),
        ids.len()
    );
}
