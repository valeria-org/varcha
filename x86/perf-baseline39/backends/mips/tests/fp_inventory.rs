//! Independent, optional assembler check for the standard scalar FPU subset.
//! LLVM IR module assembly exercises llc's integrated assembler without
//! invoking a linker or writing any intermediate files.
#![cfg(all(feature = "encode", feature = "format"))]
mod support;
use std::collections::BTreeSet;
use support::llvm;
use varcha_core::{Operand, Profile, State, Syntax};
use varcha_mips::*;

struct Sample {
    profile: Profile,
    code: u32,
    name: &'static str,
    word: u32,
    text: String,
}

fn candidates() -> Vec<u32> {
    let mut cases = vec![];
    for kind in 0..32 {
        for func in 0..64 {
            for ft in [0, 1, 6, 9, 16, 29, 30, 31] {
                for (fs, fd) in [
                    (0, 0),
                    (2, 0),
                    (3, 5),
                    (2, 8),
                    (2, 28),
                    (25, 0),
                    (26, 0),
                    (28, 0),
                    (31, 0),
                ] {
                    cases.push(17 << 26 | kind << 21 | ft << 16 | fs << 11 | fd << 6 | func);
                }
            }
        }
    }
    for func in 0..64 {
        for (fs, fd) in [(0, 8), (8, 0), (2, 8), (3, 5)] {
            cases.push(19 << 26 | 4 << 21 | 6 << 16 | fs << 11 | fd << 6 | func);
        }
    }
    for cc in 0..8 {
        for tf in 0..2 {
            cases.push(5 << 21 | cc << 18 | tf << 16 | 7 << 11 | 1);
        }
    }
    for op in [49, 53, 57, 61] {
        for ft in [0, 7, 30, 31] {
            for disp in [0, 0x7fff, 0x8000, 0xfffc] {
                cases.push(op << 26 | 5 << 21 | ft << 16 | disp);
            }
        }
    }
    cases
}

fn visit(mut callback: impl FnMut(&str, &str, Vec<Sample>)) {
    let candidates = candidates();
    for (profile, cpu, attr) in [
        (MIPS32, "mips32r2", "-fp64"),
        (MIPS32.with_options(FP64), "mips32r2", "+fp64"),
        (MIPS64, "mips64r2", "+fp64"),
        (MIPS32.with_options(R6), "mips32r6", "+fp64"),
        (MIPS64.with_options(R6), "mips64r6", "+fp64"),
    ] {
        let mut samples = vec![];
        let mut disabled = 0;
        for &word in &candidates {
            let bytes = word.to_le_bytes();
            let Ok((i, _)) = decode(profile, &bytes, 0x100000, State::default(), true) else {
                continue;
            };
            let mut out = [0; 4];
            let f = fcsr::effects(&i).unwrap();
            assert_eq!(f.written & f.conditional, 0);
            if !i.available {
                disabled += 1;
                assert_eq!(encode(&i, i.ip, &mut out), Err(varcha_core::Error::Profile));
                assert!(fp_effects(&i).is_some());
                #[cfg(feature = "asm")]
                assert_eq!(
                    fp_from_code(profile, i.ip, i.code, i.operands()).unwrap_err(),
                    varcha_core::Error::Profile
                );
                continue;
            }
            assert_eq!(encode(&i, i.ip, &mut out), Ok(4), "{word:08x} {i:?}");
            assert_eq!(out, bytes);
            let mut text = String::new();
            format(&i, Syntax::Default, &mut text).unwrap();
            // LLVM takes the offset in bytes from the following instruction.
            if let Operand::Target(t) = i.operands[1] {
                let (head, _) = text.rsplit_once(", ").unwrap();
                text = format!("{head}, {}", t as i64 - (i.ip + 4) as i64);
            }
            samples.push(Sample {
                profile,
                code: i.code,
                name: i.mnemonic,
                word,
                text,
            });
        }
        let expected = match (cpu, attr) {
            ("mips32r2", "-fp64") => 1827,
            ("mips32r2" | "mips64r2", "+fp64") => 1717,
            ("mips32r6" | "mips64r6", _) => 0,
            _ => panic!("missing profile census"),
        };
        assert_eq!(disabled, expected);
        println!("{cpu} {attr} {disabled} unavailable FP words");
        callback(cpu, attr, samples);
    }
}

#[test]
fn profile_census() {
    visit(|cpu, attr, samples| {
        let forms: BTreeSet<_> = samples.iter().map(|s| s.code).collect();
        let names: BTreeSet<_> = samples.iter().map(|s| s.name).collect();
        println!(
            "{cpu} {attr} {} accepted of {}, {} forms and {} names",
            samples.len(),
            candidates().len(),
            forms.len(),
            names.len()
        );
        let expected = match (cpu, attr) {
            ("mips32r2", "-fp64") => (7240, 103),
            ("mips32r2", "+fp64") => (8335, 117),
            ("mips64r2", _) => (8431, 119),
            ("mips32r6", _) => (14946, 124),
            ("mips64r6", _) => (15042, 126),
            _ => panic!("missing profile census"),
        };
        assert_eq!((samples.len(), forms.len()), expected);
        assert_eq!(names.len(), forms.len());
    });
}

#[test]
#[ignore = "Optional external check requires MIPS-enabled llc and llvm-objcopy"]
fn llvm_integrated_assembler() {
    visit(|cpu, attr, mut samples| {
        // LLVM 23.1.5 lacks standard PREFX and these scalar negated CMP
        // predicates. tests/independent.rs checks the latter against Table 3.9.
        let count = samples.len();
        samples.retain(|s| s.name != "prefx" && !(s.name.starts_with("cmp.") && s.word & 16 != 0));
        assert_eq!(
            count - samples.len(),
            if cpu.ends_with("r6") { 864 } else { 1 }
        );
        let mut source = String::from(r#"module asm ".set noreorder\0A.set noat\0A"#);
        for s in &samples {
            source.push_str(&s.text);
            source.push_str("\\0A");
        }
        source.push_str("\"\n");
        let triple = if samples[0].profile.mode == 32 {
            "mipsel"
        } else {
            "mips64el"
        };
        let obj = llvm(
            "llc",
            &[
                &format!("-mtriple={triple}"),
                &format!("-mcpu={cpu}"),
                &format!("-mattr={attr}"),
                "-filetype=obj",
                "-o",
                "-",
            ],
            source.into_bytes(),
        );
        let data = llvm(
            "llvm-objcopy",
            &["-O", "binary", "--only-section=.text", "-", "-"],
            obj,
        );
        assert_eq!(data.len(), 4 * samples.len());
        for (bytes, s) in data.as_chunks::<4>().0.iter().zip(&samples) {
            let actual = u32::from_le_bytes(*bytes);
            assert_eq!(
                actual, s.word,
                "{cpu} {attr} {} expected {:08x}, got {actual:08x}",
                s.text, s.word
            );
        }
        println!("LLVM matched {} encodings for {cpu} {attr}", samples.len());
    });
}
