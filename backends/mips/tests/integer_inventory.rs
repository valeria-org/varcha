//! Fixed-register SPECIAL3 field sweeps and the Release 6 compact opcode map.
//! Each word is an independent instruction, including inputs to LLVM.
#![cfg(all(feature = "encode", feature = "format"))]
mod support;
use std::collections::BTreeSet;
use support::llvm;
use varcha_core::{Error, Operand, Profile, State, Syntax};
use varcha_mips::*;

const IP: u64 = 0x1000_0000;

fn bytes(p: Profile, w: u32) -> [u8; 4] {
    if p.options & BIG_ENDIAN != 0 {
        w.to_be_bytes()
    } else {
        w.to_le_bytes()
    }
}

struct Sample {
    word: u32,
    text: String,
}

fn visit(p: Profile) -> Vec<Sample> {
    let wide = p.mode == 64;
    let r6 = p.options & R6 != 0;
    let mut samples = Vec::new();
    let mut codes = BTreeSet::new();
    let mut check = |word, expected: Result<(), Error>| {
        let wire = bytes(p, word);
        let got = decode(p, &wire, IP, State::default(), true);
        if let Err(e) = expected {
            assert_eq!(got.unwrap_err(), e, "{p:?} {word:08x}");
            return;
        }
        let (i, state) = got.unwrap_or_else(|e| panic!("{p:?} {word:08x} {e:?}"));
        assert_eq!(state, State::default());
        let mut out = [0; 4];
        assert_eq!(encode(&i, IP, &mut out), Ok(4), "{i:?}");
        assert_eq!(out, wire);
        #[cfg(feature = "asm")]
        {
            let copy = standard_from_code(p, IP, i.code, i.operands()).unwrap();
            assert_eq!(copy, varcha_core::Instruction { bytes: &[], ..i });
        }
        let mut text = String::new();
        format(&i, Syntax::Default, &mut text).unwrap();
        if let Some(Operand::Target(target)) = i.operands().last() {
            // LLVM spells an absolute Target as a signed delta from PC + 4.
            text.truncate(text.rfind(' ').unwrap() + 1);
            text.push_str(&(target.wrapping_sub(IP + 4) as i64).to_string());
        }
        codes.insert(i.code);
        samples.push(Sample { word, text });
    };
    if r6 {
        // MD00087 Table A.29. The two retained rt=0 legacy branches
        // have delay slots, so check those separately in integer.rs.
        for op in [6, 7, 8, 22, 23, 24, 54, 62] {
            for rs in 0..32 {
                for rt in 0..32 {
                    if matches!(op, 6 | 7) && rt == 0 {
                        continue;
                    }
                    let word = op << 26 | rs << 21 | rt << 16 | 0xfffe;
                    let result = if matches!(op, 22 | 23) && rt == 0 {
                        Err(Error::Unsupported)
                    } else if rt == 31
                        && ((matches!(op, 6 | 7) && rs == rt)
                            || (matches!(op, 6 | 7 | 8 | 24) && rs == 0))
                    {
                        Err(Error::Invalid)
                    } else {
                        Ok(())
                    };
                    check(word, result);
                }
            }
        }
        for op in [50, 58] {
            for immediate in [0, 0x1ff_ffff, 0x200_0000] {
                check(op << 26 | immediate, Ok(()));
            }
        }
    }
    // EXT and INS with every pair of encoded high and low fields.
    for func in 0..8 {
        for high in 0..32 {
            for low in 0..32 {
                let word = 0x7c83_0000 | high << 11 | low << 6 | func;
                let result = if !wide && !matches!(func, 0 | 4) {
                    Err(Error::Unsupported)
                } else if (func <= 2 && low + high >= 32)
                    || (matches!(func, 4 | 6 | 7) && low > high)
                {
                    Err(Error::Invalid)
                } else {
                    Ok(())
                };
                check(word, result);
            }
        }
    }
    for (major, function) in [(48, 0x36), (56, 0x26), (52, 0x37), (60, 0x27)] {
        let result = if !wide && function & 1 != 0 {
            Err(Error::Unsupported)
        } else {
            Ok(())
        };
        if r6 {
            for offset in 0..512 {
                check(0x7c83_0000 | offset << 7 | function, result);
            }
        } else {
            for offset in [0, 0x7fff, 0x8000, 0xffff] {
                check(major << 26 | 0x83_0000 | offset, result);
            }
        }
    }
    let counts = match (r6, wide) {
        (false, false) => (1064, 4),
        (false, true) => (5232, 12),
        (true, false) => (10144, 28),
        (true, true) => (15328, 36),
    };
    assert_eq!((samples.len(), codes.len()), counts);
    samples
}

fn profiles() -> impl Iterator<Item = (Profile, &'static str, &'static str)> {
    [
        (MIPS32, "mips32r2", "mips", "mipsel"),
        (MIPS64, "mips64r2", "mips64", "mips64el"),
        (MIPS32.with_options(R6), "mips32r6", "mips", "mipsel"),
        (MIPS64.with_options(R6), "mips64r6", "mips64", "mips64el"),
    ]
    .into_iter()
    .flat_map(|(p, cpu, be, le)| {
        [
            (p, cpu, le),
            (p.with_options(p.options | BIG_ENDIAN), cpu, be),
        ]
    })
}

#[test]
fn standard_word_sweep() {
    for (p, _, _) in profiles() {
        visit(p);
    }
}

#[test]
#[ignore = "Requires MIPS-enabled llc and llvm-objcopy"]
fn llvm_integrated_assembler() {
    for (p, cpu, triple) in profiles() {
        let samples = visit(p);
        let mut source = String::from(r#"module asm ".set noreorder\0A.set noat\0A"#);
        for s in &samples {
            source.push_str(&s.text);
            source.push_str("\\0A");
        }
        source.push_str("\"\n");
        let object = llvm(
            "llc",
            &[
                &format!("-mtriple={triple}"),
                &format!("-mcpu={cpu}"),
                "-filetype=obj",
                "-o",
                "-",
            ],
            source.into_bytes(),
        );
        let output = llvm(
            "llvm-objcopy",
            &["-O", "binary", "--only-section=.text", "-", "-"],
            object,
        );
        assert_eq!(output.len(), 4 * samples.len());
        for (s, actual) in samples.iter().zip(output.as_chunks::<4>().0) {
            assert_eq!(*actual, bytes(p, s.word), "{cpu} {triple} {}", s.text);
        }
        println!(
            "LLVM matched {} encodings for {cpu} {triple}",
            samples.len()
        );
    }
}
