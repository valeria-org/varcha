//! Independent legal field sweeps using LLVM MC as assembler and disassembler.
//! Only tools for text and bytes are called. No machine code is executed.
#![cfg(all(feature = "asm", feature = "format"))]
#[path = "common/cp_mc.rs"]
mod cp_mc;
use cp_mc::{assemble, mc};
use varcha_arm::*;
use varcha_core::{State, Syntax};

fn verify(lines: &[String], seen: &mut std::collections::BTreeSet<u32>) {
    let words = assemble(lines, false, true);
    let mut bytes = String::new();
    let mut text = Vec::new();
    for (raw, expected) in words.iter().zip(lines) {
        let word = u32::from_le_bytes(*raw).rotate_left(16);
        assert!(seen.insert(word), "{word:08x} {expected}");
        bytes.push_str(&raw.map(|v| format!("0x{v:02x}")).join(" "));
        bytes.push('\n');
        for endian in [0, BIG_ENDIAN] {
            let p = THUMB
                .with_options(M_PROFILE | MVE | endian)
                .with_extensions_hi(cde::MASK);
            let input = if endian == 0 {
                *raw
            } else {
                word.to_be_bytes()
            };
            let (i, state) = decode(p, &input, 0, State::default(), true).unwrap();
            let x = cde::info(&i).unwrap();
            assert!(i.available && !x.constrained);
            assert_eq!(state, State::default());
            let mut s = String::new();
            format(&i, Syntax::Default, &mut s).unwrap();
            assert_eq!(&s, expected, "{word:08x}");
            if endian == 0 {
                text.push(s);
            }
            let (made, next) = x.op.assemble(p, 0, state, i.operands()).unwrap();
            assert_eq!(
                (next, made.effects, cde::info(&made)),
                (state, i.effects, Some(x))
            );
            for item in [&i, &made] {
                let mut out = [0; 4];
                encode(item, 0, &mut out).unwrap();
                assert_eq!(out, input, "{expected}");
            }
        }
    }
    let dis = mc(bytes, false, true, true);
    let mut reference = dis
        .lines()
        .map(str::trim)
        .filter(|s| !s.starts_with('.') && !s.is_empty());
    let normalize = |s: &str| s.split_ascii_whitespace().collect::<String>();
    for line in &text {
        assert_eq!(normalize(reference.next().unwrap()), normalize(line));
    }
    assert!(reference.next().is_none());
    for endian in [false, true] {
        let rebuilt = assemble(&text, endian, true);
        for (&raw, check) in words.iter().zip(rebuilt) {
            assert_eq!(
                check,
                if endian {
                    [raw[1], raw[0], raw[3], raw[2]]
                } else {
                    raw
                }
            );
        }
    }
}

#[test]
#[ignore = "uses llvm-mc to verify CDEv1 on Armv8.1-M in both byte orders"]
fn llvm_cde_fields() {
    // Sweep each register tuple on CP0, then every selector on CP1..7
    // using fixed registers. The two sets of words are disjoint.
    let mut seen = std::collections::BTreeSet::new();
    let rf: Vec<String> = (0..=12)
        .map(|k| format!("r{k}"))
        .chain(["lr".to_owned(), "apsr_nzcv".to_owned()])
        .collect();
    let pair: Vec<String> = (0..=10)
        .step_by(2)
        .map(|k| format!("r{k}, r{}", k + 1))
        .collect();
    let indexed = |name: &str, n: usize| (0..n).map(|k| format!("{name}{k}")).collect::<Vec<_>>();
    let (s, d, q) = (indexed("s", 32), indexed("d", 16), indexed("q", 8));
    let mut regs = 0;
    let mut selectors = 0;
    for (prefix, wide, targets, sources, limits) in [
        ("cx", "", &rf, &rf, [8192, 512, 64]),
        ("cx", "d", &pair, &rf, [8192, 512, 64]),
        ("vcx", "", &s, &s, [2048, 64, 8]),
        ("vcx", "", &d, &d, [2048, 64, 8]),
        ("vcx", "", &q, &q, [4096, 128, 16]),
    ] {
        for (index, limit) in limits.into_iter().enumerate() {
            for a in ["", "a"] {
                let name = format!("{prefix}{}{wide}{a}", index + 1);
                let mut lines = Vec::new();
                let combinations = sources.len().pow(index as u32);
                for target in targets {
                    for mut n in 0..combinations {
                        let mut line = format!("{name} p0, {target}");
                        for _ in 0..index {
                            line.push_str(", ");
                            line.push_str(&sources[n % sources.len()]);
                            n /= sources.len();
                        }
                        lines.push(line + ", #0");
                        regs += 1;
                    }
                }
                let mut fixed = targets.last().unwrap().clone();
                for k in 0..index {
                    fixed.push_str(", ");
                    fixed.push_str(&sources[sources.len() - 2 - k]);
                }
                for n in 0..limit {
                    lines.push(format!("{name} p{}, {fixed}, #{n}", n % 7 + 1));
                    selectors += 1;
                }
                for chunk in lines.chunks(4096) {
                    verify(chunk, &mut seen);
                }
            }
        }
    }
    assert_eq!((regs, selectors, seen.len()), (87674, 52032, 139706));
}
