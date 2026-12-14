//! Independent displacement and form checks against LLVM's MC assembler.
#![cfg(all(feature = "asm", feature = "format"))]
use std::io::Write;
use std::process::{Command, Stdio};
use varcha_arm::*;
use varcha_core::{Operand, State, Syntax};
const P: varcha_core::Profile = THUMB.with_options(M_PROFILE | MVE);
const IP: u64 = 0x80002;

fn mc(text: &str, big: bool, disassemble: bool) -> String {
    let mut child = Command::new("llvm-mc")
        .args([
            if big {
                "-triple=thumbebv8.1m.main"
            } else {
                "-triple=thumbv8.1m.main"
            },
            "-mattr=+mve",
            if disassemble {
                "-disassemble"
            } else {
                "-show-encoding"
            },
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut sink = child.stdin.take().unwrap();
    let source = text.to_owned();
    let send = std::thread::spawn(move || sink.write_all(source.as_bytes()));
    let output = child.wait_with_output().unwrap();
    send.join().unwrap().unwrap();
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success() && errors.is_empty(), "{errors}");
    String::from_utf8(output.stdout).unwrap()
}

fn rows() -> Vec<String> {
    let mut cases = vec!["lctp".to_string()];
    let names = [
        "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "lr",
    ];
    for suffix in ["", "tp.8", "tp.16", "tp.32", "tp.64"] {
        for r in names {
            cases.push(format!("dls{suffix} lr, {r}"));
            for offset in [0, 2, 4, 2046, 2048, 4094] {
                cases.push(format!("wls{suffix} lr, {r}, #{offset}"));
            }
        }
    }
    for end in ["le", "le lr,", "letp lr,"] {
        for offset in [2, 4, 2046, 2048, 4094] {
            cases.push(format!("{end} #-{offset}"));
        }
    }
    for point in (2..=30).step_by(2) {
        for r in names {
            cases.push(format!("bfx #{point}, {r}"));
            cases.push(format!("bflx #{point}, {r}"));
        }
        for (op, limit) in [("bf", 65536), ("bfl", 262144)] {
            for target in [-limit, -4098, -2, 0, 2, limit - 2] {
                cases.push(format!("{op} #{point}, #{target}"));
            }
        }
        for cc in [
            "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le",
        ] {
            for target in [-4096, -2, 0, 2, 4094] {
                for other in [point + 2, point + 4] {
                    cases.push(format!("bfcsel #{point}, #{target}, #{other}, {cc}"));
                }
            }
        }
    }
    cases
}

fn bytes(text: &str) -> Vec<[u8; 4]> {
    text.lines()
        .filter_map(|line| line.split_once("encoding: ["))
        .map(|(_, data)| {
            let v: Vec<_> = data
                .split(']')
                .next()
                .unwrap()
                .split(',')
                .map(|s| u8::from_str_radix(s.trim().trim_start_matches("0x"), 16).unwrap())
                .collect();
            v.try_into().unwrap()
        })
        .collect()
}

#[test]
#[ignore = "uses llvm-mc for Armv8.1-M LOB, both byte orders"]
fn llvm_loop_control() {
    let rows = rows();
    assert_eq!(rows.len(), 3206);
    let source = rows.join("\n") + "\n";
    let mut hex = String::new();
    for big in [false, true] {
        let p = if big {
            P.with_options(P.options | BIG_ENDIAN)
        } else {
            P
        };
        let raw = bytes(&mc(&source, big, false));
        assert_eq!(raw.len(), rows.len());
        let mut forms = std::collections::BTreeSet::new();
        for (wire, expected) in raw.iter().zip(&rows) {
            let (i, state) = decode(p, wire, IP, State::default(), true).unwrap();
            let op = loops::Op::of(&i).unwrap();
            forms.insert(i.code);
            assert!(i.available);
            let mut shown = String::new();
            format(&i, Syntax::Default, &mut shown).unwrap();
            // Varcha addresses the destination absolutely. MC expects the
            // byte displacement from Thumb PC, including BFCSEL's fallback.
            for arg in i.operands() {
                if let Operand::Target(t) = arg {
                    shown = shown.replace(
                        &format!("{t:#x}"),
                        &format!("#{}", *t as i64 - IP as i64 - 4),
                    );
                }
            }
            assert_eq!(shown, *expected, "{wire:02x?}");
            let (made, next) = op.assemble(p, IP, State::default(), i.operands()).unwrap();
            assert_eq!(state, next);
            assert_eq!(loops::info(&i), loops::info(&made));
            assert_eq!(i.effects, made.effects);
            for src in [made, i] {
                let mut out = [0; 4];
                assert_eq!(encode(&src, IP, &mut out), Ok(4));
                assert_eq!(&out, wire);
            }
            if !big {
                hex.push_str(&wire.map(|n| format!("0x{n:02x}")).join(" "));
                hex.push('\n');
            }
        }
        assert_eq!(forms.len(), 19);
    }
    // MC 21 decodes all three zero-distance LE forms, but its assembler
    // insists on a negative offset. Keep this distinction reproducible.
    hex.push_str("0x0f 0xf0 0x01 0xc0\n0x2f 0xf0 0x01 0xc0\n0x1f 0xf0 0x01 0xc0\n");
    let normalize = |s: &str| s.split_ascii_whitespace().collect::<String>();
    let listing = mc(&hex, false, true);
    let mut actual = listing
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('.'));
    for row in rows
        .iter()
        .map(String::as_str)
        .chain(["le lr, #0", "le #0", "letp lr, #0"])
    {
        assert_eq!(normalize(actual.next().unwrap()), normalize(row));
    }
    assert!(actual.next().is_none());
}

#[test]
#[ignore = "all 8388608 LOB-space assignments, run in release mode"]
fn full_encoding_space() {
    let mut count = [0u32; 3];
    for hi in 0xf000..=0xf7ffu32 {
        for second in [0xc001, 0xe001] {
            for imm in 0..2048 {
                let word = hi << 16 | second | imm << 1;
                let raw = word.rotate_left(16).to_le_bytes();
                let (i, _) = decode(P, &raw, IP, State::default(), true).unwrap();
                let mut out = [0; 4];
                if !i.available {
                    assert!(
                        loops::info(&i).is_some_and(|x| x.constrained)
                            || mve::info(&i).is_some_and(|x| x.constrained)
                    );
                    assert!(encode(&i, IP, &mut out).is_err());
                    count[2] += 1;
                    continue;
                }
                let op = loops::Op::of(&i);
                assert!(op.is_some() || i.mnemonic.starts_with("vctp."));
                count[usize::from(op.is_none())] += 1;
                assert_eq!(encode(&i, IP, &mut out), Ok(4));
                assert_eq!(out, raw);
            }
        }
    }
    // 14 count registers, five start widths, 2048 magnitudes, three
    // endpoints and LCTP. BF has fifteen nonzero branch points.
    let starts = 14 * 5 * (2048 + 1);
    let loops = starts + 3 * 2048 + 1;
    let branch_future = 15 * (65536 + 262144 + 2 * 14 + 4096 * 2 * 14);
    let valid = loops + branch_future;
    assert_eq!(count, [valid, 4 * 14, 8388608 - valid - 4 * 14]);
}
