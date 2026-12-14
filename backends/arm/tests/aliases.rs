//! Compare preferred and underlying forms independently of replay.
#![cfg(all(feature = "asm", feature = "format"))]
#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use varcha_arm::*;
use varcha_core::{
    Error, Instruction, State,
    printing::{Options, Printer},
};

fn text(i: &Instruction<'_>, explicit: bool) -> String {
    let mut s = String::new();
    let options = Options {
        no_aliases: explicit,
        ..Options::default()
    };
    render(i, &mut Printer::new(&mut s, options, None, None)).unwrap();
    s
}
fn show(word: u32) -> (String, String) {
    let raw = word.to_le_bytes();
    let (i, _) = decode(A64, &raw, 0, State::default(), true).unwrap();
    let mut out = [0; 4];
    encode(&i, 0, &mut out).unwrap();
    assert_eq!(out, raw);
    (text(&i, false), text(&i, true))
}

#[test]
fn hints_barriers_and_registers() {
    use system::{Barrier, Hint};
    for k in 0..=127 {
        let hint = Hint::from_immediate(k).unwrap();
        assert_eq!(hint.immediate(), k);
        let i = hint.assemble(A64, 0).unwrap();
        assert_eq!(Hint::of(&i), Some(hint));
        assert_eq!(hint.assemble(A32, 0), Err(Error::Profile));
        let (preferred, base) = show(0xd503201f | u32::from(k) << 5);
        assert_eq!(preferred, text(&i, false));
        if k >= 6 {
            assert_eq!(base, format!("hint #{k}"))
        }
        if hint.spelling().is_none() {
            assert_eq!(preferred, base);
        }
    }
    assert_eq!(Hint::from_immediate(128), None);
    let profiles = [
        #[cfg(feature = "wip-arm32")]
        A32,
        #[cfg(feature = "wip-arm32")]
        THUMB,
        A64,
    ];
    for p in profiles {
        for (immediate, name) in [(0, "ssbb"), (4, "pssbb")] {
            let i = system::barrier(p, 0, Barrier::DataSynchronization, immediate).unwrap();
            assert_eq!(text(&i, false), name);
            assert_eq!(text(&i, true), format!("dsb #{immediate}"));
            assert_eq!(Hint::of(&i), None);
        }
    }
    for (w, alias, base) in [
        (0xd503245f, "bti c", "hint #34"),
        (0xd503261f, "stshh keep", "hint #48"),
        (0xd503263f, "stshh strm", "hint #49"),
        (0xd503265f, "shuh", "hint #50"),
        (0xd503267f, "shuh ph", "hint #51"),
        (0xd503269f, "stcph", "hint #52"),
        (0xd503253f, "hint #41", "hint #41"),
        (0xd503251f, "chkfeat x16", "hint #40"),
        (0xd503233f, "paciasp", "hint #25"),
        (0x1ac22020, "lsl w0, w1, w2", "lslv w0, w1, w2"),
        (0x9a9f07e0, "cset x0, ne", "csinc x0, xzr, xzr, eq"),
        (0xda810020, "cinv x0, x1, ne", "csinv x0, x1, x1, eq"),
        (0xda81f420, "csneg x0, x1, x1, nv", "csneg x0, x1, x1, nv"),
        (0x9ba27c20, "umull x0, w1, w2", "umaddl x0, w1, w2, xzr"),
        (0x52a00000, "movz w0, #0, lsl #16", "movz w0, #0, lsl #16"),
        (0x129fffe0, "movn w0, #65535", "movn w0, #65535"),
        (0x52bfffe0, "mov w0, #-65536", "movz w0, #65535, lsl #16"),
        (
            0xd2f00000,
            "mov x0, #-9223372036854775808",
            "movz x0, #32768, lsl #48",
        ),
    ] {
        assert_eq!(show(w), (alias.to_owned(), base.to_owned()), "{w:x}");
    }
}

fn samples() -> Vec<u32> {
    let mut words = vec![0xd503309f, 0xd503349f, 0x6e205bff, 0x2e205821];
    for k in 0..128 {
        words.push(0xd503201f | k << 5);
    }
    for sf in [0, 1u32 << 31] {
        for op in [0x12800000, 0x52800000, 0x72800000] {
            for hw in 0..if sf == 0 { 2 } else { 4 } {
                for value in [0, 1, 2, 7, 0x1234, 0x7fff, 0x8000, 0xfffe, 0xffff] {
                    for d in [0, 31] {
                        words.push(op | sf | hw << 21 | value << 5 | d);
                    }
                }
            }
        }
        for op in [0x1a800400, 0x5a800000, 0x5a800400] {
            for cc in 0..16 {
                for n in [0, 1, 30, 31] {
                    words.push(op | sf | cc << 12 | n << 16 | n << 5);
                }
            }
        }
        for op in [
            0x1ac02000, 0x1ac02400, 0x1ac02800, 0x1ac02c00, 0x1b007c00, 0x1b00fc00,
        ] {
            words.push(op | sf | 0x20020);
        }
    }
    for op in [0x9b207c00, 0x9b20fc00, 0x9ba07c00, 0x9ba0fc00] {
        words.push(op | 0x20020);
    }
    words
}

#[test]
#[ignore = "uses llvm-mc for A64 aliases and underlying encodings"]
fn llvm_aliases() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let mut input = String::new();
    let mut rows = Vec::new();
    for w in samples() {
        let (alias, base) = show(w);
        // LLVM 21 understands only the base spelling of the five Armv9.7 hints.
        // The LLVM 23 suite checks both spellings of these words.
        for line in [alias, base] {
            if matches!(
                line.split_whitespace().next(),
                Some("stshh" | "shuh" | "stcph")
            ) {
                continue;
            }
            input.push_str(&line);
            input.push('\n');
            rows.push((w, line));
        }
    }
    let mut child = Command::new("llvm-mc")
        .args(["-triple=aarch64", "-mattr=+all", "-show-encoding"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(900)])
    );
    let listing = String::from_utf8(output.stdout).unwrap();
    let mut encoded = listing
        .lines()
        .filter_map(|s| s.split_once("encoding: ["))
        .map(|(_, tail)| tail.split_once(']').unwrap().0);
    for (w, line) in &rows {
        let expected = w.to_le_bytes().map(|b| format!("0x{b:02x}")).join(",");
        assert_eq!(encoded.next(), Some(expected.as_str()), "{line}");
    }
    assert_eq!(encoded.next(), None);
    assert_eq!(rows.len(), 1707);
}

#[test]
fn scalar_zero_and_stack_operands() {
    for (w, alias, base) in [
        (0x9100_03ff, "mov sp, sp", "add sp, sp, #0"),
        (
            0x317f_ffff,
            "cmn wsp, #4095, lsl #12",
            "adds wzr, wsp, #4095, lsl #12",
        ),
        (0xeb1f_03ff, "cmp xzr, xzr", "subs xzr, xzr, xzr"),
        (0xeb1f_03fe, "negs x30, xzr", "subs x30, xzr, xzr"),
        (0xaa1f_03ff, "mov xzr, xzr", "orr xzr, xzr, xzr"),
        (
            0xaaff_ffff,
            "mvn xzr, xzr, ror #63",
            "orn xzr, xzr, xzr, ror #63",
        ),
        (
            0xeadf_ffff,
            "tst xzr, xzr, ror #63",
            "ands xzr, xzr, xzr, ror #63",
        ),
        (0xfa1f_03ff, "ngcs xzr, xzr", "sbcs xzr, xzr, xzr"),
        (0xab3f_63ff, "cmn sp, xzr", "adds xzr, sp, xzr, uxtx"),
    ] {
        assert_eq!(show(w), (alias.to_owned(), base.to_owned()), "{w:08x}");
    }
}

mod sve_mc;

#[test]
#[ignore = "uses llvm-mc for scalar aliases and their base encodings"]
fn llvm_scalar_aliases() {
    let mut words = std::collections::BTreeSet::new();
    for sf in [0u32, 1 << 31] {
        let last = if sf == 0 { 31 } else { 63 };
        for r in [0, 1, 30, 31] {
            for z in [r << 5 | 31, 31 << 5 | r, 31 << 5 | 31] {
                for op in [0x1100_0000, 0x3100_0000, 0x7100_0000] {
                    for imm in [0, 1, 4095, 4096, 8191] {
                        words.insert(sf | op | imm << 10 | z);
                    }
                }
                for op in [0x0b20_0000, 0x2b20_0000, 0x4b20_0000, 0x6b20_0000] {
                    for option in 0..8 {
                        for shift in [0, 1, 4] {
                            words.insert(sf | op | r << 16 | option << 13 | shift << 10 | z);
                        }
                    }
                }
                for op in [
                    0x2b00_0000,
                    0x4b00_0000,
                    0x6b00_0000,
                    0x2a00_0000,
                    0x2a20_0000,
                    0x6a00_0000,
                ] {
                    for kind in 0..=if op & 0x0100_0000 != 0 { 2 } else { 3 } {
                        for shift in [0, 1, last] {
                            words.insert(sf | op | kind << 22 | r << 16 | shift << 10 | z);
                        }
                    }
                }
                for op in [0x5a00_0000, 0x7a00_0000] {
                    words.insert(sf | op | r << 16 | z);
                }
            }
        }
    }
    let words: Vec<u32> = words.into_iter().collect();
    let attr = "-mattr=+all";
    let mut text = String::new();
    let mut expected = Vec::new();
    for (w, line) in words.iter().zip(sve_mc::decode_lines(&words, attr)) {
        let (preferred, base) = show(*w);
        assert_eq!(
            line.as_deref()
                .map(|s| sve_mc::compact(s.split("//").next().unwrap())),
            Some(sve_mc::compact(&preferred)),
            "{w:08x}"
        );
        for reading in [preferred, base] {
            text.push_str(&reading);
            text.push('\n');
            expected.push(*w);
        }
    }
    assert_eq!(sve_mc::assemble(&text, false, attr), expected);
    assert_eq!(words.len(), 3_430);
}
