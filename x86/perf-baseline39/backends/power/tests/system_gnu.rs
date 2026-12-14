//! Offline GNU binutils 3e4ea664e87c PowerPC GAS fixtures. These include
//! all eight system mnemonics not covered by the LLVM comparison.
#![cfg(all(feature = "encode", feature = "format"))]
use std::collections::BTreeSet;
use varcha_core::{Error, State};
use varcha_power::*;

#[test]
#[ignore = "reads power8.d, power9.d and power10.d under VARCHA_BINUTILS_PPC"]
fn system_gnu() {
    let dir = std::path::PathBuf::from(std::env::var_os("VARCHA_BINUTILS_PPC").unwrap());
    let mut names = BTreeSet::new();
    let mut total = 0;
    for (file, flags) in [
        ("power8.d", POWER8),
        ("power9.d", POWER9),
        ("power10.d", POWER10),
    ] {
        let text = std::fs::read_to_string(dir.join(file)).unwrap();
        let mut accepted = 0;
        let mut rejected = 0;
        for line in text.lines() {
            let Some((_, tail)) = line.split_once(":\t(") else {
                continue;
            };
            let Some((bits, syntax)) = tail.split_once(')') else {
                continue;
            };
            let syntax = syntax.trim().replace("\\.", ".");
            let mut fields = syntax.split_ascii_whitespace();
            let Some(name) = fields.next() else { continue };
            let name = if name == "waitasec" { "wait" } else { name };
            if system::Op::select(name).is_none()
                && !matches!(name, "dcbfl" | "dcbflp" | "dcbfps" | "dcbstps" | "waitrsv")
            {
                continue;
            }
            let mut expected = name.to_owned();
            if let Some(args) = fields.next() {
                expected.push(' ');
                expected.push_str(&args.replace(',', ", "));
            }
            assert!(fields.next().is_none());
            let (a, b) = bits.split_once('|').unwrap();
            let word = |s: &str| u32::from_str_radix(&s.replace(' ', ""), 16).unwrap();
            let mut w = word(a);
            assert_eq!(w.swap_bytes(), word(b));
            // The RFSCV fixture presents LE first.
            if name == "rfscv" {
                w = w.swap_bytes();
            }
            for order in [0, LITTLE_ENDIAN] {
                let p = PPC64.with_options(flags | order);
                let bytes = if order == 0 {
                    w.to_be_bytes()
                } else {
                    w.to_le_bytes()
                };
                let found = decode(p, &bytes, 0, State::default(), true);
                // GAS exercises all encoded bits in these two rows.
                // Book III pp.1176,1183 exclude the RIC=3 combinations.
                if matches!(w, 0x7c8f_1a24 | 0x7c8f_1a64) {
                    assert_eq!(found, Err(Error::Invalid));
                    rejected += 1;
                    continue;
                }
                let i = found.unwrap().0;
                let mut out = String::new();
                format_aliases(&i, true, &mut out).unwrap();
                assert_eq!(out, expected, "{file}: {line}");
                let mut buf = [0; 4];
                encode(&i, 0, &mut buf).unwrap();
                assert_eq!(buf, bytes);
                names.insert(i.mnemonic);
                accepted += 1;
            }
        }
        println!("{file}: {accepted} matched, {rejected} ISA rejections");
        let expected = match flags {
            POWER8 => (10, 0),
            POWER9 => (60, 4),
            POWER10 => (32, 0),
            _ => unreachable!(),
        };
        assert_eq!((accepted, rejected), expected);
        total += accepted;
    }
    println!("{total} matched, {} base mnemonics", names.len());
    assert_eq!((total, names.len()), (102, 22));
    for name in [
        "rfscv", "urfid", "msgsndu", "msgclru", "msgsnd", "msgclr", "msgclrp", "slbiag",
    ] {
        assert!(names.contains(name));
    }
}
