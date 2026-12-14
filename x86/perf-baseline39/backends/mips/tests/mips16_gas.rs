//! Optional comparison to pinned GNU assembler/disassembly golden listings.
//! No fixture is assembled, linked or executed by this test.
#![cfg(all(feature = "asm", feature = "format"))]
use std::{collections::BTreeSet, fs, path::PathBuf};
use varcha_core::State;
use varcha_mips::{BIG_ENDIAN, MIPS16, MIPS32, decode, encode, format, mips16};

fn number(name: &str) -> Option<u8> {
    match name {
        "zero" => Some(0),
        "v0" => Some(2),
        "v1" => Some(3),
        "ra" => Some(31),
        "sp" => Some(29),
        "s8" => Some(30),
        _ if name.starts_with('a') => name[1..].parse::<u8>().ok().map(|n| n + 4),
        _ if name.starts_with('s') => name[1..].parse::<u8>().ok().map(|n| n + 16),
        _ => name.strip_prefix('$').and_then(|n| n.parse::<u8>().ok()),
    }
}

fn expected(name: &str, fields: &str) -> String {
    let mut args = Vec::new();
    let split = fields.split_once(" <");
    let list = split.map_or(fields, |pair| pair.0);
    for value in list.split(',').filter(|v| !v.is_empty()) {
        if let Some((disp, base)) = value.split_once('(') {
            let base = number(base.strip_suffix(')').unwrap()).unwrap();
            args.push(format!("{disp}(${base})"));
        } else if matches!(name, "save" | "restore") && value.contains('-') {
            let (lo, hi) = value.split_once('-').unwrap();
            let hi = number(hi).unwrap();
            let lo = number(lo).unwrap();
            for reg in lo..=hi.min(23) {
                args.push(format!("${reg}"));
            }
            if hi == 30 {
                args.push("$30".to_owned());
            }
        } else if matches!(name, "div" | "divu") && value == "zero" {
            // The assembler's explicit zero selects real DIV over a macro.
        } else if let Some(n) = number(value) {
            args.push(format!("${n}"));
        } else if split.is_some() {
            if name == "la" {
                args.push("$pc".to_owned());
            }
            let t = u32::from_str_radix(value, 16).unwrap();
            args.push(format!("{t:#x}"));
        } else if let Some(n) = value.strip_prefix("0x") {
            args.push(u32::from_str_radix(n, 16).unwrap().to_string());
        } else {
            args.push(value.to_owned());
        }
    }
    let mnemonic = if name == "la" { "addiu" } else { name };
    if name == "break" && args.is_empty() {
        args.push("0".to_owned());
    }
    if args.is_empty() {
        mnemonic.to_owned()
    } else {
        format!("{mnemonic} {}", args.join(", "))
    }
}

#[test]
#[ignore = "requires pinned GNU gas MIPS tests via VARCHA_MIPS16_GAS"]
fn binutils_mips16_files() {
    let Some(dir) = std::env::var_os("VARCHA_MIPS16_GAS").map(PathBuf::from) else {
        panic!("Set VARCHA_MIPS16_GAS for GNU MIPS16e fixture checks");
    };
    let mut identities = BTreeSet::new();
    for (file, want, other) in [
        ("mips16.d", 424, 227),
        ("mips16e.d", 40, 0),
        ("mips16e@save-sub.d", 34, 0),
        ("mips16-extend.d", 8, 0),
        ("mips16-extend-swap.d", 10, 5),
    ] {
        let text = fs::read_to_string(dir.join(file)).unwrap();
        let mut good = 0;
        let mut excluded = 0;
        for row in text.lines() {
            let line = row.trim().replace("[ \t]+", "\t").replace('\\', "");
            let (ip, rest) = if let Some((addr, suffix)) = line.split_once(" <[^>]*> ") {
                (
                    addr.strip_prefix("0+")
                        .map_or(0, |addr| u32::from_str_radix(addr, 16).unwrap()),
                    suffix,
                )
            } else if let Some((addr, suffix)) = line.split_once(":\t") {
                let Ok(ip) = u32::from_str_radix(addr, 16) else {
                    continue;
                };
                (ip, suffix)
            } else {
                continue;
            };
            let mut fields = rest.split('\t');
            let words = fields.next().unwrap().trim();
            if !matches!(words.len(), 4 | 9) {
                continue;
            }
            let name = fields.next().unwrap();
            let args = fields.next().unwrap_or("");
            let skip = name.starts_with('d') && !name.starts_with("div")
                || matches!(name, "sd" | "ld" | "lwu" | "entry" | "exit" | "extend");
            for order in [0, BIG_ENDIAN] {
                let p = MIPS32.with_options(MIPS16 | order);
                let mut wire = Vec::new();
                for half in words.split_whitespace() {
                    let v = u16::from_str_radix(half, 16).unwrap();
                    wire.extend(if order == 0 {
                        v.to_le_bytes()
                    } else {
                        v.to_be_bytes()
                    });
                }
                let decoded = decode(p, &wire, ip.into(), State::default(), true);
                if skip {
                    assert!(decoded.is_err(), "{file}: {row}: {decoded:?}");
                    continue;
                }
                let (i, _) = decoded.unwrap_or_else(|e| panic!("{file}: {row}: {e:?}"));
                assert_eq!(i.bytes, wire);
                let mut out = String::new();
                format(&i, Default::default(), &mut out).unwrap();
                assert_eq!(out, expected(name, args), "{file}: {row}");
                let fresh = mips16::from_code(p, i.ip, i.code, i.operands()).unwrap();
                assert!(fresh.bytes.is_empty());
                assert_eq!(
                    (fresh.flow, fresh.modifiers, fresh.effects),
                    (i.flow, i.modifiers, i.effects)
                );
                let mut result = [0; 4];
                let len = encode(&fresh, i.ip, &mut result).unwrap();
                assert_eq!(&result[..len], wire);
                identities.insert(i.code);
            }
            if skip { excluded += 1 } else { good += 1 }
        }
        assert_eq!((good, excluded), (want, other), "{file}");
    }
    assert_eq!(identities.len(), 95);
    // The delay tests also contain intentionally warned-about extended slots.
    // Compare just the first two legal pairs in each, at their linked PCs.
    for (number, starts) in [(0, [0x10000, 0x10004]), (1, [0x10000, 0x10008])] {
        let text = fs::read_to_string(dir.join(format!("mips16-pcrel-delay-{number}.d"))).unwrap();
        let mut rows = text.lines().filter_map(|line| {
            let mut fields = line.split_once(" <[^>]*> ")?.1.split('\t');
            let words = fields.next()?.trim();
            let name = fields.next()?;
            if name == "nop" {
                return None;
            }
            Some((words, expected(name, fields.next()?)))
        });
        for ip in starts {
            let [(a, a_text), (b, b_text)] = [rows.next().unwrap(), rows.next().unwrap()];
            for order in [0, BIG_ENDIAN] {
                let p = MIPS32.with_options(MIPS16 | order);
                let wire = |words: &str| {
                    words
                        .split_whitespace()
                        .flat_map(|w| {
                            let v = u16::from_str_radix(w, 16).unwrap();
                            if order == 0 {
                                v.to_le_bytes()
                            } else {
                                v.to_be_bytes()
                            }
                        })
                        .collect::<Vec<_>>()
                };
                let head = wire(a);
                let slot = wire(b);
                let (jump, state) = decode(p, &head, ip, State::default(), true).unwrap();
                let (follow, end) = decode(p, &slot, ip + jump.advance, state, true).unwrap();
                assert_ne!(state, State::default());
                assert_eq!(end, State::default());
                for (i, want) in [(&jump, &a_text), (&follow, &b_text)] {
                    let mut out = String::new();
                    format(i, Default::default(), &mut out).unwrap();
                    assert_eq!(&out, want);
                    identities.insert(i.code);
                }
                let (form, false) = mips16::Form::from_code(follow.code).unwrap() else {
                    panic!()
                };
                let [j, f] = mips16::with_slot(&jump, form, follow.operands()).unwrap();
                assert!(j.bytes.is_empty() && f.bytes.is_empty());
                let mut out = [0; 6];
                let n = varcha_mips::encode_pair(&j, &f, ip, &mut out).unwrap();
                assert_eq!(&out[..n], [head, slot].concat());
            }
        }
    }
    assert_eq!(identities.len(), 96);
    assert!(!identities.contains(&(mips16::Form::Sdbbp as u32)));
}
