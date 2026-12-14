//! Independent AARCHMRS subspace checks against LLVM MC. No sample execution.
#![cfg(all(feature = "asm", feature = "format"))]
mod sve_mc;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use sve_mc::{assemble, compact, decode_lines};
use varcha_arm::{
    sve::intx::{self, Integer},
    *,
};
use varcha_core::{
    Profile, State,
    printing::{Options, Printer},
};

const FULL: Profile = A64
    .with_options(SVE2 | I8MM)
    .with_extensions(ext::SVE2P2 | ext::SVE_PMULL128 | ext::SVE_BITPERM);
const ALL: Profile = FULL.with_extensions(FULL.extensions | ext::SVE2P3);
const LLVM: &str = "-mattr=+sve2p2,+i8mm,+sve2-bitperm,+sve2-aes";
const LLVM23: &str = "-mattr=+sve2p3,+i8mm,+sve2-bitperm,+sve2-aes";

// AARCHMRS 2026-03 A64 sve, all nine integer groups in this comparison.
// Omit the separate predicated, clamp, pointer, quad-permutation, string,
// histogram, LUT and crypto groups. Include holes in the selected spaces.
fn selected(w: u32) -> bool {
    match w >> 24 {
        0x44 => w & 0x208000 != 0x8000 || matches!(w & 0xfc00, 0xc800 | 0xcc00 | 0xd400 | 0xdc00),
        0x45 => w & 0x208000 != 0x208000,
        _ => false,
    }
}

#[test]
#[ignore = "requires llvm-mc 21 with SVE2.2"]
fn llvm_sve_intx_decisions() {
    let mut accepted = 0;
    let mut newer = 0;
    let mut rejected = 0;
    let mut codes = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut later = BTreeSet::new();
    for top in [0x44u32, 0x45] {
        for low in [0u32, 0x41, 0x1ef, 0x3df, 0x3ff] {
            let words: Vec<_> = (0..1 << 14)
                .map(|key| top << 24 | key << 10 | low)
                .filter(|w| selected(*w))
                .collect();
            for (w, oracle) in words.iter().zip(decode_lines(&words, LLVM)) {
                let b = w.to_le_bytes();
                let decoded = decode(FULL, &b, 0, State::default(), true);
                let Some(line) = oracle else {
                    if let Ok((i, _)) = decoded {
                        let m = sve::info(&i).unwrap();
                        assert_eq!(m.extensions, ext::SVE2P3, "unexpected {w:08x} {i:?}");
                        assert!(!i.available);
                        assert_eq!(encode(&i, 0, &mut []), Err(varcha_core::Error::Profile));
                        later.insert(i.code);
                        newer += 1;
                    } else {
                        rejected += 1;
                    }
                    continue;
                };
                let (i, _) = decoded.unwrap_or_else(|e| panic!("{w:08x} {line} {e:?}"));
                assert!(i.available, "{w:08x} {line} {i:?}");
                let mut text = String::new();
                format(&i, Default::default(), &mut text).unwrap();
                assert_eq!(compact(&text), compact(&line), "{w:08x}");
                let op = Integer::of(&i).unwrap();
                let moved = sve::assemble(FULL, 4, op.op(), i.operands()).unwrap();
                assert_eq!(moved.effects, i.effects);
                assert_eq!(sve::info(&i), sve::info(&moved));
                let mut emitted = [0; 4];
                assert_eq!(encode(&moved, 8, &mut emitted), Ok(4));
                assert_eq!(emitted, b);
                codes.insert(i.code);
                names.insert(i.mnemonic);
                accepted += 1;
            }
        }
    }
    let catalog: BTreeSet<_> = intx::forms().map(Integer::code).collect();
    assert_eq!((accepted, newer, rejected), (73_043, 2_208, 50_189));
    assert_eq!((codes.len(), later.len(), names.len()), (422, 19, 125));
    assert_eq!(catalog, codes.union(&later).copied().collect());
    eprintln!(
        "{accepted} matches, {newer} SVE2.3-only, {rejected} rejected, {}+{} forms, {} mnemonics",
        codes.len(),
        later.len(),
        names.len()
    );
}

// Assembly-first spelling checks. Specify the legal registers and indices
// without asking the decoder or the form catalogue for their widths.
fn source(p3: bool) -> String {
    let mut input = String::new();
    let mut indexed = |name: &str, d: &str, n: &str, max: u8, count: u8, rotate: bool| {
        for lane in 0..count {
            let last = if lane == 0 { 0 } else { max };
            let text = format!("{name} z31.{d}, z30.{n}, z{last}.{n}[{lane}]");
            if rotate {
                for rot in [0, 90, 180, 270] {
                    writeln!(input, "{text}, #{rot}").unwrap();
                }
            } else {
                writeln!(input, "{text}").unwrap();
            }
        }
    };
    for name in ["sdot", "udot"] {
        indexed(name, "s", "b", 7, 4, false);
        indexed(name, "d", "h", 15, 2, false);
        indexed(name, "s", "h", 7, 4, false);
        if p3 {
            indexed(name, "h", "b", 7, 8, false);
        }
    }
    for name in ["usdot", "sudot"] {
        indexed(name, "s", "b", 7, 4, false);
    }
    for name in [
        "mla", "mls", "sqrdmlah", "sqrdmlsh", "sqdmulh", "sqrdmulh", "mul",
    ] {
        indexed(name, "h", "h", 7, 8, false);
        indexed(name, "s", "s", 7, 4, false);
        indexed(name, "d", "d", 15, 2, false);
    }
    for stem in [
        "sqdmlal", "sqdmlsl", "smlal", "smlsl", "umlal", "umlsl", "smull", "umull", "sqdmull",
    ] {
        for half in ["b", "t"] {
            let name = format!("{stem}{half}");
            indexed(&name, "s", "h", 7, 8, false);
            indexed(&name, "d", "s", 15, 4, false);
        }
    }
    indexed("cdot", "s", "b", 7, 4, true);
    indexed("cdot", "d", "h", 15, 2, true);
    for name in ["cmla", "sqrdcmlah"] {
        indexed(name, "h", "h", 7, 4, true);
        indexed(name, "s", "s", 15, 2, true);
    }
    for name in ["sdot", "udot"] {
        writeln!(input, "{name} z3.s,z30.h,z31.h").unwrap();
        if p3 {
            writeln!(input, "{name} z31.h,z1.b,z30.b").unwrap();
        }
    }
    for name in ["usdot", "smmla", "ummla", "usmmla"] {
        writeln!(input, "{name} z31.s,z18.b,z30.b").unwrap();
    }
    for name in ["pmullb", "pmullt"] {
        writeln!(input, "{name} z3.q,z4.d,z31.d").unwrap();
    }
    for size in ["b", "h", "s", "d"] {
        for name in ["bext", "bdep", "bgrp"] {
            writeln!(input, "{name} z0.{size},z1.{size},z31.{size}").unwrap();
        }
        for name in ["cadd", "sqcadd"] {
            for angle in [90, 270] {
                writeln!(input, "{name} z31.{size},z31.{size},z12.{size},#{angle}").unwrap();
            }
        }
    }
    if p3 {
        for name in ["sabal", "uabal"] {
            for (d, n) in [("h", "b"), ("s", "h"), ("d", "s")] {
                writeln!(input, "{name} z5.{d},z7.{n},z31.{n}").unwrap();
            }
        }
    }
    for first in (0..32).step_by(2) {
        let last = first + 1;
        for name in ["sqcvtn", "sqcvtun", "uqcvtn"] {
            writeln!(input, "{name} z31.h, {{z{first}.s,z{last}.s}}").unwrap();
        }
        for name in [
            "sqrshrn", "sqrshrun", "uqrshrn", "sqshrn", "sqshrun", "uqshrn",
        ] {
            for (d, n, max) in [("h", "s", 16), ("b", "h", 8)] {
                if !p3 && (d == "b" || !name.contains("qr")) {
                    continue;
                }
                for amount in 1..=max {
                    writeln!(
                        input,
                        "{name} z31.{d}, {{z{first}.{n},z{last}.{n}}}, #{amount}"
                    )
                    .unwrap();
                }
            }
        }
    }
    input
}

fn verify_sources(llc: bool) {
    let (attr, profile) = if llc { (LLVM23, ALL) } else { (LLVM, FULL) };
    let input = source(llc);
    let words = assemble(&input, llc, attr);
    let mut codes = BTreeSet::new();
    let mut text = String::new();
    let mut explicit = String::new();
    for (w, original) in words.iter().zip(input.lines()) {
        let b = w.to_le_bytes();
        let (i, _) = decode(profile, &b, 0, State::default(), true).unwrap();
        assert!(i.available);
        let mut line = String::new();
        format(&i, Default::default(), &mut line).unwrap();
        assert_eq!(compact(&line), compact(original), "{w:08x}");
        writeln!(text, "{line}").unwrap();
        let options = Options {
            no_aliases: true,
            ..Default::default()
        };
        render(&i, &mut Printer::new(&mut explicit, options, None, None)).unwrap();
        explicit.push('\n');
        let mut bytes = [0; 4];
        encode(&i, 1024, &mut bytes).unwrap();
        assert_eq!(bytes, b);
        codes.insert(i.code);
    }
    assert_eq!(assemble(&text, llc, attr), words);
    assert_eq!(assemble(&explicit, llc, attr), words);
    eprintln!(
        "{} assembly sources across {} codes",
        words.len(),
        codes.len()
    );
    assert_eq!(words.len(), if llc { 2826 } else { 1266 });
    assert_eq!(codes.len(), if llc { 124 } else { 105 });
}

#[test]
#[ignore = "requires llvm-mc 21 with SVE2.2"]
fn llvm_sve_intx_sources() {
    verify_sources(false)
}
#[test]
#[ignore = "requires VARCHA_LLVM_ARM23 with SVE2.3"]
fn llvm_arm23_sve_intx() {
    verify_sources(true)
}

#[test]
#[ignore = "requires llvm-mc 21 with SVE2.2"]
fn llvm_sve_intx_profiles() {
    let codes: Vec<_> = intx::forms().map(Integer::code).collect();
    for (options, x, attr) in [
        (SVE, 0, "+sve"),
        (SVE | I8MM, 0, "+sve,+i8mm"),
        (SVE2, 0, "+sve2"),
        (SVE2, ext::SVE2P1, "+sve2p1"),
        (SVE2, ext::SVE_PMULL128, "+sve2-aes"),
        (SVE2, ext::SVE_BITPERM, "+sve2-bitperm"),
        (SME, 0, "+sme"),
        (SME | I8MM, 0, "+sme,+i8mm"),
        (SME2, 0, "+sme2"),
        (SME2, ext::SME2P1, "+sme2p1"),
        (SME2, ext::SSVE_BITPERM, "+sme2,+ssve-bitperm"),
        // LLVM 21 models FEAT_SVE_PMULL128 with its AES switches.
        (SME2, ext::SSVE_AES | ext::SVE_PMULL128, "+sme2,+ssve-aes"),
    ] {
        let p = A64.with_options(options).with_extensions(x);
        let oracle = decode_lines(&codes, &format!("-mattr={attr}"));
        for (&w, line) in codes.iter().zip(oracle) {
            let b = w.to_le_bytes();
            let (i, _) = decode(p, &b, 0, State::default(), true).unwrap();
            assert_eq!(i.available, line.is_some(), "{attr} {} {w:08x}", i.mnemonic);
            let mut out = [0; 4];
            if i.available {
                encode(&i, 0, &mut out).unwrap();
                assert_eq!(out, b);
            } else {
                assert_eq!(encode(&i, 0, &mut out), Err(varcha_core::Error::Profile));
            }
        }
    }
    assert_eq!(codes.len(), 441);
}

// Reassemble every SVE2.3-only positive from the LLVM 21 decision sweep
// with LLVM 23. The independent source comparison also checks for omissions.
#[test]
#[ignore = "requires VARCHA_LLVM_ARM23 with SVE2.3"]
fn llvm_arm23_sve_intx_fields() {
    let mut source = String::new();
    let mut words = Vec::new();
    for top in [0x44u32, 0x45] {
        for low in [0u32, 0x41, 0x1ef, 0x3df, 0x3ff] {
            for key in 0..(1 << 14) {
                let w = top << 24 | key << 10 | low;
                if !selected(w) {
                    continue;
                }
                let b = w.to_le_bytes();
                let Ok((i, _)) = decode(ALL, &b, 0, State::default(), true) else {
                    continue;
                };
                if sve::info(&i).unwrap().extensions != ext::SVE2P3 {
                    continue;
                }
                assert!(i.available);
                format(&i, Default::default(), &mut source).unwrap();
                source.push('\n');
                words.push(w);
            }
        }
    }
    assert_eq!(words.len(), 2208);
    assert_eq!(assemble(&source, true, LLVM23), words);
}
