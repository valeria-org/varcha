//! Independent, non-executing MC comparison in both directions. The
//! decision sweep does not derive its candidate words from backend tables.
#![cfg(all(feature = "asm", feature = "format"))]
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use varcha_arm::{
    sve::{self, mem::Transfer},
    *,
};
use varcha_core::{
    Profile, State,
    printing::{Options, Printer},
};

const FULL: Profile = A64.with_options(SVE2 | F64MM).with_extensions(ext::SVE2P1);
const ATTR: &str = "-mattr=+sve2p1,+f64mm";

mod sve_mc;
use sve_mc::{assemble, compact, decode_lines};

// The A64 SVE load/store encoding space has eight high bytes. Sweep all
// settings of bits 23:10 with three independent Rn and Zt/prfop fields.
#[test]
#[ignore = "requires llvm-mc 21 with SVE2.1"]
fn llvm_sve_memory_decisions() {
    let mut total = 0;
    let mut counts = BTreeMap::<u32, usize>::new();
    let mut names = BTreeSet::new();
    for top in [0x84u32, 0x85, 0xa4, 0xa5, 0xc4, 0xc5, 0xe4, 0xe5] {
        for low in [0, 0x1ef, 0x3ff] {
            let words: Vec<_> = (0..16384).map(|key| top << 24 | key << 10 | low).collect();
            for (w, oracle) in words.iter().zip(decode_lines(&words, ATTR)) {
                let b = w.to_le_bytes();
                let i = decode(FULL, &b, 0, State::default(), true);
                total += 1;
                let Some(line) = oracle else {
                    assert!(i.is_err(), "unexpected {w:08x} {i:?}");
                    continue;
                };
                let (i, _) = i.unwrap_or_else(|e| panic!("{w:08x} {line} {e:?}"));
                assert!(i.available, "{w:08x} {line}");
                let f = Transfer::of(&i).unwrap();
                let mut text = String::new();
                format(&i, Default::default(), &mut text).unwrap();
                assert_eq!(compact(&text), compact(&line), "{w:08x}");
                let fresh = sve::assemble(FULL, 4, f.op(), i.operands()).unwrap();
                assert_eq!(fresh.effects, i.effects);
                assert_eq!(sve::info(&i), sve::info(&fresh));
                let mut raw = [0; 4];
                assert_eq!(encode(&fresh, 8, &mut raw), Ok(4));
                assert_eq!(raw, b);
                *counts.entry(i.code).or_default() += 1;
                names.insert(i.mnemonic);
            }
        }
    }
    let catalog: BTreeSet<_> = sve::mem::forms().map(Transfer::code).collect();
    assert_eq!(catalog, counts.keys().copied().collect());
    let accepted: usize = counts.values().sum();
    assert_eq!(
        (total, accepted, counts.len(), names.len()),
        (393216, 297888, 427, 89)
    );
    eprintln!(
        "{total} words, {accepted} decoded, {} rejected, {} codes, {} names",
        total - accepted,
        counts.len(),
        names.len()
    );
}

// Source-first checks use assembly spellings independent of Varcha's
// encodings, width descriptors, and register lists.
fn source() -> String {
    let mut s = String::new();
    for (name, lanes, max) in [
        ("ld1rb", "bhsd", 63),
        ("ld1rh", "hsd", 126),
        ("ld1rw", "sd", 252),
        ("ld1rd", "d", 504),
        ("ld1rsb", "hsd", 63),
        ("ld1rsh", "sd", 126),
        ("ld1rsw", "d", 252),
    ] {
        for lane in lanes.chars() {
            writeln!(s, "{name} {{z31.{lane}}}, p7/z, [sp, #{max}]").unwrap();
        }
    }
    for (size, suffix, shift) in [
        ("b", "b", ""),
        ("h", "h", ", lsl #1"),
        ("w", "s", ", lsl #2"),
        ("d", "d", ", lsl #3"),
    ] {
        for (block, disp) in [("q", -128), ("o", -256)] {
            writeln!(
                s,
                "ld1r{block}{size} {{z13.{suffix}}}, p5/z, [x18, #{disp}]"
            )
            .unwrap();
            writeln!(
                s,
                "ld1r{block}{size} {{z30.{suffix}}}, p7/z, [sp, x30{shift}]"
            )
            .unwrap();
        }
        let max = match size {
            "b" => 31,
            "h" => 62,
            "w" => 124,
            _ => 248,
        };
        for hint in 0..16 {
            write!(s,"prf{size} #{hint}, p6, [sp, #-32, mul vl]\nprf{size} #{hint}, p7, [x13, x14{shift}]\n").unwrap();
            writeln!(s, "prf{size} #{hint}, p7, [sp, z30.d{shift}]").unwrap();
            for lane in ["s", "d"] {
                writeln!(s, "prf{size} #{hint}, p5, [z31.{lane}, #{max}]").unwrap();
                for extend in ["uxtw", "sxtw"] {
                    let sh = shift.strip_prefix(", lsl").unwrap_or("");
                    writeln!(s, "prf{size} #{hint}, p0, [x1, z3.{lane}, {extend}{sh}]").unwrap();
                }
            }
        }
    }
    for (op, policy) in [("ld", "/z"), ("st", "")] {
        writeln!(s, "{op}1q {{z0.q}}, p3{policy}, [z0.d]").unwrap();
        writeln!(s, "{op}1q {{z9.q}}, p7{policy}, [z31.d, x30]").unwrap();
        for (size, shift) in [("w", 2), ("d", 3)] {
            writeln!(s, "{op}1{size} {{z17.q}}, p7{policy}, [sp, #-8, mul vl]").unwrap();
            writeln!(
                s,
                "{op}1{size} {{z30.q}}, p1{policy}, [x0, x9, lsl #{shift}]"
            )
            .unwrap();
        }
        for (count, list) in [
            (2, "z31.q,z0.q"),
            (3, "z31.q,z0.q,z1.q"),
            (4, "z30.q,z31.q,z0.q,z1.q"),
        ] {
            writeln!(
                s,
                "{op}{count}q {{{list}}}, p0{policy}, [x4, #{}, mul vl]",
                -8 * count
            )
            .unwrap();
            writeln!(s, "{op}{count}q {{{list}}}, p7{policy}, [sp, x30, lsl #4]").unwrap();
        }
    }
    s
}

fn compare(llc: bool) {
    let input = source();
    let words = assemble(&input, llc, ATTR);
    let mut codes = BTreeSet::new();
    let mut texts = String::new();
    let mut explicit = String::new();
    for (word, line) in words.iter().zip(input.lines()) {
        let b = word.to_le_bytes();
        let (i, _) = decode(FULL, &b, 0, State::default(), true).unwrap();
        assert_eq!(i.mnemonic, line.split_whitespace().next().unwrap());
        codes.insert(i.code);
        format(&i, Default::default(), &mut texts).unwrap();
        texts.push('\n');
        let options = Options {
            no_aliases: true,
            ..Default::default()
        };
        render(&i, &mut Printer::new(&mut explicit, options, None, None)).unwrap();
        explicit.push('\n');
    }
    assert_eq!(codes.len(), 90);
    assert_eq!(words.len(), 632);
    assert_eq!(assemble(&texts, llc, ATTR), words);
    assert_eq!(assemble(&explicit, llc, ATTR), words);
    if !llc {
        for (options, extensions, feature) in [
            (SVE, 0, "-mattr=+sve"),
            (SVE2, 0, "-mattr=+sve2"),
            (SVE | F64MM, 0, "-mattr=+sve,+f64mm"),
            (SVE2, ext::SVE2P1, "-mattr=+sve2p1"),
        ] {
            let p = A64.with_options(options).with_extensions(extensions);
            for (word, reference) in words.iter().zip(decode_lines(&words, feature)) {
                let b = word.to_le_bytes();
                let (i, _) = decode(p, &b, 4, State::default(), true).unwrap();
                assert_eq!(i.available, reference.is_some(), "{word:08x} {feature}");
            }
        }
    }
}

#[test]
#[ignore = "requires llvm-mc 21 with SVE2.1"]
fn llvm_sve_memory_sources() {
    compare(false);
}

#[test]
#[ignore = "requires VARCHA_LLVM_ARM23"]
fn llvm_arm23_sve_memory() {
    compare(true);
}
