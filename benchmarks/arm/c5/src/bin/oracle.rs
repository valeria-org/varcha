//! Equality oracle for A64 decoding and formatting across revisions.
//!
//! For every case it records the general decoder's result, the compact view
//! and its scan, the owned record, truncated reads, and the formatted text in
//! every syntax and with each printer option: no aliases, upper case, both
//! radices, and a resolver with a token observer. Internal representations
//! such as layout kinds are not part of the digest, only public results.
//!
//! Cases: the A64 inventory at two addresses on four profiles; every stream
//! word at its stream address on two profiles; every upper halfword with four
//! lower halves and seeded random words on three profiles; and in the SVE and
//! SME encoding spaces, every upper halfword with all 64 values of bits 15:10
//! and seeded low bits on three profiles.
//!
//! Usage:
//!   oracle STREAMS INVENTORY OUT [--against BASE] [--random N] [--threads N]
//!   oracle --show WORD [IP]
//!
//! Separately from the digest, every decoded case checks that `format_inst`
//! of the owned record writes the same text and result as `format` of the
//! general record, and of `Inst::to_instruction`. The run fails on any
//! difference.
//!
//! OUT receives one little-endian 64-bit digest per case. With --against the
//! run fails if any case differs from the baseline file and lists the first
//! differences. --show prints the recorded text of one word on every profile.
use std::fmt::Write as _;
use std::path::Path;
use varcha_a64_c5::{BASE, FULL, Fnv, NAMES, sha256};
use varcha_arm::{
    A64, APPLE_AMX, APPLE_M1_SYS, CompactDecoder, Inst, NO_FP, decode, format, format_inst, render,
};
use varcha_core::printing::{Options, Part, Printer, Radix, Reference, Symbol};
use varcha_core::{Profile, State, Syntax};

const PROFILES: [(&str, Profile); 4] = [
    ("full", FULL),
    ("base", A64),
    ("no-fp", A64.with_options(NO_FP)),
    (
        "apple",
        FULL.with_options(FULL.options | APPLE_M1_SYS | APPLE_AMX),
    ),
];
const SETS: [&str; 5] = ["inventory", "streams", "sweep", "random", "scalable"];
const SYNTAXES: [Syntax; 6] = [
    Syntax::Default,
    Syntax::Intel,
    Syntax::Gas,
    Syntax::Nasm,
    Syntax::Masm,
    Syntax::Fast,
];

#[derive(Clone, Copy)]
struct Case {
    set: u8,
    profile: u8,
    word: u32,
    ip: u64,
}

fn cases(streams: &Path, inventory: &Path, random: usize) -> Vec<Case> {
    let mut out = Vec::new();
    let text = std::fs::read_to_string(inventory).unwrap();
    let words: Vec<u32> = text
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .map(|w| u32::from_str_radix(w, 16).unwrap())
        .collect();
    assert!(!words.is_empty(), "empty inventory");
    for &ip in &[0x40_0000u64, 0xffff_ffff_ffff_fffc] {
        for profile in 0..4 {
            for &word in &words {
                out.push(Case {
                    set: 0,
                    profile,
                    word,
                    ip,
                });
            }
        }
    }
    for name in NAMES {
        let bytes = std::fs::read(streams.join(format!("{name}.bin")))
            .or_else(|_| std::fs::read(streams.join(format!("{name}.raw"))));
        let Ok(bytes) = bytes else { continue };
        for profile in 0..2 {
            for (k, w) in bytes.as_chunks::<4>().0.iter().enumerate() {
                let word = u32::from_le_bytes(*w);
                out.push(Case {
                    set: 1,
                    profile,
                    word,
                    ip: BASE + 4 * k as u64,
                });
            }
        }
    }
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for profile in [0, 1, 2] {
        for hi in 0..=0xffffu32 {
            for lo in [0, 0xffff, 0x5a5a, next() as u32 & 0xffff] {
                out.push(Case {
                    set: 2,
                    profile,
                    word: hi << 16 | lo,
                    ip: 0x40_0000,
                });
            }
        }
        for k in 0..random {
            let ip = 0x40_0000 + ((k as u64) << 2 & 0xff_ffff);
            out.push(Case {
                set: 3,
                profile,
                word: next() as u32,
                ip,
            });
        }
    }
    // SVE (op1 0010) and SME (op0 1, op1 0000), where bits 15:10 select
    // many operations below the upper halfword.
    for profile in [0, 1, 2] {
        for hi in 0..=0xffffu32 {
            let op1 = hi >> 9 & 15;
            if op1 != 2 && !(op1 == 0 && hi >> 15 != 0) {
                continue;
            }
            for k in 0..64 {
                let low = next() as u32 & 0x3ff;
                out.push(Case {
                    set: 4,
                    profile,
                    word: hi << 16 | k << 10 | low,
                    ip: 0x40_0000,
                });
            }
        }
    }
    out
}

/// Every public result for one case, as text. Returns whether the owned
/// record printed a different text, which the digest does not record.
fn describe(c: Case, s: &mut String) -> bool {
    let p = PROFILES[usize::from(c.profile)].1;
    let bytes = c.word.to_le_bytes();
    let ip = c.ip;
    let full = decode(p, &bytes, ip, State::default(), true);
    writeln!(s, "decode {full:?}").unwrap();
    let d = CompactDecoder::new(p).unwrap();
    match d.read(&bytes, ip, State::default(), true) {
        Ok((v, next)) => {
            writeln!(
                s,
                "view {} {:#x} {:?} {} {} {:?} {:#x} {:?} {} {:?} {:?}",
                v.code(),
                v.modifiers(),
                v.flow(),
                v.is_available(),
                v.len(),
                v.state(),
                v.ip(),
                v.bytes(),
                v.mnemonic(),
                v.operands(),
                next
            )
            .unwrap();
            writeln!(s, "expand {:?}", v.expand()).unwrap();
            writeln!(s, "summary {:?}", v.summary(12)).unwrap();
        }
        Err(e) => writeln!(s, "view {e:?}").unwrap(),
    }
    writeln!(
        s,
        "scan {:?}",
        d.scan(&bytes, ip, State::default(), 12, true)
    )
    .unwrap();
    match d.decode_inst(&bytes, ip, true) {
        Ok(i) => {
            assert_eq!(Inst::from_bits(i.to_bits()), Some(i));
            writeln!(
                s,
                "inst {:#x} {:08x} {} {:#x} {:?} {} {:#x} {} {:?} {} {:?} {:?}",
                i.ip(),
                i.word(),
                i.code(),
                i.modifiers(),
                i.flow(),
                i.is_available(),
                i.next_ip(),
                i.mnemonic(),
                i.operands(),
                i.operand_count(),
                i.operand(5),
                i.to_instruction(p, &bytes),
            )
            .unwrap();
        }
        Err(e) => writeln!(s, "inst {e:?}").unwrap(),
    }
    for cut in 0..4 {
        for final_input in [false, true] {
            let r = d
                .read(&bytes[..cut], ip, State::default(), final_input)
                .map(|_| ());
            write!(s, "{r:?} ").unwrap();
        }
    }
    writeln!(
        s,
        "{:?}",
        d.read(&bytes, ip, State { a: 1, b: 0 }, true).map(|_| ())
    )
    .unwrap();
    let Ok((i, _)) = full else { return false };
    let mut text = String::new();
    let mut differs = false;
    for syntax in SYNTAXES {
        text.clear();
        let r = format(&i, syntax, &mut text);
        writeln!(s, "{syntax:?} {r:?} {text}").unwrap();
        if syntax == Syntax::Default
            && let Ok(inst) = d.decode_inst(&bytes, ip, true)
        {
            let mut owned = String::new();
            let ro = format_inst(&inst, p, &mut owned);
            let mut expanded = String::new();
            let re = format(&inst.to_instruction(p, &bytes), syntax, &mut expanded);
            differs = (ro, &owned) != (r, &text) || (re, &expanded) != (r, &text);
        }
    }
    let variants = [
        Options {
            no_aliases: true,
            ..Options::default()
        },
        Options {
            uppercase_mnemonics: true,
            uppercase_registers: true,
            ..Options::default()
        },
        Options {
            radix: Radix::Decimal,
            ..Options::default()
        },
        Options {
            radix: Radix::Hex,
            ..Options::default()
        },
        Options {
            radix: Radix::Hex,
            no_aliases: true,
            syntax: Syntax::Masm,
            ..Options::default()
        },
    ];
    for o in variants {
        text.clear();
        let r = render(&i, &mut Printer::new(&mut text, o, None, None));
        writeln!(s, "{o:?} {r:?} {text}").unwrap();
    }
    // Resolve every reference and record every token span.
    text.clear();
    let mut parts: Vec<Part> = Vec::new();
    let mut refs: Vec<Reference> = Vec::new();
    {
        let mut resolve = |r: Reference| {
            refs.push(r);
            (r.address & 4 != 0).then_some(Symbol {
                name: "sym",
                addend: (r.address & 0xff) as i64 - 0x80,
            })
        };
        let mut observe = |p: Part| parts.push(p);
        let r = render(
            &i,
            &mut Printer::new(
                &mut text,
                Options::default(),
                Some(&mut resolve),
                Some(&mut observe),
            ),
        );
        writeln!(s, "resolved {r:?} {text}").unwrap();
    }
    writeln!(s, "{refs:?}\n{parts:?}").unwrap();
    differs
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut flag = |name: &str| -> Option<String> {
        let at = args.iter().position(|a| a == name)?;
        let value = args.remove(at + 1);
        args.remove(at);
        Some(value)
    };
    if let Some(word) = flag("--show") {
        let word = u32::from_str_radix(word.trim_start_matches("0x"), 16).unwrap();
        let ip = args.first().map_or(0x40_0000, |a| {
            u64::from_str_radix(a.trim_start_matches("0x"), 16).unwrap()
        });
        for profile in 0..4 {
            let mut s = String::new();
            describe(
                Case {
                    set: 0,
                    profile,
                    word,
                    ip,
                },
                &mut s,
            );
            println!(
                "== {} {word:08x} @ {ip:#x}\n{s}",
                PROFILES[usize::from(profile)].0
            );
        }
        return;
    }
    let against = flag("--against");
    let random: usize = flag("--random").map_or(1_000_000, |v| v.parse().unwrap());
    let threads: usize = flag("--threads").map_or(4, |v| v.parse().unwrap());
    let [streams, inventory, out] = &args[..] else {
        panic!("usage: oracle STREAMS INVENTORY OUT [--against BASE] [--random N] [--threads N]");
    };
    let cases = cases(Path::new(streams), Path::new(inventory), random);
    let mut digests = vec![0u64; cases.len()];
    let mut owned = vec![false; cases.len()];
    let chunk = cases.len().div_ceil(threads);
    std::thread::scope(|scope| {
        for ((cs, ds), os) in cases
            .chunks(chunk)
            .zip(digests.chunks_mut(chunk))
            .zip(owned.chunks_mut(chunk))
        {
            scope.spawn(move || {
                let mut s = String::new();
                for ((c, d), o) in cs.iter().zip(ds).zip(os) {
                    s.clear();
                    *o = describe(*c, &mut s);
                    let mut h = Fnv::default();
                    h.add(s.as_bytes());
                    *d = h.0;
                }
            });
        }
    });
    let bytes: Vec<u8> = digests.iter().flat_map(|d| d.to_le_bytes()).collect();
    std::fs::write(out, &bytes).unwrap();
    for (n, set) in SETS.iter().enumerate() {
        let count = cases.iter().filter(|c| usize::from(c.set) == n).count();
        let mut h = Fnv::default();
        for (c, d) in cases.iter().zip(&digests) {
            if usize::from(c.set) == n {
                h.add(&d.to_le_bytes());
            }
        }
        println!("{set}: {count} cases, digest {:016x}", h.0);
    }
    println!("total: {} cases, SHA-256 {}", cases.len(), sha256(&bytes));
    let mismatched: Vec<&Case> = cases
        .iter()
        .zip(&owned)
        .filter(|(_, o)| **o)
        .map(|(c, _)| c)
        .collect();
    for c in mismatched.iter().take(20) {
        println!(
            "format_inst differs: {} {} {:08x} @ {:#x}",
            SETS[usize::from(c.set)],
            PROFILES[usize::from(c.profile)].0,
            c.word,
            c.ip
        );
    }
    println!("format_inst: {} texts differ from format", mismatched.len());
    if !mismatched.is_empty() {
        std::process::exit(1);
    }
    let Some(base) = against else { return };
    let base = std::fs::read(base).unwrap();
    assert_eq!(base.len(), bytes.len(), "case counts differ");
    let mut differ = 0usize;
    for (k, (a, b)) in base
        .as_chunks::<8>()
        .0
        .iter()
        .zip(bytes.as_chunks::<8>().0)
        .enumerate()
    {
        if a != b {
            differ += 1;
            if differ <= 20 {
                let c = cases[k];
                println!(
                    "differs: {} {} {:08x} @ {:#x}",
                    SETS[usize::from(c.set)],
                    PROFILES[usize::from(c.profile)].0,
                    c.word,
                    c.ip
                );
            }
        }
    }
    println!("{differ} differences");
    if differ != 0 {
        std::process::exit(1);
    }
}
