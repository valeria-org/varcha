//! Like-for-like check of the printing jobs of gate C5: Varcha's default
//! text against fARM64's default formatter on every word of every stream.
//!
//! For each stream it counts the texts that are equal as printed, after
//! collapsing runs of spaces (fARM64 pads the mnemonic to eight columns),
//! after also writing every `0x` number in decimal (fARM64 prints
//! immediates, offsets and shift amounts in hexadecimal), and after also
//! removing the spaces inside braces (fARM64 writes `{ z0.s, z1.s }` for
//! SME2 vector groups). The texts that still differ are grouped by the two
//! mnemonics, with a count and one example each.
//!
//! Usage: compare DIR [--diff FILE] [--top N]
//! `--diff` writes `stream<TAB>word<TAB>varcha<TAB>farm<TAB>llvm` for every
//! word that still differs. VARCHA_C5_STREAMS selects streams.
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use varcha_a64_c5::{BASE, FULL, llvm::Disasm, load};
use varcha_arm::{CompactDecoder, format};
use varcha_core::{State, Syntax};

use fARM64::Formatter as _;

/// Collapse runs of whitespace to one space.
fn spaces(t: &str) -> String {
    t.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Write every `0x` number that starts a token in decimal.
fn decimal(t: &str) -> String {
    let b = t.as_bytes();
    let mut out = String::with_capacity(t.len());
    let mut k = 0;
    while k < b.len() {
        let starts = k == 0 || !b[k - 1].is_ascii_alphanumeric();
        if starts && b[k..].starts_with(b"0x") {
            let digits = b[k + 2..]
                .iter()
                .take_while(|c| c.is_ascii_hexdigit())
                .count();
            if digits > 0 {
                let v = u128::from_str_radix(&t[k + 2..k + 2 + digits], 16).unwrap();
                write!(out, "{v}").unwrap();
                k += 2 + digits;
                continue;
            }
        }
        out.push(b[k] as char);
        k += 1;
    }
    out
}

/// Remove the spaces just inside braces.
fn braces(t: &str) -> String {
    t.replace("{ ", "{").replace(" }", "}")
}

fn mnemonic(t: &str) -> &str {
    t.split_whitespace().next().unwrap_or("")
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut flag = |name: &str| -> Option<String> {
        let at = args.iter().position(|a| a == name)?;
        let value = args.remove(at + 1);
        args.remove(at);
        Some(value)
    };
    let diff_path = flag("--diff");
    let top: usize = flag("--top").map_or(12, |v| v.parse().unwrap());
    let dir = Path::new(&args[0]);
    let llvm = Disasm::new(varcha_a64_c5::dl::default_llvm()).unwrap();
    let only = std::env::var("VARCHA_C5_STREAMS").ok();
    let streams = load(dir, only.as_deref(), &llvm);
    let d = CompactDecoder::new(FULL).unwrap();
    let f = fARM64::format::FmtFormatter::new();
    let mut diff = String::new();
    let mut groups: BTreeMap<(String, String), (usize, String)> = BTreeMap::new();
    let mut totals = [0usize; 5];
    println!("stream,words,exact,spaces,radix,braces,differ");
    for s in &streams {
        let mut fd = fARM64::Decoder::new(&s.bytes, BASE, fARM64::DecoderOptions::NONE);
        let mut fi = fARM64::Instruction::default();
        let (mut v_text, mut f_text) = (String::new(), String::new());
        let mut llvm_text = [0u8; 256];
        let mut counts = [0usize; 5];
        for at in (0..s.bytes.len()).step_by(4) {
            let src = &s.bytes[at..];
            let ip = BASE + at as u64;
            let (v, _) = d.read(src, ip, State::default(), true).unwrap();
            v_text.clear();
            format(&v.expand(), Syntax::Default, &mut v_text).unwrap();
            fd.decode_into(&mut fi);
            f_text.clear();
            f.format(&fi, &mut f_text);
            let (a, b) = (spaces(&v_text), spaces(&f_text));
            let (ra, rb) = (decimal(&a), decimal(&b));
            let stage = if v_text == f_text {
                0
            } else if a == b {
                1
            } else if ra == rb {
                2
            } else if braces(&ra) == braces(&rb) {
                3
            } else {
                4
            };
            counts[stage] += 1;
            if stage < 4 {
                continue;
            }
            let word = u32::from_le_bytes(src[..4].try_into().unwrap());
            let g = groups
                .entry((mnemonic(&a).to_string(), mnemonic(&b).to_string()))
                .or_insert_with(|| (0, format!("{word:08x}: {a} | {b}")));
            g.0 += 1;
            if diff_path.is_some() {
                llvm.disassemble(src, ip, &mut llvm_text);
                let l = Disasm::text(&llvm_text).trim().replace('\t', " ");
                writeln!(diff, "{}\t{word:08x}\t{a}\t{b}\t{l}", s.name).unwrap();
            }
        }
        // Cumulative: equal after each normalization.
        let mut sum = 0;
        let cumulative: Vec<String> = counts[..4]
            .iter()
            .map(|c| {
                sum += c;
                sum.to_string()
            })
            .collect();
        println!(
            "{},{},{},{}",
            s.name,
            s.words(),
            cumulative.join(","),
            counts[4]
        );
        for (t, c) in totals.iter_mut().zip(counts) {
            *t += c;
        }
    }
    let n: usize = totals.iter().sum();
    println!(
        "total,{n},{},{},{},{},{}",
        totals[0],
        totals[..2].iter().sum::<usize>(),
        totals[..3].iter().sum::<usize>(),
        totals[..4].iter().sum::<usize>(),
        totals[4]
    );
    let mut rows: Vec<_> = groups.into_iter().collect();
    rows.sort_by(|a, b| b.1.0.cmp(&a.1.0).then(a.0.cmp(&b.0)));
    println!("varcha,farm,words,example");
    for ((v, f), (count, example)) in rows.iter().take(top) {
        println!("{v},{f},{count},{example}");
    }
    if rows.len() > top {
        let rest: usize = rows[top..].iter().map(|r| r.1.0).sum();
        println!("({} further groups, {rest} words)", rows.len() - top);
    }
    if let Some(path) = diff_path {
        std::fs::write(path, diff).unwrap();
    }
}
