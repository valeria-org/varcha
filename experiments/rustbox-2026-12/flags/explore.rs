use std::arch::asm;
use std::collections::BTreeMap;
const PF: u8 = 4; const AF: u8 = 16; const ZF: u8 = 64; const SF: u8 = 128;
const U: u8 = PF | AF | ZF | SF;
fn main() {
    let mut diff: BTreeMap<(u8, u8), u64> = BTreeMap::new(); // (expected^observed, prior) -> count
    let mut examples: BTreeMap<u8, Vec<(u8,u8,u8,u8)>> = BTreeMap::new();
    let mut total = 0u64;
    for prior in (0u8..=255).filter(|v| v & !U == 0) {
        let start = u16::from(prior) << 8;
        for a in 0..=255u8 { for b in 0..=255u8 {
            let out: u16;
            unsafe { asm!("sahf", "mul dl", "lahf", inout("ax") start | u16::from(a) => out, in("dl") b, options(nomem, nostack)); }
            let r = u16::from(a) * u16::from(b);
            let mut p = if r & 0x80 != 0 { SF } else { 0 };
            if (r as u8).count_ones() % 2 == 0 { p |= PF; }
            let o = (out >> 8) as u8 & U;
            if o != p { total += 1; *diff.entry((o ^ p, prior)).or_default() += 1;
                let e = examples.entry(o ^ p).or_default(); if e.len() < 6 { e.push((prior, a, b, o)); } }
        }}
    }
    println!("mul dl mismatches {total}");
    for ((x, pr), n) in &diff { println!("  xor {x:02x} prior {pr:02x}: {n}"); }
    for (x, v) in &examples { println!("  xor {x:02x} examples (prior,a,b,obs): {v:02x?}"); }
}
