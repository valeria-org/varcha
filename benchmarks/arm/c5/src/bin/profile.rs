//! Per-word cost of one Varcha job on a stream, grouped by mnemonic. Each
//! word is processed repeatedly in isolation, so branch history is warm:
//! the result finds slow paths rather than measuring stream throughput.
//!
//! Usage: profile DIR STREAM [JOB] [TOP] [kind]
//! JOB is compact, ops, expand, print or inst (default compact); inst
//! decodes the owned record and prints it with `format_inst`. With `kind` the
//! rows group by the record's internal layout kind instead of the mnemonic.
//! A numeric last argument keeps only words of that layout kind.
use std::collections::BTreeMap;
use std::hint::black_box;
use std::time::Instant;
use varcha_a64_c5::{BASE, FULL};
use varcha_arm::{CompactDecoder, format, format_inst};
use varcha_core::{State, Syntax};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = std::path::Path::new(&args[1]);
    let name = &args[2];
    let job = args.get(3).map_or("compact", String::as_str);
    let top: usize = args.get(4).map_or(30, |s| s.parse().unwrap());
    let bytes = std::fs::read(dir.join(format!("{name}.bin")))
        .or_else(|_| std::fs::read(dir.join(format!("{name}.raw"))))
        .unwrap();
    let d = CompactDecoder::new(FULL).unwrap();
    let mut text = String::new();
    let by_kind = args.get(5).is_some_and(|a| a == "kind");
    let only: Option<u64> = args.get(5).and_then(|a| a.parse().ok());
    let mut groups: BTreeMap<String, (f64, usize)> = BTreeMap::new();
    let mut total = 0.0;
    const REPS: u32 = 200;
    for (k, word) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let ip = BASE + 4 * k as u64;
        let Ok((v, _)) = d.read(word, ip, State::default(), true) else {
            continue;
        };
        if only.is_some_and(|k| v.to_inst().to_bits()[3] & 0xff != k) {
            continue;
        }
        let key = if by_kind {
            format!("kind {}", v.to_inst().to_bits()[3] & 0xff)
        } else {
            v.mnemonic().to_string()
        };
        let mut best = f64::MAX;
        for _ in 0..3 {
            let t = Instant::now();
            for _ in 0..REPS {
                let (v, _) = d.read(black_box(word), ip, State::default(), true).unwrap();
                match job {
                    "ops" => {
                        black_box(v.operands());
                    }
                    "expand" => {
                        black_box(v.expand());
                    }
                    "print" => {
                        text.clear();
                        format(&v.expand(), Syntax::Default, &mut text).unwrap();
                        black_box(&text);
                    }
                    "inst" => {
                        text.clear();
                        format_inst(&v.to_inst(), FULL, &mut text).unwrap();
                        black_box(&text);
                    }
                    _ => {
                        black_box(&v);
                    }
                }
            }
            best = best.min(t.elapsed().as_nanos() as f64 / f64::from(REPS));
        }
        total += best;
        let g = groups.entry(key).or_default();
        g.0 += best;
        g.1 += 1;
    }
    let n: usize = groups.values().map(|g| g.1).sum();
    println!(
        "{name} {job}: {n} words, mean {:.2} ns warm",
        total / n as f64
    );
    let mut rows: Vec<_> = groups.into_iter().collect();
    rows.sort_by(|a, b| b.1.0.partial_cmp(&a.1.0).unwrap());
    println!("mnemonic,words,mean_ns,share");
    for (m, (t, c)) in rows.iter().take(top) {
        println!("{m},{c},{:.1},{:.1}%", t / *c as f64, 100.0 * t / total);
    }
}
