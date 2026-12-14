//! Per-instruction cost of the packed record and the summary scan. Each
//! instruction of a stream is decoded repeatedly in isolation, so branch
//! history is warm: the result finds slow paths, such as general decoder
//! fallbacks, rather than measuring stream throughput.
//! Usage: profile FOLDER STREAM [TOP]
use std::hint::black_box;
use std::time::Instant;
use varcha::{Profile, x86};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = std::path::Path::new(&args[1]);
    let name = &args[2];
    let top: usize = args.get(3).map_or(40, |s| s.parse().unwrap());
    let bits = if name.ends_with("16") {
        16
    } else if name.ends_with("32") {
        32
    } else {
        64
    };
    let bytes = std::fs::read(dir.join(format!("{name}.bin"))).unwrap();
    let p = Profile { mode: bits, ..x86::DEFAULT };
    let d = x86::CompactDecoder::new(p).unwrap();
    let mut rows = Vec::new();
    let mut at = 0;
    const REPS: u32 = 400;
    while at < bytes.len() {
        let src = &bytes[at..];
        let inst = d.decode_inst(src, 0x1000, true).unwrap();
        let len = inst.len();
        let time = |f: &dyn Fn() -> u64| {
            let mut best = f64::MAX;
            for _ in 0..5 {
                let t = Instant::now();
                for _ in 0..REPS {
                    black_box(f());
                }
                best = best.min(t.elapsed().as_nanos() as f64 / f64::from(REPS));
            }
            best
        };
        let a = time(&|| black_box(d.decode_inst(black_box(src), 0x1000, true).unwrap()).ip());
        let s = time(&|| black_box(d.summary_at(black_box(src), 0x1000, 0, true).unwrap()).ip);
        if std::env::var_os("PROFILE_FULL").is_some() && a > 100.0 {
            let f = time(&|| u64::from(x86::decode(p, black_box(src), 0x1000, varcha::State::default(), true).unwrap().0.code));
            let (i, _) = x86::decode(p, src, 0x1000, varcha::State::default(), true).unwrap();
            let r = time(&|| x86::Inst::from_instruction(black_box(&i)).unwrap().ip());
            println!("{:02x?} {} inst {a:.1} summary {s:.1} full {f:.1} from_instruction {r:.1}", &bytes[at..at + len], inst.mnemonic());
        }
        rows.push((a, s, bytes[at..at + len].to_vec(), inst.mnemonic()));
        at += len;
    }
    let n = rows.len() as f64;
    let (sa, ss): (f64, f64) = rows.iter().fold((0.0, 0.0), |(x, y), r| (x + r.0, y + r.1));
    println!("{name}: {} instructions, mean isolated inst {:.2} ns, summary {:.2} ns", rows.len(), sa / n, ss / n);
    // Group by mnemonic and total cost.
    let mut by: std::collections::BTreeMap<&str, (usize, f64, f64, Vec<u8>)> = Default::default();
    for r in &rows {
        let e = by.entry(r.3).or_insert((0, 0.0, 0.0, r.2.clone()));
        e.0 += 1;
        e.1 += r.0;
        e.2 += r.1;
    }
    let mut v: Vec<_> = by.into_iter().collect();
    v.sort_by(|a, b| b.1.1.partial_cmp(&a.1.1).unwrap());
    println!("mnemonic,count,share_inst_ns,mean_inst,mean_summary,example");
    for (m, (c, a, s, ex)) in v.iter().take(top) {
        println!("{m},{c},{:.2},{:.1},{:.1},{:02x?}", a / n, a / *c as f64, s / *c as f64, ex);
    }
    // With PROFILE_SLOW=NS, also group the instructions slower than NS by
    // mnemonic and leading bytes up to the opcode, to find slow paths.
    if let Some(limit) = std::env::var("PROFILE_SLOW").ok().and_then(|s| s.parse::<f64>().ok()) {
        let mut slow: std::collections::BTreeMap<(String, Vec<u8>), (usize, f64)> = Default::default();
        for r in rows.iter().filter(|r| r.0 > limit) {
            let lead = r.2[..r.2.len().min(3)].to_vec();
            let e = slow.entry((r.3.to_string(), lead)).or_insert((0, 0.0));
            e.0 += 1;
            e.1 += r.0;
        }
        let mut v: Vec<_> = slow.into_iter().collect();
        v.sort_by(|a, b| b.1.1.partial_cmp(&a.1.1).unwrap());
        println!("slow,count,share_inst_ns,mean_inst,lead");
        for ((m, lead), (c, a)) in v.iter().take(top) {
            println!("{m},{c},{:.3},{:.1},{lead:02x?}", a / n, a / *c as f64);
        }
    }
}
