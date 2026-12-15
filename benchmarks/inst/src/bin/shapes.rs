//! Cost of single instruction shapes. Each argument is the hex encoding of
//! one instruction, repeated to fill a stream, so the branch predictor and
//! caches are warm and the timing measures the code path of that shape:
//! the `inst-next` cursor, the summary scan and iced on the same stream.
//! Usage: shapes MODE HEX...
use std::hint::black_box;
use std::time::Instant;
use varcha::{Profile, x86};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn ip(bits: u32) -> u64 {
    match bits {
        16 => 0x1000,
        32 => 0x40_1000,
        _ => 0x1_4000_1000,
    }
}

// One loop per mode, with the mode as a constant, as in the main benchmark.
fn inst_next(bytes: &[u8], bits: u32) -> u64 {
    #[inline(never)]
    fn long(bytes: &[u8]) -> u64 {
        inst_next_in(bytes, 64)
    }
    #[inline(never)]
    fn protected(bytes: &[u8]) -> u64 {
        inst_next_in(bytes, 32)
    }
    #[inline(never)]
    fn real(bytes: &[u8]) -> u64 {
        inst_next_in(bytes, 16)
    }
    match bits {
        16 => real(bytes),
        32 => protected(bytes),
        _ => long(bytes),
    }
}

#[inline(always)]
fn inst_next_in(bytes: &[u8], bits: u32) -> u64 {
    let d = x86::CompactDecoder::new(Profile { mode: bits, ..x86::DEFAULT }).unwrap();
    let (mut at, mut ip, mut sum) = (0usize, ip(bits), 0u64);
    while at < bytes.len() {
        let v = d.decode_inst_next(bytes, &mut at, &mut ip, true).unwrap();
        sum = sum.wrapping_add(at as u64 ^ u64::from(v.code()));
        black_box(&v);
    }
    sum
}

fn summary(bytes: &[u8], bits: u32) -> u64 {
    #[inline(never)]
    fn long(bytes: &[u8]) -> u64 {
        summary_in(bytes, 64)
    }
    #[inline(never)]
    fn protected(bytes: &[u8]) -> u64 {
        summary_in(bytes, 32)
    }
    #[inline(never)]
    fn real(bytes: &[u8]) -> u64 {
        summary_in(bytes, 16)
    }
    match bits {
        16 => real(bytes),
        32 => protected(bytes),
        _ => long(bytes),
    }
}

#[inline(always)]
fn summary_in(bytes: &[u8], bits: u32) -> u64 {
    let d = x86::CompactDecoder::new(Profile { mode: bits, ..x86::DEFAULT }).unwrap();
    let (mut at, mut ip, mut sum) = (0usize, ip(bits), 0u64);
    while at < bytes.len() {
        let v = d.summary_at(&bytes[at..], ip, at, true).unwrap();
        let len = v.len;
        sum = sum.wrapping_add((at + len) as u64 ^ u64::from(v.code) ^ u64::from(v.available));
        black_box(&v);
        at += len;
        ip += len as u64;
    }
    sum
}

// The length scan, `scan_lengths` into a reused buffer, as the main
// benchmark's `lengths` job.
#[inline(never)]
fn lengths(bytes: &[u8], bits: u32) -> u64 {
    let d = x86::CompactDecoder::new(Profile { mode: bits, ..x86::DEFAULT }).unwrap();
    let mut out = [0u8; 1024];
    let (mut at, mut sum) = (0usize, 0u64);
    while at < bytes.len() {
        let n = d.scan_lengths(bytes, &mut at, true, &mut out).unwrap();
        for &l in &out[..n] {
            sum = sum.wrapping_add(u64::from(l));
        }
        black_box(&out);
    }
    sum ^ at as u64
}

// The facade record cursor, `CompactStream::try_record`, in one loop for
// every mode as in the main benchmark's `stream` job.
#[inline(never)]
fn stream(bytes: &[u8], bits: u32) -> u64 {
    let d = x86::CompactDecoder::new(Profile { mode: bits, ..x86::DEFAULT }).unwrap();
    let mut st = varcha::CompactStream::with_ip(&d, bytes, ip(bits));
    let mut sum = 0u64;
    while let Some(v) = st.try_record().unwrap() {
        sum = sum.wrapping_add(st.position() as u64 ^ u64::from(v.code()));
        black_box(&v);
    }
    sum
}

#[inline(never)]
fn iced(bytes: &[u8], bits: u32) -> u64 {
    let mut d = iced::Decoder::with_ip(bits, bytes, ip(bits), iced::DecoderOptions::NONE);
    let mut i = iced::Instruction::default();
    let mut sum = 0u64;
    while d.can_decode() {
        d.decode_out(&mut i);
        sum = sum.wrapping_add(d.position() as u64 ^ i.code() as u64);
        black_box(&i);
    }
    sum
}

fn time(n: usize, f: &dyn Fn() -> u64) -> f64 {
    let mut v = Vec::new();
    for _ in 0..9 {
        let t = Instant::now();
        let mut acc = 0u64;
        for _ in 0..200 {
            acc = acc.wrapping_add(f());
        }
        black_box(acc);
        v.push(t.elapsed().as_nanos() as f64 / (200 * n) as f64);
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let bits: u32 = args[1].parse().unwrap();
    let d = x86::CompactDecoder::new(Profile { mode: bits, ..x86::DEFAULT }).unwrap();
    println!("shape,mnemonic,inst_next,summary,iced");
    for h in &args[2..] {
        // `@FILE` times a saved stream instead of one repeated shape.
        // `@FILE:BYTES` keeps the instructions that start in the first BYTES.
        let (bytes, n) = if let Some(path) = h.strip_prefix('@') {
            let (path, limit) = match path.rsplit_once(':') {
                Some((p, l)) if !l.contains('\\') => (p, l.parse().unwrap()),
                _ => (path, usize::MAX),
            };
            let mut bytes = std::fs::read(path).unwrap();
            let (mut at, mut ip, mut n) = (0, ip(bits), 0);
            while at < bytes.len() && at < limit {
                d.decode_inst_next(&bytes, &mut at, &mut ip, true).unwrap();
                n += 1;
            }
            bytes.truncate(at);
            eprintln!("records {n}");
            (bytes, n)
        } else {
            let one = hex(h);
            let bytes: Vec<u8> = one.iter().copied().cycle().take(one.len() * 1000).collect();
            let i = d.decode_inst(&bytes, ip(bits), true).unwrap();
            assert_eq!(i.len(), one.len(), "{h}");
            (bytes, 1000)
        };
        // `SHAPES_COUNT=JOB[:PASSES]` runs only that job, PASSES times
        // (default 200), for counting executed instructions: the
        // difference between two pass counts, divided by the passes and
        // the records, is the job's instructions per record.
        if let Ok(job) = std::env::var("SHAPES_COUNT") {
            let (job, passes) = match job.split_once(':') {
                Some((j, p)) => (j.to_string(), p.parse().unwrap()),
                None => (job, 200usize),
            };
            let f: fn(&[u8], u32) -> u64 = match job.as_str() {
                "inst-next" => inst_next,
                "summary" => summary,
                "iced" => iced,
                "stream" => stream,
                "lengths" => lengths,
                _ => panic!("SHAPES_COUNT: inst-next, summary, lengths, stream or iced"),
            };
            let mut acc = 0u64;
            for _ in 0..passes {
                acc = acc.wrapping_add(f(black_box(&bytes), bits));
            }
            println!("{h},{job},{n},{passes},{acc}");
            continue;
        }
        let i = d.decode_inst(&bytes, ip(bits), true).unwrap();
        let a = time(n, &|| inst_next(black_box(&bytes), bits));
        let s = time(n, &|| summary(black_box(&bytes), bits));
        let c = time(n, &|| iced(black_box(&bytes), bits));
        println!("{h},{},{a:.2},{s:.2},{c:.2}", i.mnemonic());
    }
}
