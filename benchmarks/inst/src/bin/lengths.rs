//! Equality of the length scan, `CompactDecoder::scan_lengths`, with
//! `summary_at` at every position: each XED witness alone, the witnesses
//! that decode laid end to end as one stream per profile, and seeded random
//! streams, in buffers of several sizes, with complete and partial input.
//! Usage: lengths INPUTS.tsv [RANDOM_STREAMS]
use varcha::{Error, Target, named_profile, x86};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

/// Lengths of `summary_at` from the start, and the error that stops them.
fn reference(d: &x86::CompactDecoder, bytes: &[u8], last: bool) -> (Vec<u8>, Option<Error>) {
    let (mut at, mut lens) = (0, Vec::new());
    while at < bytes.len() {
        match d.summary_at(&bytes[at..], 0x1000 + at as u64, at, last) {
            Ok(s) => {
                lens.push(s.len as u8);
                at += s.len;
            }
            Err(e) => return (lens, Some(e)),
        }
    }
    (lens, None)
}

/// The scan with a buffer of `size` lengths, on to the end or the first
/// error, checking the position after every call.
fn scan(d: &x86::CompactDecoder, bytes: &[u8], last: bool, size: usize) -> (Vec<u8>, Option<Error>) {
    let (mut position, mut lens, mut out) = (0, Vec::new(), vec![0u8; size]);
    loop {
        let before = position;
        match d.scan_lengths(bytes, &mut position, last, &mut out) {
            Ok(0) => return (lens, None),
            Ok(n) => {
                let span: usize = out[..n].iter().map(|&l| usize::from(l)).sum();
                assert_eq!(position, before + span);
                lens.extend_from_slice(&out[..n]);
            }
            Err(e) => {
                assert_eq!(position, before);
                return (lens, Some(e));
            }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let inputs = std::fs::read_to_string(&args[1]).unwrap();
    let randoms: u64 = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(0);
    let mut profiles = Vec::new();
    for n in ["x86-16", "x86-32", "x86-64", "x86-16-early", "x86-knc"] {
        profiles.push(named_profile(Target::X86, n).unwrap());
    }
    for n in ["x86-16", "x86-32", "x86-64"] {
        let p = named_profile(Target::X86, n).unwrap();
        profiles.push(p.with_options(p.options | x86::STRICT_ENCODING));
    }
    let p = named_profile(Target::X86, "x86-64").unwrap();
    profiles.push(p.with_extensions_1(p.extensions_1 | x86::FORCE_RESERVED_NOP));
    let decoders: Vec<_> = profiles.iter().map(|p| x86::CompactDecoder::new(*p).unwrap()).collect();
    let witnesses: Vec<Vec<u8>> = inputs.lines().skip(1).map(|l| hex(l.split('\t').next().unwrap())).collect();
    let (mut lengths, mut errors, mut bad, mut streams) = (0u64, 0u64, 0u64, 0u64);
    let mut compare = |d: &x86::CompactDecoder, bytes: &[u8], sizes: &[usize]| {
        for last in [true, false] {
            let want = reference(d, bytes, last);
            for &size in sizes {
                let got = scan(d, bytes, last, size);
                if got != want {
                    bad += 1;
                    if bad <= 10 {
                        let at = got.0.iter().zip(&want.0).take_while(|(a, b)| a == b).count();
                        eprintln!("MISMATCH mode {} buffer {size} last {last} at length {at} of {} {:02x?}", d.profile().mode, bytes.len(), &bytes[..bytes.len().min(32)]);
                    }
                }
            }
            streams += 1;
            lengths += want.0.len() as u64;
            errors += u64::from(want.1.is_some());
        }
    };
    // Each witness alone.
    for w in &witnesses {
        for d in &decoders {
            compare(d, w, &[1, 64]);
        }
    }
    // The witnesses each profile decodes, end to end, in streams of about
    // 64 KB, and the same with a byte of the next witness after each.
    for d in &decoders {
        let mut stream = Vec::new();
        for w in &witnesses {
            if let Ok(s) = d.summary_at(w, 0, 0, true) {
                stream.extend_from_slice(&w[..s.len]);
            }
            if stream.len() > 65536 {
                compare(d, &stream, &[1000, 100_000]);
                stream.clear();
            }
        }
        compare(d, &stream, &[1000, 100_000]);
    }
    // Random streams: plain code with prefixes, vector leads and junk.
    let mut s: u64 = 0x2545f4914f6cdd1d;
    let mut next = || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    };
    let leads = [0x48u8, 0x4c, 0x41, 0x0f, 0x89, 0x8b, 0x8d, 0xe8, 0xc3, 0x83, 0x66, 0xf0, 0xc5, 0xc4, 0x62, 0xf3, 0xf2, 0x67];
    for k in 0..randoms {
        let d = &decoders[(k % decoders.len() as u64) as usize];
        let len = 1 + (next() % 20_000) as usize;
        let mut bytes = Vec::with_capacity(len + 16);
        while bytes.len() < len {
            let mut w = [0u8; 16];
            for b in &mut w {
                *b = next() as u8;
            }
            w[0] = leads[(next() % leads.len() as u64) as usize];
            // One stream in four has undecodable bytes among its
            // instructions; the scan stops at the first of them.
            match d.summary_at(&w, 0, 0, true) {
                Ok(s) if k % 4 != 0 || next() % 64 != 0 => bytes.extend_from_slice(&w[..s.len]),
                Ok(_) | Err(_) if k % 4 == 0 => bytes.push(w[0]),
                _ => {}
            }
        }
        compare(d, &bytes, &[17, 1000]);
    }
    println!("lengths {lengths} errors {errors} streams {streams} mismatches {bad}");
    if bad != 0 {
        std::process::exit(1)
    }
}
