//! The length scan must report, at every position, the length or error of
//! `summary_at`: in long, 32- and 16-bit mode, under strict decoding, for
//! Knights Corner and with forced reserved NOPs, at the end of complete and
//! partial input, and for buffers of any size.
use varcha_core::*;
use varcha_x86::*;

/// Lengths of `summary_at` from `start`, and the error that stops them.
fn reference(
    d: &CompactDecoder,
    bytes: &[u8],
    start: usize,
    last: bool,
) -> (Vec<u8>, Option<Error>) {
    let (mut at, mut lens) = (start, Vec::new());
    while at < bytes.len() {
        // Lengths do not depend on the address.
        let ip = 0x7fff_fff0u64.wrapping_add(at as u64);
        match d.summary_at(&bytes[at..], ip, at, last) {
            Ok(s) => {
                lens.push(s.len as u8);
                at += s.len;
            }
            Err(e) => return (lens, Some(e)),
        }
    }
    (lens, None)
}

/// Scan `bytes` from `start` with a buffer of `size` lengths, as a caller
/// would: on to the end or the first error.
fn scan(
    d: &CompactDecoder,
    bytes: &[u8],
    start: usize,
    last: bool,
    size: usize,
) -> (Vec<u8>, Option<Error>) {
    let (mut position, mut lens) = (start, Vec::new());
    let mut out = vec![0xaa; size];
    loop {
        let before = position;
        match d.scan_lengths(bytes, &mut position, last, &mut out) {
            Ok(0) => {
                assert!(
                    position == bytes.len() || size == 0,
                    "stopped at {position}"
                );
                return (lens, None);
            }
            Ok(n) => {
                assert!(n <= size);
                let span: usize = out[..n].iter().map(|&l| usize::from(l)).sum();
                assert_eq!(position, before + span);
                lens.extend_from_slice(&out[..n]);
            }
            Err(e) => {
                assert_eq!(position, before, "a failure leaves the position");
                return (lens, Some(e));
            }
        }
    }
}

fn compare(d: &CompactDecoder, bytes: &[u8], what: &str) {
    for last in [true, false] {
        for start in [0, 1, 7] {
            if start > bytes.len() {
                continue;
            }
            let want = reference(d, bytes, start, last);
            for size in [1, 3, 17, 64, 300, 2000] {
                assert_eq!(
                    scan(d, bytes, start, last, size),
                    want,
                    "{what}: mode {} start {start} last {last} buffer {size}",
                    d.profile().mode
                );
            }
        }
    }
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn byte(&mut self) -> u8 {
        self.next() as u8
    }
}

/// Leads that start the heads each reader handles: REX, escapes, vector
/// leads, prefixes and common opcodes.
const LEADS: &[&[u8]] = &[
    &[0x48],
    &[0x4c],
    &[0x41],
    &[0x0f],
    &[0x48, 0x0f],
    &[0x66],
    &[0x66, 0x0f],
    &[0x66, 0x48],
    &[0xf3, 0x0f],
    &[0xf2, 0x0f],
    &[0xf0],
    &[0xc5],
    &[0xc4],
    &[0x62],
    &[0x8f],
    &[0xd5],
    &[0x67],
    &[0x2e],
    &[0x64],
    &[0x89],
    &[0x8b],
    &[0x8d],
    &[0xe8],
    &[0xc3],
    &[0x90],
    &[0x83],
    &[0xf6],
    &[0xf7],
    &[0xb8],
    &[0x0f, 0x1f],
];

/// Leads of plain heads, which the chains measure, so that a stream of
/// them is scanned by the chains rather than the summary reader alone.
const PLAIN: &[&[u8]] = &[
    &[0x48],
    &[0x4c],
    &[0x41],
    &[0x0f],
    &[0x48, 0x0f],
    &[0x89],
    &[0x8b],
    &[0x8d],
    &[0xe8],
    &[0xc3],
    &[0x83],
    &[0xf6],
    &[0xf7],
    &[0xb8],
    &[0x0f, 0x1f],
    &[0x50],
    &[0x74],
];

/// A stream of instructions that `summary_at` accepts, drawn from random
/// windows with the leads above, with an occasional undecodable byte.
fn corpus(d: &CompactDecoder, r: &mut Random, len: usize) -> Vec<u8> {
    corpus_of(d, r, len, LEADS)
}

/// As `corpus`, mostly from plain leads.
fn plain_corpus(d: &CompactDecoder, r: &mut Random, len: usize) -> Vec<u8> {
    corpus_of(d, r, len, PLAIN)
}

fn corpus_of(d: &CompactDecoder, r: &mut Random, len: usize, leads: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    while out.len() < len {
        let lead = if r.next().is_multiple_of(32) {
            LEADS[(r.next() % LEADS.len() as u64) as usize]
        } else {
            leads[(r.next() % leads.len() as u64) as usize]
        };
        let mut w = [0u8; 16];
        for b in &mut w {
            *b = r.byte();
        }
        w[..lead.len()].copy_from_slice(lead);
        match d.summary_at(&w, 0, 0, true) {
            Ok(s) => out.extend_from_slice(&w[..s.len]),
            Err(_) if r.next().is_multiple_of(16) => out.push(w[0]),
            Err(_) => {}
        }
    }
    out
}

fn profiles() -> Vec<Profile> {
    let mut out = Vec::new();
    for mode in [64, 32, 16] {
        let p = Profile { mode, ..DEFAULT };
        out.push(p);
        out.push(p.with_options(p.options | STRICT_ENCODING));
    }
    out.push(DEFAULT.with_extensions_1(DEFAULT.extensions_1 | KNC));
    out.push(DEFAULT.with_extensions_1(DEFAULT.extensions_1 | FORCE_RESERVED_NOP));
    out
}

#[test]
fn scan_matches_summaries_on_decodable_streams() {
    let mut r = Random(0x9e37_79b9_7f4a_7c15);
    for p in profiles() {
        let d = CompactDecoder::new(p).unwrap();
        for len in [0, 1, 15, 16, 17, 100, 600, 5000] {
            for (what, bytes) in [
                ("corpus", corpus(&d, &mut r, len)),
                ("plain corpus", plain_corpus(&d, &mut r, len)),
            ] {
                compare(&d, &bytes, what);
                // The same with its last instruction cut.
                if bytes.len() > 2 {
                    compare(&d, &bytes[..bytes.len() - 1], what);
                }
            }
        }
    }
}

// Long plain streams, mostly scanned by whole blocks of the chains.
#[test]
fn scan_matches_summaries_on_long_plain_streams() {
    let mut r = Random(0x1234_5678_9abc_def1);
    for p in profiles() {
        let d = CompactDecoder::new(p).unwrap();
        let bytes = plain_corpus(&d, &mut r, 60_000);
        let want = reference(&d, &bytes, 0, true);
        for size in [100, 1000, 70_000] {
            assert_eq!(
                scan(&d, &bytes, 0, true, size),
                want,
                "mode {} buffer {size}",
                p.mode
            );
        }
    }
}

#[test]
fn scan_matches_summaries_on_random_bytes() {
    let mut r = Random(0x2545_f491_4f6c_dd1d);
    for p in profiles() {
        let d = CompactDecoder::new(p).unwrap();
        for len in [5, 40, 700, 3000] {
            let bytes: Vec<u8> = (0..len).map(|_| r.byte()).collect();
            compare(&d, &bytes, "random");
        }
    }
}

// Plain code long enough for whole blocks, with heads the chains cannot
// measure and vector heads among them, and the arguments' edge cases.
#[test]
fn scan_edges() {
    let d = CompactDecoder::new(DEFAULT).unwrap();
    let mut code = Vec::new();
    for k in 0..3000 {
        code.extend_from_slice(match k % 11 {
            0 => &[0x48, 0x8b, 0x44, 0x24, 0x20],
            1 => &[0x66, 0x89, 0x07],
            2 => &[0xc5, 0xfc, 0x58, 0xc1],
            3 => &[0xf0, 0xff, 0x4f, 0x08],
            4 => &[0x0f, 0x1f, 0x44, 0x00, 0x00],
            5 => &[0x41, 0x90],
            6 => &[0x8d, 0xc0],
            7 => &[0xf6, 0x45, 0x10, 0x01],
            8 => &[0x48, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8],
            9 => &[0x62, 0xf1, 0x7c, 0x48, 0x58, 0xc1],
            _ => &[0xe8, 0, 0, 0, 0],
        });
    }
    compare(&d, &code, "mixed heads");
    let (mut position, mut out) = (0, [0u8; 4]);
    assert_eq!(d.scan_lengths(&code, &mut position, true, &mut []), Ok(0));
    position = code.len() + 1;
    assert_eq!(
        d.scan_lengths(&code, &mut position, true, &mut out),
        Err(Error::Range)
    );
    position = code.len();
    assert_eq!(d.scan_lengths(&code, &mut position, true, &mut out), Ok(0));
    // A cut instruction after some lengths: those first, then the error.
    let cut = [0x90, 0x90, 0xe8, 0x00];
    position = 0;
    assert_eq!(d.scan_lengths(&cut, &mut position, true, &mut out), Ok(2));
    assert_eq!(position, 2);
    assert_eq!(
        d.scan_lengths(&cut, &mut position, true, &mut out),
        Err(Error::Truncated)
    );
    assert_eq!(
        d.scan_lengths(&cut, &mut position, false, &mut out),
        Err(Error::NeedMore(3))
    );
    assert_eq!(position, 2);
}
