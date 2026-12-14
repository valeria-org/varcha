//! Independent, non-shipping Arm revision comparison. Source bytes are data only.
#[cfg(asimd)]
mod asimd;
#[cfg(fp_transfers)]
mod fp_transfers;
#[cfg(integers)]
mod integers;
#[cfg(scalar_fp)]
mod scalar_fp;
#[cfg(all(with_format, not(decode_only)))]
mod stages;
#[cfg(transfers)]
mod transfers;
use current::{A64, CompactDecoder};
use std::{collections::BTreeMap, env, fs, hint::black_box, path::Path, time::Instant};
use varcha_core::{Error, Instruction, Profile, State, Summary};

#[derive(Default, Debug)]
struct Counts {
    cases: usize,
    ok: usize,
    unavailable: usize,
}
fn compare(counts: &mut Counts, p: Profile, b: &[u8], ip: u64, s: State, last: bool) {
    assert_eq!(p.mode, 64);
    counts.cases += 1;
    let position = usize::MAX.wrapping_sub(counts.cases);
    let old = archived::decode(p, b, ip, s, last);
    let full = current::decode(p, b, ip, s, last);
    assert_eq!(full, old, "full {p:?} {b:02x?} {ip:#x} {s:?} final={last}");
    let d = match CompactDecoder::new(p) {
        Ok(d) => d,
        Err(e) => {
            assert_eq!(e, Error::Profile);
            assert_eq!(old, Err(e));
            return;
        }
    };
    assert_eq!(d.profile(), p);
    #[cfg(compact_baseline)]
    {
        let prior = archived::CompactDecoder::new(p).unwrap();
        assert_eq!(
            prior.scan(b, ip, s, position, last),
            old.map(|(i, next)| (Summary::from_instruction(&i, position), next))
        );
        assert_eq!(
            prior
                .read(b, ip, s, last)
                .map(|(i, next)| (i.expand(), next)),
            old
        );
    }
    let read = d.read(b, ip, s, last);
    let scan = d.scan(b, ip, s, position, last);
    let expected = old.map(|(i, next)| (Summary::from_instruction(&i, position), next));
    assert_eq!(
        scan, expected,
        "scan {p:?} {b:02x?} {ip:#x} {s:?} final={last}"
    );
    match old {
        Ok((i, next)) => {
            counts.ok += 1;
            counts.unavailable += usize::from(!i.available);
            assert_eq!(s, State::default());
            assert_eq!(next, s);
            let (v, after) = read.unwrap();
            assert_eq!(after, next);
            assert_eq!(v.state(), s);
            assert_eq!(v.bytes(), i.bytes);
            assert_eq!(v.bytes().as_ptr(), b.as_ptr());
            assert_eq!(v.len(), i.bytes.len());
            assert!(!v.is_empty());
            assert_eq!(v.profile(), &p);
            assert_eq!(v.summary(position), expected.unwrap().0);
            assert_eq!(v.ip(), i.ip);
            assert_eq!(v.code(), i.code);
            assert_eq!(v.modifiers(), i.modifiers);
            assert_eq!(v.flow(), i.flow);
            assert_eq!(v.is_available(), i.available);
            assert_eq!(v.mnemonic(), i.mnemonic);
            assert_eq!(v.operands(), i.operands);
            let expanded = v.expand();
            assert_eq!(
                expanded, i,
                "expand {p:?} {b:02x?} {ip:#x} {s:?} final={last}"
            );
            assert_eq!(expanded.bytes.as_ptr(), b.as_ptr());
            assert_eq!(d.read(i.bytes, ip, s, !last), read);
        }
        Err(e) => assert_eq!(
            read,
            Err(e),
            "read {p:?} {b:02x?} {ip:#x} {s:?} final={last}"
        ),
    }
}

fn random(seed: &mut u64) -> u32 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    (*seed >> 21) as u32
}
fn regression() {
    let mut c = Counts::default();
    let mut seed = 0x7661_7263_6861_0040;
    let empty = State::default();
    let wide = A64.with_extensions(current::ext::MASK).with_options(
        current::SVE2
            | current::SME2
            | current::FP16
            | current::LSE128
            | current::CRYPTO_EXT
            | current::MTE2
            | current::PAUTH_LR
            | current::HBC
            | current::CMPBR
            | current::CRC32
            | current::CSSC
            | current::FLAGM2,
    );
    assert!(CompactDecoder::new(wide).is_ok());
    for high in 0..=u16::MAX {
        let w = u32::from(high) << 16;
        for lo in [0, 0xffff, 0x7c00, random(&mut seed) & 65535] {
            for p in [A64, wide] {
                compare(
                    &mut c,
                    p,
                    &(w | lo).to_le_bytes(),
                    u64::MAX - 3,
                    empty,
                    true,
                );
            }
        }
    }
    for i in 0..1_048_576 {
        let w = random(&mut seed);
        let b = w.to_le_bytes();
        let ip = u64::from(random(&mut seed) & !3);
        let p = [
            A64,
            wide,
            current::APPLE_M1_MAX,
            A64.with_options(current::NO_FP | current::NO_ASIMD),
        ][i % 4];
        compare(&mut c, p, &b, ip << 32 | ip, empty, i % 3 == 0);
    }
    // Known and unassigned PSTATE selectors, including Should-Be-Zero
    // bits in CFINV, XAFLAG and AXFLAG on both feature paths.
    for p in [A64, wide] {
        for a in 0u32..8 {
            for b in 0..8 {
                for crm in 0..16 {
                    let word = 0xd500_401f | a << 16 | crm << 8 | b << 5;
                    compare(&mut c, p, &word.to_le_bytes(), 0, empty, true);
                }
            }
        }
    }
    // Address and context error ordering, including malformed A64 profiles.
    for p in [
        A64,
        wide,
        A64.with_options(1), // Reserved legacy big-endian bit.
        A64.with_extensions_hi(1),
        A64.with_extensions_2(1),
    ] {
        for ip in [0, 1, 2, 3, 4, 0xffff_ffff, 0x1_0000_0000, u64::MAX - 3] {
            for s in [
                empty,
                State { a: 8, b: 0 },
                State { a: u64::MAX, b: 0 },
                State { a: 0, b: 5 },
            ] {
                for b in [[0xff; 4], [0u8; 4], [0, 0xf0, 0, 0xf8]] {
                    for n in 0..=4 {
                        for last in [true, false] {
                            compare(&mut c, p, &b[..n], ip, s, last);
                        }
                    }
                }
            }
        }
    }
    // All logical mask selectors at both widths and all four operations.
    for op in 0u32..8 {
        for mask in 0u32..8192 {
            let w = (op << 29) | 0x1200_03ff | (mask << 10);
            compare(&mut c, A64, &w.to_le_bytes(), 0, empty, true);
        }
    }
    // Vendor and extension profiles, including AMX register selectors.
    for p in [A64, current::APPLE_M1_MAX, wide] {
        for selector in 0..1024 {
            compare(
                &mut c,
                p,
                &(0x0020_1000u32 | selector).to_le_bytes(),
                0,
                empty,
                true,
            );
        }
        for w in [
            0x04a0_3000u32,
            0xc008_00ff,
            0xd503_233f,
            0x9100_43ff,
            0xf980_0000,
            0x5400_001e,
            0x8b21_6400,
        ] {
            for n in 0..=4 {
                for last in [true, false] {
                    compare(&mut c, p, &w.to_le_bytes()[..n], 0, empty, last);
                }
            }
        }
    }

    println!("A64 selector, random, profile and state matrices {c:?}");
}

struct Stream {
    name: String,
    bytes: Vec<u8>,
    names: Vec<String>,
}
impl Stream {
    fn load(dir: &Path, name: &str) -> Self {
        let bytes = fs::read(dir.join(format!("{name}.bin"))).unwrap();
        let names = fs::read_to_string(dir.join(format!("{name}.names")))
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert!(!bytes.is_empty() && bytes.len() == names.len() * 4);
        Self {
            name: name.to_string(),
            bytes,
            names,
        }
    }
    fn check(&self) {
        let mut c = Counts::default();
        let mut diff = BTreeMap::new();
        let mut unsupported = BTreeMap::new();
        for (row, (b, mc)) in self.bytes.chunks_exact(4).zip(&self.names).enumerate() {
            let ip = (row * 4) as u64;
            let state = State::default();
            for end in 0..=4 {
                for last in [true, false] {
                    compare(&mut c, A64, &b[..end], ip, state, last);
                }
            }
            match current::decode(A64, b, ip, state, true) {
                Ok((i, _)) => {
                    assert!(i.available && i.bytes.len() == 4);
                    #[cfg(with_format)]
                    {
                        let mut rendered = String::new();
                        let mut original = String::new();
                        current::format(&i, varcha_core::Syntax::Default, &mut rendered).unwrap();
                        archived::format(&i, varcha_core::Syntax::Default, &mut original).unwrap();
                        assert_eq!(rendered, original, "changed text at {ip:#x}: {b:02x?}");
                        let name = rendered.split_whitespace().next().unwrap();
                        if name != mc && mc != i.mnemonic {
                            *diff.entry((mc, i.mnemonic, name.to_string())).or_insert(0) += 1;
                        }
                        let mut dst = [0; 4];
                        assert_eq!(
                            current::encode(&i, ip, &mut dst),
                            Ok(4),
                            "encode at {ip:#x} {b:02x?} {name:?}"
                        );
                        assert_eq!(dst, b, "bytes at {ip:#x}");
                        let mut prior = [0; 4];
                        assert_eq!(archived::encode(&i, ip, &mut prior), Ok(4));
                        assert_eq!(prior, dst);
                    }
                    #[cfg(not(with_format))]
                    if mc != i.mnemonic {
                        *diff.entry((mc, i.mnemonic)).or_insert(0) += 1;
                    }
                }
                Err(e) => {
                    *unsupported.entry((mc, format!("{e:?}"))).or_insert(0) += 1;
                }
            }
        }
        println!(
            "{} {c:?} LLVM spelling differences {diff:?}, errors {unsupported:?}",
            self.name
        );
        assert!(unsupported.is_empty());
        #[cfg(with_format)]
        assert!(diff.is_empty());
        for &engine in ENGINES {
            let mut end = 0;
            engine.walk::<true>(&self.bytes, |at, _| {
                end += 4;
                assert_eq!(at, end, "{engine:?} {} at {at:#x}", self.name);
            });
            assert_eq!(end, self.bytes.len());
        }
    }
}

#[derive(Copy, Clone, Debug)]
enum Engine {
    Archived,
    Full,
    #[cfg(compact_baseline)]
    ArchivedCompact,
    #[cfg(compact_baseline)]
    ArchivedExpand,
    #[cfg(compact_baseline)]
    ArchivedScan,
    Compact,
    Expand,
    Scan,
    #[cfg(farm)]
    Farm,
}
const ENGINES: &[Engine] = &[
    Engine::Archived,
    Engine::Full,
    #[cfg(compact_baseline)]
    Engine::ArchivedCompact,
    #[cfg(compact_baseline)]
    Engine::ArchivedExpand,
    #[cfg(compact_baseline)]
    Engine::ArchivedScan,
    Engine::Compact,
    Engine::Expand,
    Engine::Scan,
    #[cfg(farm)]
    Engine::Farm,
];

impl Engine {
    fn walk<const EXPOSE: bool>(self, b: &[u8], mut emit: impl FnMut(usize, u32)) {
        let mut at = 0;
        let mut state = State::default();
        // Use the identical consumer for the two separately compiled decoder types.
        macro_rules! walk {
            (Compact, $decoder:ty) => {{
                let d = <$decoder>::new(A64).unwrap();
                while at < b.len() {
                    let (i, s) = d.read(&b[at..], at as u64, state, true).unwrap();
                    assert!(i.is_available());
                    state = s;
                    at += i.len();
                    if EXPOSE {
                        black_box(&i);
                    }
                    emit(at, i.code());
                }
            }};
            (Expand, $decoder:ty) => {{
                let d = <$decoder>::new(A64).unwrap();
                while at < b.len() {
                    let (v, s) = d.read(&b[at..], at as u64, state, true).unwrap();
                    let i = v.expand();
                    assert!(i.available);
                    state = s;
                    at += i.bytes.len();
                    if EXPOSE {
                        black_box(&i);
                    }
                    emit(at, i.code);
                }
            }};
            (Scan, $decoder:ty) => {{
                let d = <$decoder>::new(A64).unwrap();
                while at < b.len() {
                    let (i, s) = d.scan(&b[at..], at as u64, state, at, true).unwrap();
                    assert!(i.available);
                    state = s;
                    at += i.len;
                    if EXPOSE {
                        black_box(&i);
                    }
                    emit(at, i.code);
                }
            }};
        }
        match self {
            Engine::Archived => {
                while at < b.len() {
                    let (i, s) = archived::decode(A64, &b[at..], at as u64, state, true).unwrap();
                    assert!(i.available);
                    state = s;
                    at += i.bytes.len();
                    if EXPOSE {
                        black_box(&i);
                    }
                    emit(at, i.code);
                }
            }
            Engine::Full => {
                while at < b.len() {
                    let (i, s) = current::decode(A64, &b[at..], at as u64, state, true).unwrap();
                    assert!(i.available);
                    state = s;
                    at += i.bytes.len();
                    if EXPOSE {
                        black_box(&i);
                    }
                    emit(at, i.code);
                }
            }
            #[cfg(compact_baseline)]
            Engine::ArchivedCompact => walk!(Compact, archived::CompactDecoder),
            Engine::Compact => walk!(Compact, CompactDecoder),
            #[cfg(compact_baseline)]
            Engine::ArchivedExpand => walk!(Expand, archived::CompactDecoder),
            Engine::Expand => walk!(Expand, CompactDecoder),
            #[cfg(compact_baseline)]
            Engine::ArchivedScan => walk!(Scan, archived::CompactDecoder),
            Engine::Scan => walk!(Scan, CompactDecoder),
            #[cfg(farm)]
            Engine::Farm => {
                let mut d = farm::Decoder::new(b, 0, farm::DecoderOptions::NONE);
                while d.can_decode() {
                    let i = d.decode();
                    assert!(
                        !i.is_invalid(),
                        "fARM64 rejected at {:#x}",
                        d.position() - i.len()
                    );
                    if EXPOSE {
                        black_box(&i);
                    }
                    emit(d.position(), i.code() as u32);
                }
            }
        }
    }

    fn sample<const EXPOSE: bool>(self, b: &[u8], passes: usize) -> (u128, u64) {
        let mut sum = 0u64;
        let mut n = 0;
        let start = Instant::now();
        for _ in 0..passes {
            self.walk::<EXPOSE>(black_box(b), |at, code| {
                sum = sum.wrapping_add(at as u64 ^ u64::from(code));
                n += 1;
            });
        }
        black_box(sum);
        let ns = start.elapsed().as_nanos();
        assert_eq!(n, b.len() / 4 * passes);
        (ns, sum)
    }
}
impl Stream {
    fn time(&self, cycles: usize) {
        let n = ENGINES.len();
        let passes = 131_072usize.div_ceil(self.names.len());
        let count = self.names.len();
        let mut samples = vec![vec![Vec::<f64>::new(); n]; 2];
        let mut checksums = Vec::with_capacity(n);
        for &engine in ENGINES {
            let mut checksum = 0u64;
            engine.walk::<false>(&self.bytes, |at, code| {
                checksum = checksum.wrapping_add(at as u64 ^ u64::from(code));
            });
            checksums.push(checksum.wrapping_mul(passes as u64));
        }
        #[cfg(raw_samples)]
        let mut raw = Vec::with_capacity(cycles * n * n * 2);
        for round in 0..n * cycles {
            for lane in 0..2 {
                let mode = (lane + round) % 2;
                for shift in 0..n {
                    let idx = (round + shift) % n;
                    let engine = ENGINES[idx];
                    let (ns, sum) = if mode == 0 {
                        engine.sample::<false>(&self.bytes, passes)
                    } else {
                        engine.sample::<true>(&self.bytes, passes)
                    };
                    assert_eq!(sum, checksums[idx]);
                    samples[mode][idx].push(ns as f64 / (passes * count) as f64);
                    #[cfg(raw_samples)]
                    raw.push((round, mode, shift, engine, ns, sum));
                }
            }
        }
        #[cfg(raw_samples)]
        for (round, mode, slot, engine, ns, sum) in raw {
            let mode = ["id", "record"][mode];
            println!(
                "Sample {},{mode},{engine:?},{round},{slot},{passes},{count},{ns},{sum}",
                self.name
            );
        }
        for (mode, rows) in ["id", "record"].into_iter().zip(samples) {
            for (engine, mut row) in ENGINES.iter().zip(rows) {
                row.sort_by(f64::total_cmp);
                let n = row.len();
                let median = (row[(n - 1) / 2] + row[n / 2]) * 0.5;
                println!(
                    "{},{mode},{engine:?},{passes},{n},{:.2},{median:.2},{:.2}",
                    self.name,
                    row[0],
                    row[n - 1]
                );
            }
        }
    }
}

fn main() {
    let cycles: usize = env::args_os()
        .nth(1)
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    println!(
        "Record sizes full {}, compact {}, decoder {}",
        size_of::<Instruction<'_>>(),
        size_of::<current::CompactInstruction<'_>>(),
        size_of::<CompactDecoder>()
    );
    #[cfg(farm)]
    println!("fARM64 record size {}", size_of::<farm::Instruction>());
    regression();
    #[cfg(transfers)]
    transfers::check();
    #[cfg(fp_transfers)]
    fp_transfers::check();
    #[cfg(integers)]
    integers::check();
    #[cfg(scalar_fp)]
    scalar_fp::check();
    #[cfg(asimd)]
    asimd::check();
    if let Some(dir) = env::args_os().nth(2) {
        let streams: Vec<_> = ["backend", "mixed"]
            .map(String::from)
            .into_iter()
            .chain(env::args().skip(3))
            .map(|name| Stream::load(Path::new(&dir), &name))
            .collect();
        for stream in &streams {
            stream.check();
        }
        if cycles > 0 {
            println!("stream,consume,engine,passes,samples,min_ns,median_ns,max_ns");
            for stream in &streams {
                stream.time(cycles);
            }
            #[cfg(all(transfers, not(decode_only)))]
            for stream in &streams {
                transfers::time(stream, cycles);
            }
            #[cfg(all(with_format, not(decode_only)))]
            for stream in &streams {
                stages::time(stream, cycles);
            }
        }
    }
}
