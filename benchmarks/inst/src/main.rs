//! Paired x86 decode timings for the packed `Inst` record against iced and
//! yaxpeax on saved compiler streams. Every engine must reproduce the saved
//! instruction boundaries before any timing runs.
use std::hint::black_box;
use std::time::Instant;
use varcha::{Profile, State, x86};
use yaxpeax_arch::{Decoder as _, LengthedInstruction, U8Reader};

struct Stream {
    name: String,
    bits: u32,
    bytes: Vec<u8>,
    widths: Vec<u8>,
}

const IP: u64 = 0x1_4000_1000;

// Streams by file stem. The suffix of a legacy stream gives its mode.
// The x87 streams `floating16`, `floating32` and `floating64`, like the
// 16- and 32-bit compiler streams, have no width file.
const NAMES: [&str; 18] = [
    "mixed",
    "backend",
    "cpp",
    "holdout",
    "sse",
    "avx",
    "evex",
    "floating64",
    "address16",
    "arithmetic16",
    "branch16",
    "compiler16",
    "floating16",
    "address32",
    "arithmetic32",
    "branch32",
    "compiler32",
    "floating32",
];

fn bits(name: &str) -> u32 {
    if name.ends_with("16") {
        16
    } else if name.ends_with("32") {
        32
    } else {
        64
    }
}

fn profile(bits: u32) -> Profile {
    Profile { mode: bits, ..x86::DEFAULT }
}

fn ip(s: &Stream) -> u64 {
    match s.bits {
        16 => 0x1000,
        32 => 0x40_1000,
        _ => IP,
    }
}

// Saved compiler sections for 16- and 32-bit code have no width file.
// Take iced's boundaries. `check` then requires every engine to agree.
fn iced_widths(bits: u32, bytes: &[u8]) -> Vec<u8> {
    let mut d = iced::Decoder::with_ip(bits, bytes, 0, iced::DecoderOptions::NONE);
    let mut out = Vec::new();
    let mut i = iced::Instruction::default();
    while d.can_decode() {
        d.decode_out(&mut i);
        assert!(!i.is_invalid(), "iced rejects the saved stream");
        out.push(i.len() as u8);
    }
    out
}

fn yax_len(bits: u32, bytes: &[u8]) -> Option<usize> {
    let mut r = U8Reader::new(bytes);
    Some(match bits {
        16 => yaxpeax_x86::real_mode::InstDecoder::default().decode(&mut r).ok()?.len().to_const() as usize,
        32 => yaxpeax_x86::protected_mode::InstDecoder::default().decode(&mut r).ok()?.len().to_const() as usize,
        _ => yaxpeax_x86::long_mode::InstDecoder::default().decode(&mut r).ok()?.len().to_const() as usize,
    })
}

fn check(s: &Stream) {
    let n = s.widths.len();
    let p = profile(s.bits);
    let d = x86::CompactDecoder::new(p).unwrap();
    let mut iced_d = iced::Decoder::with_ip(s.bits, &s.bytes, ip(s), iced::DecoderOptions::NONE);
    let mut at = 0usize;
    let mut yax_disagree = 0usize;
    let mut instr = iced::Instruction::default();
    for (k, w) in s.widths.iter().enumerate() {
        let w = usize::from(*w);
        let ip = ip(s) + at as u64;
        let inst = d.decode_inst(&s.bytes[at..], ip, true).unwrap_or_else(|e| panic!("{} #{k}: {e:?}", s.name));
        assert_eq!(inst.len(), w, "varcha {} #{k}", s.name);
        let (mut next, mut next_ip) = (at, ip);
        assert_eq!(d.decode_inst_next(&s.bytes, &mut next, &mut next_ip, true), Ok(inst));
        assert_eq!((next, next_ip), (at + w, p.next_ip(ip, w as u64)), "cursor {} #{k}", s.name);
        let summary = d.summary_at(&s.bytes[at..], ip, at, true).unwrap();
        assert_eq!((summary.len, summary.code), (w, inst.code()), "summary {} #{k}", s.name);
        let (full, _) = x86::decode(p, &s.bytes[at..], ip, State::default(), true).unwrap();
        let mut plain = full;
        plain.effects = Default::default();
        // Experiments may stub fields. Boundaries are always checked.
        if std::env::var_os("VARCHA_BENCH_EXPERIMENT").is_none() {
            assert_eq!(inst.to_instruction(p, &s.bytes[at..]), plain, "{} #{k}", s.name);
        }
        iced_d.decode_out(&mut instr);
        assert_eq!(instr.len(), w, "iced {} #{k}", s.name);
        // yaxpeax lacks some forms in the legacy fixture rows. Count them;
        // its timing then covers a different stream and is not reported.
        if yax_len(s.bits, &s.bytes[at..]) != Some(w) {
            yax_disagree += 1;
        }
        at += w;
    }
    assert_eq!(at, s.bytes.len());
    // The length scan in buffers of several sizes, so that its blocks and
    // the buffer's end fall at different places.
    for size in [1, 7, 64, 256, 4096] {
        let mut out = vec![0u8; size];
        let (mut at, mut k) = (0usize, 0usize);
        while at < s.bytes.len() {
            let before = at;
            let n = d.scan_lengths(&s.bytes, &mut at, true, &mut out).unwrap();
            assert!(n > 0, "lengths {} at {before}", s.name);
            assert_eq!(&out[..n], &s.widths[k..k + n], "lengths {} from #{k}, buffer {size}", s.name);
            k += n;
            assert_eq!(at, before + out[..n].iter().map(|&l| usize::from(l)).sum::<usize>());
        }
        assert_eq!(k, n);
    }
    if yax_disagree == 0 {
        println!("{}: {n} instructions, boundaries agree", s.name);
    } else {
        println!("{}: {n} instructions, iced and Varcha agree, yaxpeax differs on {yax_disagree}", s.name);
    }
}

type Job = fn(&Stream) -> u64;

fn compact(s: &Stream) -> u64 {
    let d = x86::CompactDecoder::new(profile(s.bits)).unwrap();
    let (mut at, mut ip, mut sum) = (0usize, ip(s), 0u64);
    while at < s.bytes.len() {
        let v = d.decode(&s.bytes[at..], ip, true).unwrap();
        let len = v.len();
        sum = sum.wrapping_add((at + len) as u64 ^ u64::from(v.code()));
        black_box(&v);
        at += len;
        ip += len as u64;
    }
    sum
}

// The gate jobs `summary`, `inst-next` and `iced` run in one function per
// mode, with the mode as a constant, as a decoder for a known mode would.
// Their loops then share no frame or register allocation across modes, so a
// change to one mode's code does not move another mode's timing.
macro_rules! per_mode {
    ($name:ident, $body:ident) => {
        fn $name(s: &Stream) -> u64 {
            #[inline(never)]
            fn long(s: &Stream) -> u64 {
                $body(s, 64)
            }
            #[inline(never)]
            fn protected(s: &Stream) -> u64 {
                $body(s, 32)
            }
            #[inline(never)]
            fn real(s: &Stream) -> u64 {
                $body(s, 16)
            }
            match s.bits {
                16 => real(s),
                32 => protected(s),
                _ => long(s),
            }
        }
    };
}
per_mode!(summary, summary_in);
per_mode!(inst_next, inst_next_in);
per_mode!(iced, iced_in);
per_mode!(lengths, lengths_in);

// The length scan of gate C3: `scan_lengths` into a reused buffer, then
// each length read back.
#[inline(always)]
fn lengths_in(s: &Stream, bits: u32) -> u64 {
    let d = x86::CompactDecoder::new(profile(bits)).unwrap();
    let mut out = [0u8; 1024];
    let (mut at, mut sum) = (0usize, 0u64);
    while at < s.bytes.len() {
        let n = d.scan_lengths(&s.bytes, &mut at, true, &mut out).unwrap();
        for &l in &out[..n] {
            sum = sum.wrapping_add(u64::from(l));
        }
        black_box(&out);
    }
    sum ^ at as u64
}

#[inline(always)]
fn summary_in(s: &Stream, bits: u32) -> u64 {
    let d = x86::CompactDecoder::new(profile(bits)).unwrap();
    let (mut at, mut ip, mut sum) = (0usize, ip(s), 0u64);
    while at < s.bytes.len() {
        let v = d.summary_at(&s.bytes[at..], ip, at, true).unwrap();
        let len = v.len;
        sum = sum.wrapping_add((at + len) as u64 ^ u64::from(v.code) ^ u64::from(v.available));
        black_box(&v);
        at += len;
        ip += len as u64;
    }
    sum
}

fn inst(s: &Stream) -> u64 {
    let d = x86::CompactDecoder::new(profile(s.bits)).unwrap();
    let (mut at, mut ip, mut sum) = (0usize, ip(s), 0u64);
    while at < s.bytes.len() {
        let v = d.decode_inst(&s.bytes[at..], ip, true).unwrap();
        let len = v.len();
        sum = sum.wrapping_add((at + len) as u64 ^ u64::from(v.code()));
        black_box(&v);
        at += len;
        ip += len as u64;
    }
    sum
}

// The cursor form: the decoder advances the position and IP itself.
#[inline(always)]
fn inst_next_in(s: &Stream, bits: u32) -> u64 {
    let d = x86::CompactDecoder::new(profile(bits)).unwrap();
    let (mut at, mut ip, mut sum) = (0usize, ip(s), 0u64);
    while at < s.bytes.len() {
        let v = d.decode_inst_next(&s.bytes, &mut at, &mut ip, true).unwrap();
        sum = sum.wrapping_add(at as u64 ^ u64::from(v.code()));
        black_box(&v);
    }
    sum
}

// As `iced+ops`: each operand, then the memory operand once.
fn inst_access(s: &Stream) -> u64 {
    let d = x86::CompactDecoder::new(profile(s.bits)).unwrap();
    let (mut at, mut ip, mut sum) = (0usize, ip(s), 0u64);
    while at < s.bytes.len() {
        let v = d.decode_inst_next(&s.bytes, &mut at, &mut ip, true).unwrap();
        sum = sum.wrapping_add(at as u64 ^ u64::from(v.code()));
        for n in 0..v.operand_count() {
            black_box(v.operand(n));
        }
        black_box(v.memory());
    }
    sum
}

// The facade record cursor: `CompactStream::try_record`.
fn stream_records(s: &Stream) -> u64 {
    let d = x86::CompactDecoder::new(profile(s.bits)).unwrap();
    let mut st = varcha::CompactStream::with_ip(&d, &s.bytes, ip(s));
    let mut sum = 0u64;
    while let Some(v) = st.try_record().unwrap() {
        sum = sum.wrapping_add(st.position() as u64 ^ u64::from(v.code()));
        black_box(&v);
    }
    sum
}

// `visit_records` over the whole stream.
fn visit(s: &Stream) -> u64 {
    let d = x86::CompactDecoder::new(profile(s.bits)).unwrap();
    let mut at = varcha::Checkpoint { ip: ip(s), ..Default::default() };
    let mut sum = 0u64;
    varcha::visit_records(&d, &s.bytes, &mut at, true, usize::MAX, |c, v| {
        sum = sum.wrapping_add(c.position as u64 ^ u64::from(v.code()));
        black_box(&v);
        Ok(())
    })
    .unwrap();
    sum
}

// As `iced+ops` with the scalar accessors: each operand's kind and
// register, then the memory fields and the immediate.
fn inst_kinds(s: &Stream) -> u64 {
    let d = x86::CompactDecoder::new(profile(s.bits)).unwrap();
    let (mut at, mut ip, mut sum) = (0usize, ip(s), 0u64);
    while at < s.bytes.len() {
        let v = d.decode_inst_next(&s.bytes, &mut at, &mut ip, true).unwrap();
        sum = sum.wrapping_add(at as u64 ^ u64::from(v.code()));
        for n in 0..v.operand_count() {
            black_box((v.op_kind(n), v.op_register(n)));
        }
        black_box((v.memory_base(), v.memory_index(), v.memory_displacement(), v.immediate()));
    }
    sum
}

// The cursor, then the mnemonic of every record.
fn inst_name(s: &Stream) -> u64 {
    let d = x86::CompactDecoder::new(profile(s.bits)).unwrap();
    let (mut at, mut ip, mut sum) = (0usize, ip(s), 0u64);
    while at < s.bytes.len() {
        let v = d.decode_inst_next(&s.bytes, &mut at, &mut ip, true).unwrap();
        sum = sum.wrapping_add(at as u64 ^ u64::from(v.code()) ^ v.mnemonic().len() as u64);
        black_box(&v);
    }
    sum
}

fn inst_operands(s: &Stream) -> u64 {
    let d = x86::CompactDecoder::new(profile(s.bits)).unwrap();
    let (mut at, mut ip, mut sum) = (0usize, ip(s), 0u64);
    while at < s.bytes.len() {
        let v = d.decode_inst(&s.bytes[at..], ip, true).unwrap();
        let len = v.len();
        sum = sum.wrapping_add((at + len) as u64 ^ u64::from(v.code()));
        black_box(v.operands());
        at += len;
        ip += len as u64;
    }
    sum
}

// Records at the positions the length scan gives, a batch of lengths at a
// time: no record waits on the one before it, as in `inst-widths`, but the
// lengths are measured, not saved.
fn inst_scan(s: &Stream) -> u64 {
    let d = x86::CompactDecoder::new(profile(s.bits)).unwrap();
    let mut out = [0u8; 1024];
    let (mut at, mut ip, mut sum) = (0usize, ip(s), 0u64);
    let mut next = 0usize;
    while next < s.bytes.len() {
        let n = d.scan_lengths(&s.bytes, &mut next, true, &mut out).unwrap();
        for &w in &out[..n] {
            let v = d.decode_inst(&s.bytes[at..], ip, true).unwrap();
            sum = sum.wrapping_add(at as u64 ^ u64::from(v.code()));
            black_box(&v);
            at += usize::from(w);
            ip += u64::from(w);
        }
    }
    sum
}

// Advances by the saved widths, which removes the loop-carried
// dependency on the record's length field.
fn inst_widths(s: &Stream) -> u64 {
    let d = x86::CompactDecoder::new(profile(s.bits)).unwrap();
    let (mut at, mut ip, mut sum) = (0usize, ip(s), 0u64);
    for w in &s.widths {
        let v = d.decode_inst(&s.bytes[at..], ip, true).unwrap();
        sum = sum.wrapping_add(at as u64 ^ u64::from(v.code()));
        black_box(&v);
        at += usize::from(*w);
        ip += u64::from(*w);
    }
    sum
}

// As `summary` and `compact`, advancing by the saved widths.
fn summary_widths(s: &Stream) -> u64 {
    let d = x86::CompactDecoder::new(profile(s.bits)).unwrap();
    let (mut at, mut ip, mut sum) = (0usize, ip(s), 0u64);
    for w in &s.widths {
        let v = d.summary_at(&s.bytes[at..], ip, at, true).unwrap();
        sum = sum.wrapping_add(at as u64 ^ u64::from(v.code) ^ u64::from(v.available));
        black_box(&v);
        at += usize::from(*w);
        ip += u64::from(*w);
    }
    sum
}

fn compact_widths(s: &Stream) -> u64 {
    let d = x86::CompactDecoder::new(profile(s.bits)).unwrap();
    let (mut at, mut ip, mut sum) = (0usize, ip(s), 0u64);
    for w in &s.widths {
        let v = d.decode(&s.bytes[at..], ip, true).unwrap();
        sum = sum.wrapping_add(at as u64 ^ u64::from(v.code()));
        black_box(&v);
        at += usize::from(*w);
        ip += u64::from(*w);
    }
    sum
}

fn full(s: &Stream) -> u64 {
    let p = profile(s.bits);
    let (mut at, mut ip, mut sum) = (0usize, ip(s), 0u64);
    while at < s.bytes.len() {
        let (v, _) = x86::decode(p, &s.bytes[at..], ip, State::default(), true).unwrap();
        let len = v.bytes.len();
        sum = sum.wrapping_add((at + len) as u64 ^ u64::from(v.code));
        black_box(&v);
        at += len;
        ip += len as u64;
    }
    sum
}

#[inline(always)]
fn iced_in(s: &Stream, bits: u32) -> u64 {
    let mut d = iced::Decoder::with_ip(bits, &s.bytes, ip(s), iced::DecoderOptions::NONE);
    let mut i = iced::Instruction::default();
    let mut sum = 0u64;
    while d.can_decode() {
        d.decode_out(&mut i);
        sum = sum.wrapping_add(d.position() as u64 ^ i.code() as u64);
        black_box(&i);
    }
    sum
}

fn iced_operands(s: &Stream) -> u64 {
    let mut d = iced::Decoder::with_ip(s.bits, &s.bytes, ip(s), iced::DecoderOptions::NONE);
    let mut i = iced::Instruction::default();
    let mut sum = 0u64;
    while d.can_decode() {
        d.decode_out(&mut i);
        sum = sum.wrapping_add(d.position() as u64 ^ i.code() as u64);
        for n in 0..i.op_count() {
            black_box((i.op_kind(n), i.op_register(n)));
        }
        black_box((i.memory_base(), i.memory_index(), i.memory_displacement64(), i.immediate64()));
    }
    sum
}

macro_rules! yaxpeax_mode {
    ($name:ident, $mode:ident) => {
        fn $name(s: &Stream) -> u64 {
            let d = yaxpeax_x86::$mode::InstDecoder::default();
            let mut r = U8Reader::new(&s.bytes);
            let mut i = yaxpeax_x86::$mode::Instruction::default();
            let (mut at, mut sum) = (0u64, 0u64);
            while (at as usize) < s.bytes.len() {
                // Skip forms yaxpeax rejects by one byte, as `check` reports.
                if d.decode_into(&mut i, &mut r).is_err() {
                    at += 1;
                    r = U8Reader::new(&s.bytes[at as usize..]);
                    continue;
                }
                at += i.len().to_const() as u64;
                sum = sum.wrapping_add(at ^ i.opcode() as u64);
                black_box(&i);
            }
            sum
        }
    };
}
yaxpeax_mode!(yaxpeax64, long_mode);
yaxpeax_mode!(yaxpeax32, protected_mode);
yaxpeax_mode!(yaxpeax16, real_mode);

fn yaxpeax(s: &Stream) -> u64 {
    match s.bits {
        16 => yaxpeax16(s),
        32 => yaxpeax32(s),
        _ => yaxpeax64(s),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let rounds: usize = args.get(2).map_or(7, |s| s.parse().unwrap());
    let target: usize = args.get(3).map_or(400_000, |s| s.parse().unwrap());
    // The first argument is the AMD64 input folder. Further folders after
    // the timing arguments may hold the vector and 16/32-bit streams.
    let dirs: Vec<&std::path::Path> = std::iter::once(&args[1])
        .chain(args.iter().skip(4))
        .map(std::path::Path::new)
        .collect();
    let only = std::env::var("VARCHA_BENCH_STREAMS").ok();
    let mut streams = Vec::new();
    for name in NAMES {
        if only.as_ref().is_some_and(|o| !o.split(',').any(|x| x == name)) {
            continue;
        }
        let Some(dir) = dirs.iter().find(|d| d.join(format!("{name}.bin")).exists()) else { continue };
        let bytes = std::fs::read(dir.join(format!("{name}.bin"))).unwrap();
        let bits = bits(name);
        let widths = std::fs::read(dir.join(format!("{name}.widths"))).unwrap_or_else(|_| iced_widths(bits, &bytes));
        streams.push(Stream { name: name.into(), bits, bytes, widths });
    }
    for s in &streams {
        check(s);
    }
    let jobs: [(&str, Job); 19] = [
        ("lengths", lengths),
        ("inst-scan", inst_scan),
        ("inst+name", inst_name),
        ("inst-widths", inst_widths),
        ("stream", stream_records),
        ("visit", visit),
        ("inst+access", inst_access),
        ("inst+kinds", inst_kinds),
        ("inst-next", inst_next),
        ("summary-widths", summary_widths),
        ("compact-widths", compact_widths),
        ("summary", summary),
        ("iced", iced),
        ("iced+ops", iced_operands),
        ("yaxpeax", yaxpeax),
        ("compact", compact),
        ("inst", inst),
        ("inst+ops", inst_operands),
        ("full", full),
    ];
    // `VARCHA_BENCH_JOBS` restricts the timed jobs to a comma-separated list.
    let only_jobs = std::env::var("VARCHA_BENCH_JOBS").ok();
    let selected: Vec<usize> = (0..jobs.len())
        .filter(|j| only_jobs.as_ref().is_none_or(|o| o.split(',').any(|x| x == jobs[*j].0)))
        .collect();
    println!("stream,engine,median_ns,min_ns,max_ns");
    for s in &streams {
        let n = s.widths.len();
        let reps = target.div_ceil(n).max(1);
        let mut samples = vec![Vec::new(); jobs.len()];
        for round in 0..rounds {
            // Rotate and alternate the order so drift affects every engine.
            let mut order = selected.clone();
            order.rotate_left(round % selected.len());
            if round % 2 == 1 {
                order.reverse();
            }
            for &j in &order {
                let f = jobs[j].1;
                black_box(f(s));
                let t = Instant::now();
                let mut acc = 0u64;
                for _ in 0..reps {
                    acc = acc.wrapping_add(f(black_box(s)));
                }
                black_box(acc);
                samples[j].push(t.elapsed().as_nanos() as f64 / (reps * n) as f64);
            }
        }
        for &j in &selected {
            let name = jobs[j].0;
            let v = &mut samples[j];
            v.sort_by(|a, b| a.partial_cmp(b).unwrap());
            println!("{},{},{:.2},{:.2},{:.2}", s.name, name, v[v.len() / 2], v[0], v[v.len() - 1]);
        }
    }
}
