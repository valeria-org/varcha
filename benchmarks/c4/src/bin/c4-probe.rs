//! Gate C4 cost probes on packed records: pieces of a listing and of an
//! encoding, timed as the main binary times its rows (median of the rounds,
//! ns per instruction).
//!
//! Usage: c4-probe INPUT_DIR [ROUNDS] [MIN_INSTRUCTIONS] [JOB_PREFIX]
//!
//! Jobs: `touch` reads the code and modifiers of each record, `mnemonic`
//! rebuilds each name, `kinds` reads every operand through the scalar
//! accessors and `operand` through `Inst::operand`. `fast`, `gas` and
//! `intel` list packed records through a reused `InstFormatter`, and
//! `fast-record` lists the general records; `iced-fast` and `iced-gas` are
//! iced's formatters. `encode-record`, `encode-inst` and `iced-encode`
//! encode the general records, the packed records through an `InstEncoder`
//! and iced's records.
//!
//! `VARCHA_PROBE_SORTED=1` adds the backend stream sorted by form, which
//! removes the branch mispredictions between forms. A JOB_PREFIX of
//! `single-fast`, `single-gas` or `single-intel` instead times one
//! instruction of each operand shape repeated 2,000 times, without
//! misprediction, for Varcha and iced: the first column is Varcha, the
//! second iced.
use iced::Formatter as _;
use std::hint::black_box;
use std::time::Instant;
use varcha::{Instruction, State, Syntax, x86};

const IP: u64 = 0x1_4000_1000;

struct Stream<'a> {
    name: &'a str,
    bytes: &'a [u8],
    v: Vec<Instruction<'a>>,
    p: Vec<x86::Inst>,
    i: Vec<iced::Instruction>,
}

fn load<'a>(name: &'a str, bytes: &'a [u8]) -> Stream<'a> {
    let mut v = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let (i, _) =
            x86::decode(x86::DEFAULT, &bytes[at..], IP + at as u64, State::default(), true).expect("varcha decode");
        at += i.bytes.len();
        v.push(i);
    }
    let mut d = iced::Decoder::with_ip(64, bytes, IP, iced::DecoderOptions::NONE);
    let mut i = Vec::new();
    while d.can_decode() {
        i.push(d.decode());
    }
    assert_eq!(v.len(), i.len(), "{name}: instruction counts differ");
    let p = v.iter().map(|i| x86::Inst::from_instruction(i).expect("packed")).collect();
    Stream { name, bytes, v, p, i }
}

type Job = Box<dyn for<'a, 'b> FnMut(&'b Stream<'a>) -> u64>;

fn list(s: &Stream<'_>, f: &mut x86::InstFormatter<'_>) -> u64 {
    let mut out = String::with_capacity(128);
    let mut sum = 0u64;
    for p in &s.p {
        out.clear();
        let at = (p.ip() - IP) as usize;
        f.format(p, &s.bytes[at..], &mut out).expect("format");
        sum = sum.wrapping_add(out.len() as u64);
    }
    sum
}

fn iced_list(s: &Stream<'_>, f: &mut dyn iced::Formatter) -> u64 {
    let mut out = String::with_capacity(128);
    let mut sum = 0u64;
    for i in &s.i {
        out.clear();
        f.format(i, &mut out);
        sum = sum.wrapping_add(out.len() as u64);
    }
    sum
}

fn jobs() -> Vec<(&'static str, Job)> {
    let mut v: Vec<(&'static str, Job)> = Vec::new();
    v.push(("touch", Box::new(|s| s.p.iter().fold(0u64, |a, p| a.wrapping_add(u64::from(p.code()) ^ p.modifiers())))));
    v.push(("mnemonic", Box::new(|s| s.p.iter().fold(0u64, |a, p| a.wrapping_add(p.mnemonic().len() as u64)))));
    v.push((
        "kinds",
        Box::new(|s| {
            let mut sum = 0u64;
            for p in &s.p {
                for n in 0..p.operand_count() {
                    sum = sum.wrapping_add(match p.op_kind(n) {
                        x86::OpKind::Register => u64::from(p.op_register(n)),
                        x86::OpKind::Immediate | x86::OpKind::SignedImmediate => p.op_immediate(n),
                        x86::OpKind::Memory => u64::from(p.memory_base()) ^ p.memory_displacement() as u64,
                        _ => 1,
                    });
                }
            }
            sum
        }),
    ));
    v.push((
        "operand",
        Box::new(|s| {
            let mut sum = 0u64;
            for p in &s.p {
                for n in 0..p.operand_count() {
                    sum = sum.wrapping_add(match p.operand(n) {
                        varcha::Operand::Reg(r) => u64::from(r),
                        varcha::Operand::Mem(m) => u64::from(m.base) ^ m.displacement as u64,
                        _ => 1,
                    });
                }
            }
            sum
        }),
    ));
    for (name, syntax) in [("fast", Syntax::Fast), ("gas", Syntax::Gas), ("intel", Syntax::Intel)] {
        let mut f = x86::InstFormatter::with_syntax(syntax);
        v.push((name, Box::new(move |s| list(s, &mut f))));
    }
    v.push((
        "fast-record",
        Box::new(|s| {
            let mut out = String::with_capacity(128);
            let mut sum = 0u64;
            for i in &s.v {
                out.clear();
                x86::format(i, Syntax::Fast, &mut out).expect("format");
                sum = sum.wrapping_add(out.len() as u64);
            }
            sum
        }),
    ));
    let mut f = iced::FastFormatter::new();
    v.push((
        "iced-fast",
        Box::new(move |s| {
            let mut out = String::with_capacity(128);
            let mut sum = 0u64;
            for i in &s.i {
                out.clear();
                f.format(i, &mut out);
                sum = sum.wrapping_add(out.len() as u64);
            }
            sum
        }),
    ));
    let mut f = iced::GasFormatter::new();
    v.push(("iced-gas", Box::new(move |s| iced_list(s, &mut f))));
    v.push((
        "encode-record",
        Box::new(|s| {
            let mut buf = [0u8; 15];
            s.v.iter().fold(0u64, |a, i| a.wrapping_add(x86::encode(i, i.ip, &mut buf).expect("encode") as u64))
        }),
    ));
    v.push((
        "encode-inst",
        Box::new(|s| {
            let e = x86::InstEncoder::new(x86::DEFAULT).expect("profile");
            let mut buf = [0u8; 15];
            s.p.iter().fold(0u64, |a, p| a.wrapping_add(e.encode(p, p.ip(), &mut buf).expect("encode") as u64))
        }),
    ));
    v.push((
        "iced-encode",
        Box::new(|s| {
            let mut e = iced::Encoder::new(64);
            let mut sum = 0u64;
            for i in &s.i {
                sum = sum.wrapping_add(e.encode(i, i.ip()).expect("iced encode") as u64);
                let mut b = e.take_buffer();
                b.clear();
                e.set_buffer(b);
            }
            sum
        }),
    ));
    v
}

/// One instruction of each operand shape of `s`, repeated.
fn single(s: &Stream<'_>, syntax: Syntax, rounds: usize) {
    let mut seen = std::collections::HashSet::new();
    let mut shapes = Vec::new();
    for (k, p) in s.p.iter().enumerate() {
        let kinds: Vec<u8> = (0..p.operand_count())
            .map(|n| {
                let memory = p.op_kind(n) == x86::OpKind::Memory;
                p.op_kind(n) as u8 * 4
                    + if memory { u8::from(p.memory_base() != 0) + 2 * u8::from(p.memory_index() != 0) } else { 0 }
            })
            .collect();
        if shapes.len() < 40 && seen.insert((kinds, p.memory_displacement() != 0, p.mnemonic().len().min(6))) {
            shapes.push(k);
        }
    }
    let mut iced_fast = iced::FastFormatter::new();
    let mut iced_gas = iced::GasFormatter::new();
    let mut iced_intel = iced::IntelFormatter::new();
    for k in shapes {
        let v = vec![s.p[k]; 2000];
        let iv = vec![s.i[k]; 2000];
        let mut f = x86::InstFormatter::with_syntax(syntax);
        let mut text = String::new();
        f.format(&s.p[k], &[], &mut text).unwrap();
        let mut best = [f64::MAX; 2];
        let mut out = String::with_capacity(128);
        for _ in 0..rounds {
            let t = Instant::now();
            for _ in 0..100 {
                for p in &v {
                    out.clear();
                    f.format(black_box(p), &[], &mut out).unwrap();
                    black_box(&out);
                }
            }
            best[0] = best[0].min(t.elapsed().as_nanos() as f64 / 200_000.0);
            let t = Instant::now();
            for _ in 0..100 {
                for i in &iv {
                    out.clear();
                    match syntax {
                        Syntax::Gas => iced_gas.format(black_box(i), &mut out),
                        Syntax::Intel => iced_intel.format(black_box(i), &mut out),
                        _ => iced_fast.format(black_box(i), &mut out),
                    }
                    black_box(&out);
                }
            }
            best[1] = best[1].min(t.elapsed().as_nanos() as f64 / 200_000.0);
        }
        println!("{text:40} {:6.2} {:6.2}", best[0], best[1]);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = std::path::Path::new(&args[1]);
    let rounds: usize = args.get(2).map_or(5, |s| s.parse().unwrap());
    let target: usize = args.get(3).map_or(200_000, |s| s.parse().unwrap());
    let only = args.get(4).map_or("", String::as_str);
    let names = ["mixed", "backend", "cpp", "holdout"];
    let data: Vec<_> = names.iter().map(|n| std::fs::read(dir.join(format!("{n}.bin"))).unwrap()).collect();
    let mut streams: Vec<_> = names.iter().zip(&data).map(|(n, b)| load(n, b)).collect();
    match only {
        "single-fast" => return single(&streams[1], Syntax::Fast, rounds),
        "single-gas" => return single(&streams[0], Syntax::Gas, rounds),
        "single-intel" => return single(&streams[0], Syntax::Intel, rounds),
        _ => {}
    }
    if std::env::var_os("VARCHA_PROBE_SORTED").is_some() {
        let mut s = load("backend-sorted", &data[1]);
        let mut order: Vec<usize> = (0..s.p.len()).collect();
        order.sort_by_key(|&k| (s.p[k].code(), s.p[k].modifiers()));
        s.v = order.iter().map(|&k| s.v[k]).collect();
        s.p = order.iter().map(|&k| s.p[k]).collect();
        s.i = order.iter().map(|&k| s.i[k]).collect();
        streams.push(s);
    }
    println!("stream,job,ns");
    for s in &streams {
        let n = s.p.len();
        let reps = target.div_ceil(n).max(1);
        for (name, f) in jobs().iter_mut().filter(|j| j.0.starts_with(only)) {
            let mut samples = Vec::new();
            for _ in 0..rounds {
                black_box(f(s));
                let t = Instant::now();
                let mut acc = 0u64;
                for _ in 0..reps {
                    acc = acc.wrapping_add(f(black_box(s)));
                }
                black_box(acc);
                samples.push(t.elapsed().as_nanos() as f64 / (reps * n) as f64);
            }
            samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
            println!("{},{},{:.2}", s.name, name, samples[samples.len() / 2]);
        }
    }
}
