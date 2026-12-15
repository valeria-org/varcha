//! Gate C4: formatting, encoding, instruction information and block
//! relocation against iced on the same pre-decoded compiler streams.
//! Usage: varcha-c4 INPUT_DIR [ROUNDS] [MIN_INSTRUCTIONS] [OPERATION_PREFIX]
//!
//! Formatting rows exist twice for Varcha: from the general `Instruction`
//! records and, with the `-inst` suffix, from packed `x86::Inst` records
//! through one `InstFormatter` per stream. Every formatter, Varcha's and
//! iced's, is created once per stream and reused across passes.
use iced::{
    BlockEncoder, BlockEncoderOptions, Encoder, FastFormatter, Formatter, GasFormatter,
    InstructionBlock, InstructionInfoFactory, IntelFormatter, MasmFormatter, NasmFormatter,
};
use std::cell::RefCell;
use std::hint::black_box;
use std::time::Instant;
use varcha::{CodeBlock, Instruction, Mapping, State, Statement, Syntax, x86};

const IP: u64 = 0x1_4000_1000;
const MOVED: u64 = IP + 0x0100_0000;

/// Caller storage for relocation, allocated once per stream.
struct Scratch<'a> {
    slots: Vec<Statement<'a>>,
    map: Vec<Mapping>,
    out: Vec<u8>,
    /// iced's records for `relocate-bytes`, decoded in every call.
    decoded: Vec<iced::Instruction>,
}

struct Stream<'a> {
    name: String,
    bytes: &'a [u8],
    v: Vec<Instruction<'a>>,
    p: Vec<x86::Inst>,
    i: Vec<iced::Instruction>,
    scratch: RefCell<Scratch<'a>>,
}

fn load<'a>(name: &str, bytes: &'a [u8]) -> Stream<'a> {
    let mut v = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let (i, _) = x86::decode(x86::DEFAULT, &bytes[at..], IP + at as u64, State::default(), true)
            .expect("varcha decode");
        at += i.bytes.len();
        v.push(i);
    }
    let mut d = iced::Decoder::with_ip(64, bytes, IP, iced::DecoderOptions::NONE);
    let mut i = Vec::new();
    while d.can_decode() {
        i.push(d.decode());
    }
    assert_eq!(v.len(), i.len(), "{name}: instruction counts differ");
    for (a, b) in v.iter().zip(&i) {
        assert_eq!(a.bytes.len(), b.len(), "{name}: boundaries differ at {:#x}", a.ip);
    }
    let n = v.len();
    let p = v.iter().map(|r| x86::Inst::from_instruction(r).expect("packed record")).collect();
    let scratch = RefCell::new(Scratch {
        slots: vec![Statement::Data(&[]); n],
        map: vec![Mapping::default(); 2 * n],
        out: vec![0u8; 3 * bytes.len()],
        decoded: Vec::with_capacity(n),
    });
    Stream { name: name.into(), bytes, v, p, i, scratch }
}

type Job = for<'a, 'b> fn(&'b Stream<'a>) -> u64;
/// A job with state that lives as long as one stream's measurements.
type Stateful<'f> = Box<dyn for<'a, 'b> FnMut(&'b Stream<'a>) -> u64 + 'f>;

fn vfmt(s: &Stream<'_>, syntax: Syntax) -> u64 {
    let mut out = String::with_capacity(128);
    let mut sum = 0u64;
    for i in &s.v {
        out.clear();
        x86::format(i, syntax, &mut out).expect("varcha format");
        sum = sum.wrapping_add(out.len() as u64);
    }
    sum
}
fn pfmt(s: &Stream<'_>, f: &mut x86::InstFormatter<'_>) -> u64 {
    let mut out = String::with_capacity(128);
    let mut sum = 0u64;
    for p in &s.p {
        out.clear();
        let at = (p.ip() - IP) as usize;
        f.format(p, &s.bytes[at..], &mut out).expect("varcha format");
        sum = sum.wrapping_add(out.len() as u64);
    }
    sum
}
/// Packed records into a reused byte buffer through `format_bytes`.
fn pbytes(s: &Stream<'_>, f: &mut x86::InstFormatter<'_>) -> u64 {
    let mut out = [0u8; 256];
    let mut sum = 0u64;
    for p in &s.p {
        let at = (p.ip() - IP) as usize;
        let n = f.format_bytes(p, &s.bytes[at..], &mut out).expect("varcha format");
        sum = sum.wrapping_add(n as u64 ^ u64::from(out[0]));
    }
    sum
}
fn ifmt(s: &Stream<'_>, f: &mut dyn Formatter) -> u64 {
    let mut out = String::with_capacity(128);
    let mut sum = 0u64;
    for i in &s.i {
        out.clear();
        f.format(i, &mut out);
        sum = sum.wrapping_add(out.len() as u64);
    }
    sum
}
fn i_fast(s: &Stream<'_>, f: &mut FastFormatter) -> u64 {
    let mut out = String::with_capacity(128);
    let mut sum = 0u64;
    for i in &s.i {
        out.clear();
        f.format(i, &mut out);
        sum = sum.wrapping_add(out.len() as u64);
    }
    sum
}

/// Paired formatting jobs for one stream: Varcha on general records,
/// Varcha on packed records and iced, with formatters reused across passes.
fn format_jobs<'f>() -> Vec<(&'static str, Stateful<'f>, Stateful<'f>)> {
    let syntaxes = [
        ("intel", Syntax::Intel),
        ("masm", Syntax::Masm),
        ("nasm", Syntax::Nasm),
        ("gas", Syntax::Gas),
        ("fast", Syntax::Fast),
    ];
    let iced = |name: &str| -> Stateful<'f> {
        match name {
            "intel" => {
                let mut f = IntelFormatter::new();
                Box::new(move |s| ifmt(s, &mut f))
            }
            "masm" => {
                let mut f = MasmFormatter::new();
                Box::new(move |s| ifmt(s, &mut f))
            }
            "nasm" => {
                let mut f = NasmFormatter::new();
                Box::new(move |s| ifmt(s, &mut f))
            }
            "gas" => {
                let mut f = GasFormatter::new();
                Box::new(move |s| ifmt(s, &mut f))
            }
            _ => {
                let mut f = FastFormatter::new();
                Box::new(move |s| i_fast(s, &mut f))
            }
        }
    };
    let names = [
        ["format-intel", "format-intel-inst"],
        ["format-masm", "format-masm-inst"],
        ["format-nasm", "format-nasm-inst"],
        ["format-gas", "format-gas-inst"],
        ["format-fast", "format-fast-inst"],
    ];
    let mut jobs: Vec<(&'static str, Stateful<'f>, Stateful<'f>)> = Vec::new();
    for ((name, syntax), [record, _]) in syntaxes.into_iter().zip(names) {
        jobs.push((record, Box::new(move |s| vfmt(s, syntax)), iced(name)));
    }
    for ((name, syntax), [_, packed]) in syntaxes.into_iter().zip(names) {
        let mut f = x86::InstFormatter::with_syntax(syntax);
        jobs.push((packed, Box::new(move |s| pfmt(s, &mut f)), iced(name)));
    }
    let mut f = x86::InstFormatter::with_syntax(Syntax::Fast);
    jobs.push(("format-fast-bytes", Box::new(move |s| pbytes(s, &mut f)), iced("fast")));
    jobs
}

fn v_encode(s: &Stream<'_>) -> u64 {
    let mut buf = [0u8; 15];
    let mut sum = 0u64;
    for i in &s.v {
        sum = sum.wrapping_add(x86::encode(i, i.ip, &mut buf).expect("varcha encode") as u64);
    }
    sum
}
/// Packed records through one `InstEncoder` per call, as iced's encoder
/// takes its own 40-byte records.
fn p_encode(s: &Stream<'_>) -> u64 {
    let e = x86::InstEncoder::new(x86::DEFAULT).expect("profile");
    let mut buf = [0u8; 15];
    let mut sum = 0u64;
    for p in &s.p {
        sum = sum.wrapping_add(e.encode(p, p.ip(), &mut buf).expect("varcha encode") as u64);
    }
    sum
}
fn i_encode(s: &Stream<'_>) -> u64 {
    let mut e = Encoder::new(64);
    let mut sum = 0u64;
    for i in &s.i {
        sum = sum.wrapping_add(e.encode(i, i.ip()).expect("iced encode") as u64);
        let mut b = e.take_buffer();
        b.clear();
        e.set_buffer(b);
    }
    sum
}

fn v_info(s: &Stream<'_>) -> u64 {
    let mut sum = 0u64;
    for i in &s.v {
        let e = x86::analyze(i, None);
        let u = x86::usage(i, |u| {
            black_box(u);
        });
        sum = sum.wrapping_add(u64::from(e.written) ^ u64::from(e.read) ^ u.is_ok() as u64);
    }
    sum
}
/// A full `usage_inst` visit on packed records. Its summary holds the
/// effects of `analyze_inst`. See c4-info for the breakdown.
fn p_info(s: &Stream<'_>) -> u64 {
    let mut sum = 0u64;
    for i in &s.p {
        let u = x86::usage_inst(i, x86::DEFAULT, |u| {
            black_box(u);
        });
        sum = sum.wrapping_add(u.map_or(1, |u| u64::from(u.effects.written) ^ u64::from(u.effects.read)));
    }
    sum
}
fn i_info(s: &Stream<'_>) -> u64 {
    let mut f = InstructionInfoFactory::new();
    let mut sum = 0u64;
    for i in &s.i {
        let info = f.info(i);
        for r in info.used_registers() {
            black_box(r);
        }
        for m in info.used_memory() {
            black_box(m);
        }
        sum = sum.wrapping_add(u64::from(i.rflags_written()) ^ u64::from(i.rflags_read()));
    }
    sum
}

fn v_relocate(s: &Stream<'_>) -> u64 {
    let scratch = &mut *s.scratch.borrow_mut();
    let block = CodeBlock { profile: x86::DEFAULT, bytes: s.bytes, ip: IP, base: MOVED };
    let r = varcha::relocate(block, &mut scratch.slots, &mut scratch.map, &mut scratch.out).expect("varcha relocate");
    r.bytes as u64
}
fn i_relocate(s: &Stream<'_>) -> u64 {
    let block = InstructionBlock::new(&s.i, MOVED);
    let r = BlockEncoder::encode(64, block, BlockEncoderOptions::NONE).expect("iced relocate");
    r.code_buffer.len() as u64
}

/// iced from the same bytes as Varcha: decode the stream into reused
/// storage, then `BlockEncoder::encode`.
fn i_relocate_bytes(s: &Stream<'_>) -> u64 {
    let scratch = &mut *s.scratch.borrow_mut();
    let v = &mut scratch.decoded;
    v.clear();
    let mut d = iced::Decoder::with_ip(64, s.bytes, IP, iced::DecoderOptions::NONE);
    while d.can_decode() {
        v.push(d.decode());
    }
    let block = InstructionBlock::new(v, MOVED);
    let r = BlockEncoder::encode(64, block, BlockEncoderOptions::NONE).expect("iced relocate");
    r.code_buffer.len() as u64
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = std::path::Path::new(&args[1]);
    let rounds: usize = args.get(2).map_or(5, |s| s.parse().unwrap());
    let target: usize = args.get(3).map_or(200_000, |s| s.parse().unwrap());
    let only = args.get(4).map_or("", String::as_str);
    let names = ["mixed", "backend", "cpp", "holdout"];
    let data: Vec<_> = names.iter().map(|n| std::fs::read(dir.join(format!("{n}.bin"))).unwrap()).collect();
    let streams: Vec<_> = names.iter().zip(&data).map(|(n, b)| load(n, b)).collect();
    let pairs: [(&str, Job, Job); 6] = [
        ("encode", v_encode, i_encode),
        ("encode-inst", p_encode, i_encode),
        ("info", v_info, i_info),
        ("info-inst", p_info, i_info),
        ("relocate", v_relocate, i_relocate),
        ("relocate-bytes", v_relocate, i_relocate_bytes),
    ];
    // VARCHA_C4_ONLY=encode,relocate restricts the run to the named operations.
    let only_env = std::env::var("VARCHA_C4_ONLY").ok();
    let selected =
        |name: &str| only_env.as_deref().is_none_or(|o| o.split(',').any(|x| x == name));
    println!("stream,operation,varcha_ns,iced_ns,ratio");
    for s in &streams {
        let n = s.v.len();
        let reps = target.div_ceil(n).max(1);
        let mut jobs = format_jobs();
        for (name, v, i) in &pairs {
            jobs.push((name, Box::new(*v), Box::new(*i)));
        }
        for (name, v, i) in jobs.iter_mut().filter(|p| p.0.starts_with(only) && selected(p.0)) {
            let mut samples = [Vec::new(), Vec::new()];
            for r in 0..rounds {
                for k in 0..2 {
                    let side = if r % 2 == 0 { k } else { 1 - k };
                    let f = if side == 0 { &mut *v } else { &mut *i };
                    black_box(f(s));
                    let t = Instant::now();
                    let mut acc = 0u64;
                    for _ in 0..reps {
                        acc = acc.wrapping_add(f(black_box(s)));
                    }
                    black_box(acc);
                    samples[side].push(t.elapsed().as_nanos() as f64 / (reps * n) as f64);
                }
            }
            let med = |v: &mut Vec<f64>| {
                v.sort_by(|a, b| a.partial_cmp(b).unwrap());
                v[v.len() / 2]
            };
            let (a, b) = (med(&mut samples[0]), med(&mut samples[1]));
            println!("{},{},{:.2},{:.2},{:.2}", s.name, name, a, b, a / b);
        }
    }
}
