//! Gate C4, instruction information only, with a breakdown of the Varcha
//! cost. Same streams, timing and medians as the main `varcha-c4` binary.
//! `info` queries the general `Instruction` records and `info-inst` the
//! packed 48-byte `x86::Inst` records of the same instructions.
//! Usage: c4-info INPUT_DIR [ROUNDS] [MIN_INSTRUCTIONS] [--parts] [--stream NAME]
use iced::InstructionInfoFactory;
use std::hint::black_box;
use std::time::Instant;
use varcha::{Instruction, State, x86};

const IP: u64 = 0x1_4000_1000;

struct Stream<'a> {
    name: &'a str,
    v: Vec<Instruction<'a>>,
    p: Vec<x86::Inst>,
    i: Vec<iced::Instruction>,
}

fn load<'a>(name: &'a str, bytes: &'a [u8]) -> Stream<'a> {
    let mut v = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let (i, _) = x86::decode(
            x86::DEFAULT,
            &bytes[at..],
            IP + at as u64,
            State::default(),
            true,
        )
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
    let p = v
        .iter()
        .map(|i| x86::Inst::from_instruction(i).expect("packed record"))
        .collect();
    Stream { name, v, p, i }
}

type Job = for<'a, 'b> fn(&'b Stream<'a>) -> u64;

/// The gate measurement: `analyze` plus a full `usage` visit.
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
fn v_analyze(s: &Stream<'_>) -> u64 {
    let mut sum = 0u64;
    for i in &s.v {
        let e = x86::analyze(i, None);
        sum = sum.wrapping_add(u64::from(e.written) ^ u64::from(e.read) ^ u64::from(e.reads));
    }
    sum
}
fn v_usage(s: &Stream<'_>) -> u64 {
    let mut sum = 0u64;
    for i in &s.v {
        let u = x86::usage(i, |u| {
            black_box(u);
        });
        sum = sum.wrapping_add(u.map_or(0, |u| u64::from(u.unknown) + 1));
    }
    sum
}
/// The gate measurement on packed records: a full `usage_inst` visit.
/// Its summary holds the effects of `analyze_inst`, read here.
fn p_info(s: &Stream<'_>) -> u64 {
    let mut sum = 0u64;
    for i in &s.p {
        let u = x86::usage_inst(i, x86::DEFAULT, |u| {
            black_box(u);
        });
        sum = sum.wrapping_add(u.map_or(1, |u| {
            u64::from(u.effects.written) ^ u64::from(u.effects.read)
        }));
    }
    sum
}
/// `analyze_inst` plus a full `usage_inst` visit, as the record row.
fn p_both(s: &Stream<'_>) -> u64 {
    let mut sum = 0u64;
    for i in &s.p {
        let e = x86::analyze_inst(i, x86::DEFAULT, None);
        let u = x86::usage_inst(i, x86::DEFAULT, |u| {
            black_box(u);
        });
        sum = sum.wrapping_add(u64::from(e.written) ^ u64::from(e.read) ^ u.is_ok() as u64);
    }
    sum
}
fn p_analyze(s: &Stream<'_>) -> u64 {
    let mut sum = 0u64;
    for i in &s.p {
        let e = x86::analyze_inst(i, x86::DEFAULT, None);
        sum = sum.wrapping_add(u64::from(e.written) ^ u64::from(e.read) ^ u64::from(e.reads));
    }
    sum
}
fn p_usage(s: &Stream<'_>) -> u64 {
    let mut sum = 0u64;
    for i in &s.p {
        let u = x86::usage_inst(i, x86::DEFAULT, |u| {
            black_box(u);
        });
        sum = sum.wrapping_add(u.map_or(0, |u| u64::from(u.unknown) + 1));
    }
    sum
}
fn p_touch(s: &Stream<'_>) -> u64 {
    let mut sum = 0u64;
    for i in &s.p {
        sum = sum.wrapping_add(u64::from(i.code()) ^ i.modifiers() ^ i.operand_count() as u64);
    }
    sum
}
/// Reads the fields every query needs, as a floor for record traffic.
fn v_touch(s: &Stream<'_>) -> u64 {
    let mut sum = 0u64;
    for i in &s.v {
        sum = sum.wrapping_add(u64::from(i.code) ^ i.modifiers ^ i.operands().len() as u64);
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
fn none(_: &Stream<'_>) -> u64 {
    0
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = std::path::Path::new(&args[1]);
    let rounds: usize = args.get(2).map_or(5, |s| s.parse().unwrap());
    let target: usize = args.get(3).map_or(200_000, |s| s.parse().unwrap());
    let parts = args.iter().any(|a| a == "--parts");
    let only = args
        .iter()
        .position(|a| a == "--stream")
        .map(|k| args[k + 1].clone());
    let names: Vec<&str> = ["mixed", "backend", "cpp", "holdout"]
        .into_iter()
        .filter(|n| only.as_deref().is_none_or(|o| o == *n))
        .collect();
    let data: Vec<_> = names
        .iter()
        .map(|n| std::fs::read(dir.join(format!("{n}.bin"))).unwrap())
        .collect();
    let streams: Vec<_> = names.iter().zip(&data).map(|(n, b)| load(n, b)).collect();
    let mut jobs: Vec<(&str, Job, Job)> = vec![("info", v_info, i_info), ("info-inst", p_info, i_info)];
    if parts {
        jobs.push(("analyze", v_analyze, none));
        jobs.push(("usage", v_usage, none));
        jobs.push(("touch", v_touch, none));
        jobs.push(("analyze+usage-inst", p_both, i_info));
        jobs.push(("analyze-inst", p_analyze, none));
        jobs.push(("usage-inst", p_usage, none));
        jobs.push(("touch-inst", p_touch, none));
    }
    println!("stream,operation,varcha_ns,iced_ns,ratio");
    for s in &streams {
        let n = s.v.len();
        let reps = target.div_ceil(n).max(1);
        for (name, v, i) in &jobs {
            let mut samples = [Vec::new(), Vec::new()];
            for r in 0..rounds {
                for k in 0..2 {
                    let side = if r % 2 == 0 { k } else { 1 - k };
                    let f = if side == 0 { *v } else { *i };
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
