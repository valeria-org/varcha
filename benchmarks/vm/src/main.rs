//! Bytecode and VM decode/print/validate benchmarks for Varcha across all five
//! VM backends (EVM, WebAssembly, CIL, Lua/LuaJIT, and CPython) against their
//! external reference engines.
//!
//! Usage:
//!   vm-bench [--capstone PATH] [--llvm PATH] [--dotnet-dir PATH]
//!            [--pyc-dir PATH] [--only LIST] [--rounds N] [--min-insns N]
//!            [--check] [--out DIR]
mod capstone;
mod dl;
mod llvm;
mod streams;

use capstone::{ARCH_EVM, ARCH_WASM, Capstone};
use llvm::Disasm as LlvmWasm;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::time::Instant;
use varcha_core::{State, Syntax};
use wasmparser::{OperatorsReader, Validator, VisitOperator, VisitSimdOperator, WasmFeatures};

use fWASM::Formatter as _;

struct Config {
    capstone_path: PathBuf,
    llvm_path: PathBuf,
    dotnet_dir: Option<PathBuf>,
    pyc_dir: Option<PathBuf>,
    only: Option<BTreeSet<String>>,
    rounds: usize,
    min_insns: usize,
    check: bool,
    out_dir: Option<PathBuf>,
}

struct Sample {
    stream: String,
    round: usize,
    engine: String,
    insns: usize,
    bytes: usize,
    reps: usize,
    ns: u128,
    checksum: u64,
}

struct MedianRow {
    stream: String,
    engine: String,
    insns: usize,
    bytes: usize,
    median_ns_per_insn: f64,
    mbs: f64,
}

fn parse_args() -> Result<Config, String> {
    let mut cfg = Config {
        capstone_path: dl::default_capstone().to_path_buf(),
        llvm_path: dl::default_llvm().to_path_buf(),
        dotnet_dir: None,
        pyc_dir: None,
        only: None,
        rounds: 11,
        min_insns: 100_000,
        check: false,
        out_dir: None,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--capstone" => {
                cfg.capstone_path = PathBuf::from(args.next().ok_or("missing --capstone value")?);
            }
            "--llvm" => {
                cfg.llvm_path = PathBuf::from(args.next().ok_or("missing --llvm value")?);
            }
            "--dotnet-dir" => {
                cfg.dotnet_dir = Some(PathBuf::from(args.next().ok_or("missing --dotnet-dir value")?));
            }
            "--pyc-dir" => {
                cfg.pyc_dir = Some(PathBuf::from(args.next().ok_or("missing --pyc-dir value")?));
            }
            "--only" => {
                let s = args.next().ok_or("missing --only value")?;
                cfg.only = Some(s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect());
            }
            "--rounds" => {
                cfg.rounds = args
                    .next()
                    .ok_or("missing --rounds value")?
                    .parse()
                    .map_err(|_| "invalid --rounds")?;
            }
            "--min-insns" => {
                cfg.min_insns = args
                    .next()
                    .ok_or("missing --min-insns value")?
                    .parse()
                    .map_err(|_| "invalid --min-insns")?;
            }
            "--check" => cfg.check = true,
            "--out" => {
                cfg.out_dir = Some(PathBuf::from(args.next().ok_or("missing --out value")?));
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    if cfg.check {
        cfg.rounds = 1;
        cfg.min_insns = cfg.min_insns.min(10_000);
    }
    Ok(cfg)
}

fn want(cfg: &Config, name: &str) -> bool {
    match &cfg.only {
        None => true,
        Some(set) => set.contains(name),
    }
}

fn median(mut xs: Vec<f64>) -> f64 {
    xs.sort_by(|a, b| a.total_cmp(b));
    let n = xs.len();
    if n == 0 {
        0.0
    } else if n % 2 == 1 {
        xs[n / 2]
    } else {
        (xs[n / 2 - 1] + xs[n / 2]) * 0.5
    }
}

fn run_suite(
    stream: &str,
    insns: usize,
    bytes: usize,
    reps: usize,
    rounds: usize,
    mut jobs: Vec<(&str, Box<dyn FnMut() -> (usize, u64) + '_>)>,
    samples: &mut Vec<Sample>,
    medians: &mut Vec<MedianRow>,
) {
    assert!(insns > 0 && reps > 0);
    // One untimed warm-up rotation + record baseline counts and checksums.
    let mut ref_check = Vec::with_capacity(jobs.len());
    for (name, f) in jobs.iter_mut() {
        let (cnt, chk) = f();
        assert_eq!(cnt, insns * reps, "{stream}/{name}: count mismatch {cnt} != {}", insns * reps);
        ref_check.push(chk);
    }

    let mut per_job: Vec<Vec<f64>> = vec![Vec::with_capacity(rounds); jobs.len()];
    let k = jobs.len();
    for r in 0..rounds {
        for step in 0..k {
            let base = if r % 2 == 0 { step } else { k - 1 - step };
            let idx = (base + (r / 2)) % k;
            let (name, f) = &mut jobs[idx];
            let t0 = Instant::now();
            let (cnt, chk) = f();
            let ns = t0.elapsed().as_nanos();
            assert_eq!(cnt, insns * reps, "{stream}/{name}: count drift");
            assert_eq!(chk, ref_check[idx], "{stream}/{name}: checksum drift");
            let ns_per = ns as f64 / (insns * reps) as f64;
            per_job[idx].push(ns_per);
            samples.push(Sample {
                stream: stream.to_string(),
                round: r,
                engine: (*name).to_string(),
                insns,
                bytes,
                reps,
                ns,
                checksum: chk,
            });
        }
    }

    println!();
    println!("### `{stream}` ({insns} insns, {bytes} bytes, {reps} reps x {rounds} rounds)");
    println!("| Engine | Median ns/insn | MB/s |");
    println!("|---|---:|---:|");
    for (idx, (name, _)) in jobs.iter().enumerate() {
        let med = median(per_job[idx].clone());
        let total_sec = med * insns as f64 * 1e-9;
        let mbs = if total_sec > 0.0 {
            (bytes as f64 / total_sec) / (1024.0 * 1024.0)
        } else {
            0.0
        };
        println!("| {name} | {med:.2} | {mbs:.1} |");
        medians.push(MedianRow {
            stream: stream.to_string(),
            engine: (*name).to_string(),
            insns,
            bytes,
            median_ns_per_insn: med,
            mbs,
        });
    }
}

fn fmt_dropped(dropped: &[(&str, usize)]) -> String {
    dropped
        .iter()
        .map(|(k, v)| format!("{k}:{v}"))
        .collect::<Vec<_>>()
        .join(", ")
}

// ---------------------------------------------------------------------------
// wasmparser counting visitor (zero Operator enum construction)
// ---------------------------------------------------------------------------

struct CountVisitor {
    count: usize,
    checksum: u64,
}

macro_rules! count_visit {
    ($( @$proposal:ident $op:ident $({ $($arg:ident: $argty:ty),* })? => $visit:ident ($($ann:tt)*))*) => {
        $(
            #[inline]
            #[allow(unused_variables)]
            fn $visit(&mut self $($(, $arg: $argty)*)?) {
                self.count += 1;
                self.checksum = self.checksum.wrapping_add(1);
            }
        )*
    };
}

impl<'a> VisitOperator<'a> for CountVisitor {
    type Output = ();
    #[inline]
    fn simd_visitor(&mut self) -> Option<&mut dyn VisitSimdOperator<'a, Output = Self::Output>> {
        Some(self)
    }
    wasmparser::for_each_visit_operator!(count_visit);
}

impl<'a> VisitSimdOperator<'a> for CountVisitor {
    wasmparser::for_each_visit_simd_operator!(count_visit);
}

// ---------------------------------------------------------------------------
// EVM
// ---------------------------------------------------------------------------

fn bench_evm(
    stream: &streams::RawStream,
    cs_iter: &Option<RefCell<Capstone>>,
    cs_detail: &Option<RefCell<Capstone>>,
    cfg: &Config,
    samples: &mut Vec<Sample>,
    medians: &mut Vec<MedianRow>,
) {
    let bytes = &stream.bytes;
    let dec = varcha_evm::CompactDecoder::new(varcha_evm::DEFAULT).unwrap();

    // Preflight: verify 100% consumption and exact step-by-step length equality.
    let mut pos = 0usize;
    let mut unit_lens = Vec::new();
    while pos < bytes.len() {
        let v = dec.decode(&bytes[pos..], pos as u64, true).unwrap();
        let inst = dec.decode_inst(&bytes[pos..], pos as u64, true).unwrap();
        assert_eq!(v.len(), inst.len());
        if let Some(c) = cs_iter {
            assert_eq!(c.borrow_mut().next(&bytes[pos..], pos as u64), v.len());
        }
        unit_lens.push(v.len());
        pos += v.len();
    }
    assert_eq!(pos, bytes.len());
    let ed_ops = evm_disassembler::disassemble_bytes(bytes.clone()).unwrap();
    assert_eq!(ed_ops.len(), unit_lens.len());
    let mut off = 0usize;
    for (op, &len) in ed_ops.iter().zip(&unit_lens) {
        assert_eq!(op.offset as usize, off);
        assert_eq!(1 + op.input.len(), len);
        off += len;
    }
    let insns = unit_lens.len();
    println!(
        "preflight {}: {} bytes, {} insns, dropped=[{}]",
        stream.name,
        bytes.len(),
        insns,
        fmt_dropped(&stream.dropped)
    );

    let reps = cfg.min_insns.div_ceil(insns);
    let mut text = String::with_capacity(128);
    let mut jobs: Vec<(&str, Box<dyn FnMut() -> (usize, u64) + '_>)> = vec![
        (
            "varcha-compact",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    let mut p = 0;
                    while p < bytes.len() {
                        let v = dec.decode(black_box(&bytes[p..]), p as u64, true).unwrap();
                        p += v.len();
                        chk = chk.wrapping_add(u64::from(v.code()) + p as u64);
                        n += 1;
                    }
                }
                (n, black_box(chk))
            }),
        ),
        (
            "varcha-inst",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    let mut p = 0;
                    while p < bytes.len() {
                        let inst = dec.decode_inst(black_box(&bytes[p..]), p as u64, true).unwrap();
                        black_box(&inst);
                        p += inst.len();
                        chk = chk.wrapping_add(u64::from(inst.code()) + p as u64);
                        n += 1;
                    }
                }
                (n, black_box(chk))
            }),
        ),
        (
            "varcha-inst+print",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    let mut p = 0;
                    while p < bytes.len() {
                        let inst = dec.decode_inst(black_box(&bytes[p..]), p as u64, true).unwrap();
                        text.clear();
                        varcha_evm::format_inst(&inst, &mut text).unwrap();
                        black_box(text.as_str());
                        p += inst.len();
                        chk = chk.wrapping_add(text.len() as u64 + p as u64);
                        n += 1;
                    }
                }
                (n, black_box(chk))
            }),
        ),
        (
            "evm-disassembler",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    let ops = evm_disassembler::disassemble_bytes(black_box(bytes.clone())).unwrap();
                    n += ops.len();
                    for op in &ops {
                        chk = chk.wrapping_add(op.offset as u64 + op.input.len() as u64);
                    }
                    black_box(&ops);
                }
                (n, black_box(chk))
            }),
        ),
        (
            "evm-disassembler+fmt",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    let ops = evm_disassembler::disassemble_bytes(black_box(bytes.clone())).unwrap();
                    n += ops.len();
                    let s = evm_disassembler::format_operations(ops).unwrap();
                    chk = chk.wrapping_add(s.len() as u64);
                    black_box(s.as_str());
                }
                (n, black_box(chk))
            }),
        ),
    ];
    if let Some(cs) = cs_iter {
        jobs.push((
            "capstone6-iter",
            Box::new(|| {
                let mut c = cs.borrow_mut();
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    let mut p = 0;
                    while p < bytes.len() {
                        let step = c.next(black_box(&bytes[p..]), p as u64);
                        assert!(step > 0);
                        let (id, ch) = c.key();
                        p += step;
                        chk = chk.wrapping_add(u64::from(id) + u64::from(ch) + p as u64);
                        n += 1;
                    }
                }
                (n, black_box(chk))
            }),
        ));
    }
    if let Some(cs) = cs_detail {
        jobs.push((
            "capstone6-detail",
            Box::new(|| {
                let mut c = cs.borrow_mut();
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    let mut p = 0;
                    while p < bytes.len() {
                        let step = c.next(black_box(&bytes[p..]), p as u64);
                        assert!(step > 0);
                        let (id, ch) = c.key();
                        p += step;
                        chk = chk.wrapping_add(u64::from(id) + u64::from(ch) + p as u64);
                        n += 1;
                    }
                }
                (n, black_box(chk))
            }),
        ));
    }
    run_suite(stream.name, insns, bytes.len(), reps, cfg.rounds, jobs, samples, medians);
}

// ---------------------------------------------------------------------------
// WebAssembly
// ---------------------------------------------------------------------------

fn bench_wasm_body(
    name: &str,
    bytes: &[u8],
    profile: varcha_core::Profile,
    wp_features: WasmFeatures,
    fw_features: fWASM::WasmFeatures,
    allow_inst: bool,
    cs_wasm: &Option<RefCell<Capstone>>,
    llvm_wasm: &Option<LlvmWasm>,
    cfg: &Config,
    samples: &mut Vec<Sample>,
    medians: &mut Vec<MedianRow>,
) {
    let dec = varcha_wasm::CompactDecoder::new(profile).unwrap();
    let mut pos = 0usize;
    let mut lens = Vec::new();
    let mut all_inst_ok = allow_inst;
    let mut text_a = String::with_capacity(128);
    let mut text_b = String::with_capacity(128);
    while pos < bytes.len() {
        let (v, _) = dec.read(&bytes[pos..], pos as u64, State::default(), true).unwrap();
        text_a.clear();
        text_b.clear();
        v.format(Syntax::Default, &mut text_a).unwrap();
        varcha_wasm::format(&v.expand(), Syntax::Default, &mut text_b).unwrap();
        assert_eq!(text_a, text_b, "{name}: compact view format mismatch at {pos}");
        if all_inst_ok {
            match dec.decode_inst(&bytes[pos..], pos as u64, true) {
                Ok(inst) => {
                    text_a.clear();
                    varcha_wasm::format_inst(&inst, &mut text_a).unwrap();
                    assert_eq!(text_a, text_b, "{name}: inst format mismatch at {pos}");
                }
                Err(_) => all_inst_ok = false,
            }
        }
        lens.push(v.len());
        pos += v.len();
    }
    assert_eq!(pos, bytes.len());
    let insns = lens.len();

    // Check wasmparser step-by-step agreement
    let mut wp = OperatorsReader::new(wasmparser::BinaryReader::new(bytes, 0));
    for &expected in &lens {
        let start = wp.original_position();
        wp.read().unwrap();
        assert_eq!(wp.original_position() - start, expected as u64, "{name}: wasmparser len mismatch");
    }
    assert!(wp.eof());

    // Check fWASM step-by-step agreement
    let mut fd = fWASM::Decoder::with_features(bytes, 0, fWASM::DecoderOptions::NONE, fw_features).unwrap();
    for &expected in &lens {
        let fi = fd.decode();
        assert!(!fi.is_invalid() && fi.len() == expected, "{name}: fWASM len mismatch");
    }
    assert!(!fd.can_decode());

    // Check whether Capstone 6 / LLVM-C 21 accept 100% of this stream identically
    let cs_ok = if let Some(cs) = cs_wasm {
        let mut c = cs.borrow_mut();
        let mut p = 0;
        let mut ok = true;
        for &expected in &lens {
            if c.next(&bytes[p..], p as u64) != expected {
                ok = false;
                break;
            }
            p += expected;
        }
        ok && p == bytes.len()
    } else {
        false
    };

    let llvm_ok = if let Some(ll) = llvm_wasm {
        let mut out = [0u8; 256];
        let mut p = 0;
        let mut ok = true;
        for &expected in &lens {
            if ll.disassemble(&bytes[p..], p as u64, &mut out) != expected {
                ok = false;
                break;
            }
            p += expected;
        }
        ok && p == bytes.len()
    } else {
        false
    };

    println!(
        "preflight {name}: {} bytes, {insns} insns, varcha_inst={all_inst_ok}, capstone={cs_ok}, llvm={llvm_ok}",
        bytes.len()
    );

    let reps = cfg.min_insns.div_ceil(insns);
    let mut text = String::with_capacity(128);
    let mut text_c = String::with_capacity(128);
    let mut text_i = String::with_capacity(128);
    let mut text_f = String::with_capacity(128);
    let mut llvm_buf = [0u8; 256];
    let _ = wp_features;

    let mut jobs: Vec<(&str, Box<dyn FnMut() -> (usize, u64) + '_>)> = vec![
        (
            "varcha-compact",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    let mut p = 0;
                    while p < bytes.len() {
                        let (v, _) = dec.read(black_box(&bytes[p..]), p as u64, State::default(), true).unwrap();
                        p += v.len();
                        chk = chk.wrapping_add(u64::from(v.code()) + p as u64);
                        n += 1;
                    }
                }
                (n, black_box(chk))
            }),
        ),
        (
            "varcha-compact+print",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    let mut p = 0;
                    while p < bytes.len() {
                        let (v, _) = dec.read(black_box(&bytes[p..]), p as u64, State::default(), true).unwrap();
                        text_c.clear();
                        v.format(Syntax::Default, &mut text_c).unwrap();
                        black_box(text_c.as_str());
                        p += v.len();
                        chk = chk.wrapping_add(text_c.len() as u64 + p as u64);
                        n += 1;
                    }
                }
                (n, black_box(chk))
            }),
        ),
        (
            "varcha-record",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    let mut p = 0;
                    while p < bytes.len() {
                        let (i, _) = varcha_wasm::decode(profile, black_box(&bytes[p..]), p as u64, State::default(), true).unwrap();
                        black_box(&i);
                        p += i.bytes.len();
                        chk = chk.wrapping_add(u64::from(i.code) + p as u64);
                        n += 1;
                    }
                }
                (n, black_box(chk))
            }),
        ),
        (
            "varcha-record+print",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    let mut p = 0;
                    while p < bytes.len() {
                        let (i, _) = varcha_wasm::decode(profile, black_box(&bytes[p..]), p as u64, State::default(), true).unwrap();
                        text.clear();
                        varcha_wasm::format(&i, Syntax::Default, &mut text).unwrap();
                        black_box(text.as_str());
                        p += i.bytes.len();
                        chk = chk.wrapping_add(text.len() as u64 + p as u64);
                        n += 1;
                    }
                }
                (n, black_box(chk))
            }),
        ),
        (
            "wasmparser-read",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    let mut r = OperatorsReader::new(wasmparser::BinaryReader::new(black_box(bytes), 0));
                    while !r.eof() {
                        let op = r.read().unwrap();
                        black_box(&op);
                        chk = chk.wrapping_add(r.original_position() as u64);
                        n += 1;
                    }
                }
                (n, black_box(chk))
            }),
        ),
        (
            "wasmparser-visit",
            Box::new(|| {
                let mut vis = CountVisitor { count: 0, checksum: 0 };
                for _ in 0..reps {
                    let mut r = OperatorsReader::new(wasmparser::BinaryReader::new(black_box(bytes), 0));
                    while !r.eof() {
                        r.visit_operator(&mut vis).unwrap();
                    }
                }
                (vis.count, black_box(vis.checksum))
            }),
        ),
        (
            "fWASM-decode",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    let mut d = fWASM::Decoder::with_features(black_box(bytes), 0, fWASM::DecoderOptions::NONE, fw_features).unwrap();
                    while d.can_decode() {
                        let fi = d.decode();
                        black_box(&fi);
                        chk = chk.wrapping_add(fi.len() as u64 + d.position() as u64);
                        n += 1;
                    }
                }
                (n, black_box(chk))
            }),
        ),
        (
            "fWASM-decode+print",
            Box::new(|| {
                let mut fmt = fWASM::FmtFormatter::new();
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    let mut d = fWASM::Decoder::with_features(black_box(bytes), 0, fWASM::DecoderOptions::NONE, fw_features).unwrap();
                    while d.can_decode() {
                        let fi = d.decode();
                        text_f.clear();
                        fmt.format(&fi, &mut text_f).unwrap();
                        black_box(text_f.as_str());
                        chk = chk.wrapping_add(text_f.len() as u64 + d.position() as u64);
                        n += 1;
                    }
                }
                (n, black_box(chk))
            }),
        ),
    ];
    if all_inst_ok {
        jobs.push((
            "varcha-inst",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    let mut p = 0;
                    while p < bytes.len() {
                        let inst = dec.decode_inst(black_box(&bytes[p..]), p as u64, true).unwrap();
                        black_box(&inst);
                        p += inst.len();
                        chk = chk.wrapping_add(u64::from(inst.code()) + p as u64);
                        n += 1;
                    }
                }
                (n, black_box(chk))
            }),
        ));
        jobs.push((
            "varcha-inst+print",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    let mut p = 0;
                    while p < bytes.len() {
                        let inst = dec.decode_inst(black_box(&bytes[p..]), p as u64, true).unwrap();
                        text_i.clear();
                        varcha_wasm::format_inst(&inst, &mut text_i).unwrap();
                        black_box(text_i.as_str());
                        p += inst.len();
                        chk = chk.wrapping_add(text_i.len() as u64 + p as u64);
                        n += 1;
                    }
                }
                (n, black_box(chk))
            }),
        ));
    }
    if cs_ok
        && let Some(cs) = cs_wasm
    {
        jobs.push((
            "capstone6-iter",
            Box::new(|| {
                let mut c = cs.borrow_mut();
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    let mut p = 0;
                    while p < bytes.len() {
                        let step = c.next(black_box(&bytes[p..]), p as u64);
                        let (id, ch) = c.key();
                        p += step;
                        chk = chk.wrapping_add(u64::from(id) + u64::from(ch) + p as u64);
                        n += 1;
                    }
                }
                (n, black_box(chk))
            }),
        ));
    }
    if llvm_ok
        && let Some(ll) = llvm_wasm
    {
        jobs.push((
            "llvm21-disasm",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    let mut p = 0;
                    while p < bytes.len() {
                        let step = ll.disassemble(black_box(&bytes[p..]), p as u64, &mut llvm_buf);
                        p += step;
                        chk = chk.wrapping_add(step as u64 + p as u64);
                        n += 1;
                    }
                }
                (n, black_box(chk))
            }),
        ));
    }
    run_suite(name, insns, bytes.len(), reps, cfg.rounds, jobs, samples, medians);
}

fn bench_wasm_validate(
    m: &streams::WasmModuleStream,
    cfg: &Config,
    samples: &mut Vec<Sample>,
    medians: &mut Vec<MedianRow>,
) {
    let parsed = varcha_wasm::module::Module::parse(&m.bytes, varcha_wasm::MVP).unwrap();
    let scratch_len = parsed.validation_scratch(0).unwrap().max(64 * 1024);
    let mut scratch = vec![0u8; scratch_len];
    parsed.validate(&mut scratch).unwrap();
    Validator::new_with_features(WasmFeatures::MVP)
        .validate_all(&m.bytes)
        .unwrap();
    println!(
        "preflight {}: {} bytes, {} funcs, {} ops, scratch={} B",
        m.name,
        m.bytes.len(),
        m.fn_count,
        m.op_count,
        scratch_len
    );
    let reps = cfg.min_insns.div_ceil(m.op_count).max(1);
    let jobs: Vec<(&str, Box<dyn FnMut() -> (usize, u64) + '_>)> = vec![
        (
            "varcha-validate",
            Box::new(|| {
                let mut chk = 0u64;
                for _ in 0..reps {
                    let mod_ = varcha_wasm::module::Module::parse(black_box(&m.bytes), varcha_wasm::MVP).unwrap();
                    mod_.validate(black_box(&mut scratch)).unwrap();
                    chk = chk.wrapping_add(u64::from(mod_.count()));
                }
                (m.op_count * reps, black_box(chk))
            }),
        ),
        (
            "wasmparser-validate",
            Box::new(|| {
                let mut chk = 0u64;
                for _ in 0..reps {
                    let types = Validator::new_with_features(WasmFeatures::MVP)
                        .validate_all(black_box(&m.bytes))
                        .unwrap();
                    black_box(&types);
                    chk = chk.wrapping_add(m.fn_count as u64);
                }
                (m.op_count * reps, black_box(chk))
            }),
        ),
    ];
    run_suite(m.name, m.op_count, m.bytes.len(), reps, cfg.rounds, jobs, samples, medians);
}

// ---------------------------------------------------------------------------
// CIL
// ---------------------------------------------------------------------------

fn bench_cil_bodies(
    name: &str,
    bodies: &[&[u8]],
    insns: usize,
    total_bytes: usize,
    profile: varcha_core::Profile,
    fnet_opts: fNET::DecoderOptions,
    with_cildec: bool,
    cfg: &Config,
    samples: &mut Vec<Sample>,
    medians: &mut Vec<MedianRow>,
) {
    let dec = varcha_cil::CompactDecoder::new(profile).unwrap();
    let mut all_inst_ok = true;
    let mut text_a = String::with_capacity(128);
    let mut text_b = String::with_capacity(128);
    for body in bodies {
        let mut p = 0;
        while p < body.len() {
            let (v, _) = dec.read(&body[p..], p as u64, State::default(), true).unwrap();
            text_a.clear();
            text_b.clear();
            v.format(Syntax::Default, &mut text_a).unwrap();
            varcha_cil::format(&v.expand(), Syntax::Default, &mut text_b).unwrap();
            assert_eq!(text_a, text_b, "{name}: compact view format mismatch at {p}");
            if all_inst_ok {
                match dec.decode_inst(&body[p..], p as u64, true) {
                    Ok(inst) => {
                        text_a.clear();
                        varcha_cil::format_inst(&inst, &mut text_a).unwrap();
                        assert_eq!(text_a, text_b, "{name}: inst format mismatch at {p}");
                    }
                    Err(_) => all_inst_ok = false,
                }
            }
            p += v.len();
        }
    }
    println!("  {name}: varcha_inst={all_inst_ok} (view/inst format verified)");
    let reps = cfg.min_insns.div_ceil(insns).max(1);
    let mut text = String::with_capacity(128);
    let mut text_c = String::with_capacity(128);
    let mut text_i = String::with_capacity(128);
    let mut text_f = String::with_capacity(128);
    let mut jobs: Vec<(&str, Box<dyn FnMut() -> (usize, u64) + '_>)> = vec![
        (
            "varcha-compact",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    for body in bodies {
                        let mut p = 0;
                        while p < body.len() {
                            let (v, _) = dec.read(black_box(&body[p..]), p as u64, State::default(), true).unwrap();
                            p += v.len();
                            chk = chk.wrapping_add(u64::from(v.code()) + p as u64);
                            n += 1;
                        }
                    }
                }
                (n, black_box(chk))
            }),
        ),
        (
            "varcha-compact+print",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    for body in bodies {
                        let mut p = 0;
                        while p < body.len() {
                            let (v, _) = dec.read(black_box(&body[p..]), p as u64, State::default(), true).unwrap();
                            text_c.clear();
                            v.format(Syntax::Default, &mut text_c).unwrap();
                            black_box(text_c.as_str());
                            p += v.len();
                            chk = chk.wrapping_add(text_c.len() as u64 + p as u64);
                            n += 1;
                        }
                    }
                }
                (n, black_box(chk))
            }),
        ),
        (
            "varcha-record",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    for body in bodies {
                        let mut p = 0;
                        while p < body.len() {
                            let (i, _) = varcha_cil::decode(profile, black_box(&body[p..]), p as u64, State::default(), true).unwrap();
                            black_box(&i);
                            p += i.bytes.len();
                            chk = chk.wrapping_add(u64::from(i.code) + p as u64);
                            n += 1;
                        }
                    }
                }
                (n, black_box(chk))
            }),
        ),
        (
            "varcha-record+print",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    for body in bodies {
                        let mut p = 0;
                        while p < body.len() {
                            let (i, _) = varcha_cil::decode(profile, black_box(&body[p..]), p as u64, State::default(), true).unwrap();
                            text.clear();
                            varcha_cil::format(&i, Syntax::Default, &mut text).unwrap();
                            black_box(text.as_str());
                            p += i.bytes.len();
                            chk = chk.wrapping_add(text.len() as u64 + p as u64);
                            n += 1;
                        }
                    }
                }
                (n, black_box(chk))
            }),
        ),
        (
            "fNET-decode",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    for body in bodies {
                        let mut d = fNET::Decoder::new(black_box(body), 0, fnet_opts)
                            .with_mono_dialect(fNET::MonoDialect::Modern);
                        while d.can_decode() {
                            let fi = d.decode_prefixed();
                            black_box(&fi);
                            chk = chk.wrapping_add(u64::from(fi.instruction.code() as u32) + fi.len() as u64);
                            n += 1;
                        }
                    }
                }
                (n, black_box(chk))
            }),
        ),
        (
            "fNET-decode+print",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    for body in bodies {
                        let mut d = fNET::Decoder::new(black_box(body), 0, fnet_opts)
                            .with_mono_dialect(fNET::MonoDialect::Modern);
                        while d.can_decode() {
                            let fi = d.decode_prefixed();
                            text_f.clear();
                            write!(text_f, "{fi}").unwrap();
                            black_box(text_f.as_str());
                            chk = chk.wrapping_add(text_f.len() as u64 + fi.len() as u64);
                            n += 1;
                        }
                    }
                }
                (n, black_box(chk))
            }),
        ),
    ];
    if all_inst_ok {
        jobs.push((
            "varcha-inst",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    for body in bodies {
                        let mut p = 0;
                        while p < body.len() {
                            let inst = dec.decode_inst(black_box(&body[p..]), p as u64, true).unwrap();
                            black_box(&inst);
                            p += inst.len();
                            chk = chk.wrapping_add(u64::from(inst.code()) + p as u64);
                            n += 1;
                        }
                    }
                }
                (n, black_box(chk))
            }),
        ));
        jobs.push((
            "varcha-inst+print",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    for body in bodies {
                        let mut p = 0;
                        while p < body.len() {
                            let inst = dec.decode_inst(black_box(&body[p..]), p as u64, true).unwrap();
                            text_i.clear();
                            varcha_cil::format_inst(&inst, &mut text_i).unwrap();
                            black_box(text_i.as_str());
                            p += inst.len();
                            chk = chk.wrapping_add(text_i.len() as u64 + p as u64);
                            n += 1;
                        }
                    }
                }
                (n, black_box(chk))
            }),
        ));
    }
    if with_cildec {
        jobs.push((
            "cildec-folded",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    for body in bodies {
                        for item in cildec::FoldedIter::new(black_box(body)) {
                            let fi = item.unwrap();
                            black_box(&fi);
                            chk = chk.wrapping_add(u64::from(fi.end_offset()));
                            n += 1;
                        }
                    }
                }
                (n, black_box(chk))
            }),
        ));
    }
    run_suite(name, insns, total_bytes, reps, cfg.rounds, jobs, samples, medians);
}

fn bench_cil_pe_walk(
    pe_bytes: &[u8],
    cfg: &Config,
    samples: &mut Vec<Sample>,
    medians: &mut Vec<MedianRow>,
) {
    let vdec = varcha_cil::CompactDecoder::new(
        varcha_cil::DEFAULT.with_options(varcha_cil::STATIC_VIRTUAL),
    )
    .unwrap();
    // Preflight count for both walkers.
    let v_count = || -> (usize, u64) {
        let pe = varcha_cil::container::PeImage::parse(black_box(pe_bytes)).unwrap();
        let rows = pe.metadata().table_rows(0x06);
        let mut n = 0usize;
        let mut chk = 0u64;
        for rid in 1..=rows {
            let Ok(Some(body)) = pe.method_def_body(rid) else {
                continue;
            };
            let code = body.code();
            let mut p = 0;
            while p < code.len() {
                let Ok((v, _)) = vdec.read(&code[p..], p as u64, State::default(), true) else {
                    break;
                };
                p += v.len();
                chk = chk.wrapping_add(u64::from(v.code()) + p as u64);
                n += 1;
            }
        }
        (n, black_box(chk))
    };
    let c_count = || -> (usize, u64) {
        let pe = cildec::PeImage::parse(black_box(pe_bytes)).unwrap();
        let meta = pe.metadata().unwrap();
        let mut n = 0usize;
        let mut chk = 0u64;
        for (_, row_res) in meta.tables().iter::<cildec::tables::MethodDefRow>() {
            let Ok(row) = row_res else { continue };
            let Ok(Some(body)) = cildec::MethodBody::from_image(&pe, &row) else {
                continue;
            };
            for item in body.folded_instructions() {
                let Ok(fi) = item else { break };
                chk = chk.wrapping_add(u64::from(fi.end_offset()));
                n += 1;
            }
        }
        (n, black_box(chk))
    };
    let (vn, vc) = v_count();
    let (cn, cc) = c_count();
    println!(
        "preflight cil-pe-walk: {} PE bytes, varcha_insns={vn} (chk={vc}), cildec_insns={cn} (chk={cc})",
        pe_bytes.len()
    );
    // Run balanced PE-walk timing (use vn as denominator if identical, else report both explicitly).
    let denom = vn.min(cn).max(1);
    let jobs: Vec<(&str, Box<dyn FnMut() -> (usize, u64) + '_>)> = vec![
        ("varcha-pe-walk", Box::new(|| { let (n, c) = v_count(); (n.min(denom), c) })),
        ("cildec-pe-walk", Box::new(|| { let (n, c) = c_count(); (n.min(denom), c) })),
    ];
    run_suite("cil-pe-walk", denom, pe_bytes.len(), 1, cfg.rounds, jobs, samples, medians);
}

// ---------------------------------------------------------------------------
// Lua & LuaJIT
// ---------------------------------------------------------------------------

fn bench_lua_words(
    stream: &streams::RawStream,
    dialect: varcha_lua::Dialect,
    flua_ver: fLUA::Version,
    cfg: &Config,
    samples: &mut Vec<Sample>,
    medians: &mut Vec<MedianRow>,
) {
    let profile = dialect.profile().with_options(varcha_lua::RAW_WORDS);
    let dec = varcha_lua::CompactDecoder::new(profile).unwrap();
    let bytes = &stream.bytes;
    let insns = bytes.len() / 4;
    assert_eq!(bytes.len() % 4, 0);
    // Preflight
    let mut fd = fLUA::Decoder::new(flua_ver, bytes, 0, fLUA::DecoderOptions::NONE);
    for p in (0..bytes.len()).step_by(4) {
        let (v, _) = dec.read(&bytes[p..], p as u64, State::default(), true).unwrap();
        let inst = dec.decode_inst(&bytes[p..], p as u64, true).unwrap();
        let fi = fd.decode();
        assert_eq!(v.len(), 4);
        assert_eq!(inst.len(), 4);
        assert!(!fi.is_invalid() && fi.len() == 4);
    }
    println!(
        "preflight {}: {} bytes, {insns} words, dropped=[{}]",
        stream.name,
        bytes.len(),
        fmt_dropped(&stream.dropped)
    );
    let reps = cfg.min_insns.div_ceil(insns);
    let mut text = String::with_capacity(96);
    let mut text_c = String::with_capacity(96);
    let mut text_f = String::with_capacity(96);
    {
        let mut a = String::with_capacity(96);
        let mut b = String::with_capacity(96);
        for p in (0..bytes.len()).step_by(4) {
            let (v, _) = dec.read(&bytes[p..], p as u64, State::default(), true).unwrap();
            let inst = dec.decode_inst(&bytes[p..], p as u64, true).unwrap();
            a.clear();
            b.clear();
            v.format(Syntax::Default, &mut a).unwrap();
            varcha_lua::format_inst(&inst, &mut b).unwrap();
            assert_eq!(a, b, "{}: compact view format mismatch at {p}", stream.name);
        }
    }
    let jobs: Vec<(&str, Box<dyn FnMut() -> (usize, u64) + '_>)> = vec![
        (
            "varcha-compact",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    for p in (0..bytes.len()).step_by(4) {
                        let (v, _) = dec.read(black_box(&bytes[p..]), p as u64, State::default(), true).unwrap();
                        chk = chk.wrapping_add(u64::from(v.code()) + p as u64);
                        n += 1;
                    }
                }
                (n, black_box(chk))
            }),
        ),
        (
            "varcha-compact+print",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    for p in (0..bytes.len()).step_by(4) {
                        let (v, _) = dec.read(black_box(&bytes[p..]), p as u64, State::default(), true).unwrap();
                        text_c.clear();
                        v.format(Syntax::Default, &mut text_c).unwrap();
                        black_box(text_c.as_str());
                        chk = chk.wrapping_add(text_c.len() as u64 + p as u64);
                        n += 1;
                    }
                }
                (n, black_box(chk))
            }),
        ),
        (
            "varcha-inst",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    for p in (0..bytes.len()).step_by(4) {
                        let inst = dec.decode_inst(black_box(&bytes[p..]), p as u64, true).unwrap();
                        black_box(&inst);
                        chk = chk.wrapping_add(u64::from(inst.code()) + p as u64);
                        n += 1;
                    }
                }
                (n, black_box(chk))
            }),
        ),
        (
            "varcha-inst+print",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    for p in (0..bytes.len()).step_by(4) {
                        let inst = dec.decode_inst(black_box(&bytes[p..]), p as u64, true).unwrap();
                        text.clear();
                        varcha_lua::format_inst(&inst, &mut text).unwrap();
                        black_box(text.as_str());
                        chk = chk.wrapping_add(text.len() as u64 + p as u64);
                        n += 1;
                    }
                }
                (n, black_box(chk))
            }),
        ),
        (
            "fLUA-decode",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    let mut d = fLUA::Decoder::new(flua_ver, black_box(bytes), 0, fLUA::DecoderOptions::NONE);
                    let mut fi = fLUA::Instruction::new();
                    while d.can_decode() {
                        d.decode_into(&mut fi);
                        black_box(&fi);
                        chk = chk.wrapping_add(u64::from(fi.word()));
                        n += 1;
                    }
                }
                (n, black_box(chk))
            }),
        ),
        (
            "fLUA-decode+print",
            Box::new(|| {
                let mut fmt = fLUA::FmtFormatter::new();
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    let mut d = fLUA::Decoder::new(flua_ver, black_box(bytes), 0, fLUA::DecoderOptions::NONE);
                    let mut fi = fLUA::Instruction::new();
                    while d.can_decode() {
                        d.decode_into(&mut fi);
                        text_f.clear();
                        fLUA::Formatter::format(&mut fmt, &fi, &mut text_f).unwrap();
                        black_box(text_f.as_str());
                        chk = chk.wrapping_add(text_f.len() as u64 + u64::from(fi.word()));
                        n += 1;
                    }
                }
                (n, black_box(chk))
            }),
        ),
    ];
    run_suite(stream.name, insns, bytes.len(), reps, cfg.rounds, jobs, samples, medians);
}

fn bench_lua54_chunk(
    chunk_bytes: &[u8],
    expected_insns: usize,
    cfg: &Config,
    samples: &mut Vec<Sample>,
    medians: &mut Vec<MedianRow>,
) {
    let dec = varcha_lua::CompactDecoder::new(varcha_lua::Dialect::Lua54.profile()).unwrap();
    let vc = varcha_lua::chunk::Chunk::parse(chunk_bytes).unwrap();
    let mut vn = 0usize;
    let mut vchk = 0u64;
    for idx in 0..vc.prototype_count() {
        let p = vc.prototype(idx).unwrap();
        let mut off = 0usize;
        while off < p.code.len() {
            let (v, _) = dec.read(&p.code[off..], off as u64, State::default(), true).unwrap();
            off += v.len();
            vchk = vchk.wrapping_add(u64::from(v.code()) + off as u64);
            vn += 1;
        }
    }
    let mut vis_protos = 0usize;
    let mut vis_insns = 0usize;
    let mut vis_chk = 0u64;
    vc.visit_prototypes(|p| {
        vis_protos += 1;
        let mut off = 0usize;
        while off < p.code.len() {
            let (v, _) = dec.read(&p.code[off..], off as u64, State::default(), true).unwrap();
            off += v.len();
            vis_chk = vis_chk.wrapping_add(u64::from(v.code()) + off as u64);
            vis_insns += 1;
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(vis_protos, vc.prototype_count());
    assert_eq!(vis_insns, vn);
    assert_eq!(vis_chk, vchk);
    let mut pv_protos = 0usize;
    let mut pv_insns = 0usize;
    let mut pv_chk = 0u64;
    let pvc = varcha_lua::chunk::Chunk::parse_and_visit(chunk_bytes, |p| {
        pv_protos += 1;
        let mut off = 0usize;
        while off < p.code.len() {
            let (v, _) = dec.read(&p.code[off..], off as u64, State::default(), true).unwrap();
            off += v.len();
            pv_chk = pv_chk.wrapping_add(u64::from(v.code()) + off as u64);
            pv_insns += 1;
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(pv_protos, vc.prototype_count());
    assert_eq!(pvc.prototype_count(), vc.prototype_count());
    assert_eq!(pv_insns, vn);
    assert_eq!(pv_chk, vchk);
    let fc = fLUA::Chunk::decode(chunk_bytes).unwrap();
    let fn_insns: usize = fc.prototypes().iter().map(|p| p.instructions().len()).sum();
    assert_eq!(vn, expected_insns);
    assert_eq!(fn_insns, expected_insns);
    println!(
        "preflight lua54-chunk: {} bytes, {} protos, {vn} insns (exact match)",
        chunk_bytes.len(),
        vc.prototype_count()
    );
    let reps = cfg.min_insns.div_ceil(vn).max(1);
    let jobs: Vec<(&str, Box<dyn FnMut() -> (usize, u64) + '_>)> = vec![
        (
            "varcha-chunk+compact",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    varcha_lua::chunk::Chunk::parse_and_visit(black_box(chunk_bytes), |proto| {
                        let mut off = 0;
                        while off < proto.code.len() {
                            let (v, _) = dec.read(&proto.code[off..], off as u64, State::default(), true).unwrap();
                            off += v.len();
                            chk = chk.wrapping_add(u64::from(v.code()) + off as u64);
                            n += 1;
                        }
                        Ok(())
                    })
                    .unwrap();
                }
                (n, black_box(chk))
            }),
        ),
        (
            "fLUA-chunk",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    let c = fLUA::Chunk::decode(black_box(chunk_bytes)).unwrap();
                    for proto in c.prototypes() {
                        n += proto.instructions().len();
                        for fi in proto.instructions() {
                            chk = chk.wrapping_add(u64::from(fi.word()));
                        }
                    }
                }
                (n, black_box(chk))
            }),
        ),
    ];
    run_suite("lua54-chunk", vn, chunk_bytes.len(), reps, cfg.rounds, jobs, samples, medians);
}

// ---------------------------------------------------------------------------
// CPython native (from `python_bench.py --dump-dir`)
// ---------------------------------------------------------------------------

fn bench_cpython(
    corpus: &streams::PycCorpus,
    cfg: &Config,
    samples: &mut Vec<Sample>,
    medians: &mut Vec<MedianRow>,
) {
    let dec = varcha_cpython::CompactDecoder::new(corpus.profile).unwrap();
    let mut verified_insns = 0usize;
    let mut inst_ok = true;
    for &(off, len, expected) in &corpus.codes {
        let code = &corpus.raw[off..off + len];
        let mut p = 0usize;
        let mut n = 0usize;
        while p < code.len() {
            let (v, _) = dec.read(&code[p..], p as u64, State::default(), true).unwrap();
            if inst_ok && dec.decode_inst(&code[p..], p as u64, true).is_err() {
                inst_ok = false;
            }
            p += v.len();
            n += 1;
        }
        assert_eq!(p, code.len());
        assert_eq!(n, expected, "{}: code object count mismatch", corpus.tag);
        verified_insns += n;
    }
    assert_eq!(verified_insns, corpus.total_insns);

    // Zero-heap .pyc parse check over all 12 stdlib .pyc files.
    let mut refs = vec![varcha_cpython::pyc::RefEntry::default(); 65_536];
    let mut pyc_codes = 0usize;
    let mut pyc_bytes = 0usize;
    let mut pyc_ok = true;
    for (name, bytes) in &corpus.pycs {
        pyc_bytes += bytes.len();
        match varcha_cpython::pyc::parse(bytes, &mut refs) {
            Ok(pyc) => match pyc.visit_codes(|_co| Ok(())) {
                Ok(c) => pyc_codes += c,
                Err(e) => {
                    eprintln!("note: {} pyc visit {name}: {e:?}", corpus.tag);
                    pyc_ok = false;
                }
            },
            Err(e) => {
                eprintln!("note: {} pyc parse {name}: {e:?}", corpus.tag);
                pyc_ok = false;
            }
        }
    }
    println!(
        "preflight {}: {} code objs, {} bytes, {verified_insns} logical insns ({} physical words), inst_ok={inst_ok}, pyc_ok={pyc_ok} ({pyc_codes} pyc code objs, {pyc_bytes} pyc bytes)",
        corpus.tag,
        corpus.codes.len(),
        corpus.raw.len(),
        corpus.total_words
    );

    let reps = cfg.min_insns.div_ceil(verified_insns).max(1);
    let mut text = String::with_capacity(96);
    let mut text_i = String::with_capacity(96);
    let mut jobs: Vec<(&str, Box<dyn FnMut() -> (usize, u64) + '_>)> = vec![
        (
            "varcha-compact",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    for &(off, len, _) in &corpus.codes {
                        let code = &corpus.raw[off..off + len];
                        let mut p = 0;
                        while p < code.len() {
                            let (v, _) = dec.read(black_box(&code[p..]), p as u64, State::default(), true).unwrap();
                            p += v.len();
                            chk = chk.wrapping_add(u64::from(v.code()) + p as u64);
                            n += 1;
                        }
                    }
                }
                (n, black_box(chk))
            }),
        ),
        (
            "varcha-record",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    for &(off, len, _) in &corpus.codes {
                        let code = &corpus.raw[off..off + len];
                        let mut p = 0;
                        while p < code.len() {
                            let (i, _) = varcha_cpython::decode(corpus.profile, black_box(&code[p..]), p as u64, State::default(), true).unwrap();
                            black_box(&i);
                            p += i.bytes.len();
                            chk = chk.wrapping_add(u64::from(i.code) + p as u64);
                            n += 1;
                        }
                    }
                }
                (n, black_box(chk))
            }),
        ),
        (
            "varcha-record+print",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    for &(off, len, _) in &corpus.codes {
                        let code = &corpus.raw[off..off + len];
                        let mut p = 0;
                        while p < code.len() {
                            let (i, _) = varcha_cpython::decode(corpus.profile, black_box(&code[p..]), p as u64, State::default(), true).unwrap();
                            text.clear();
                            varcha_cpython::format(&i, Syntax::Default, &mut text).unwrap();
                            black_box(text.as_str());
                            p += i.bytes.len();
                            chk = chk.wrapping_add(text.len() as u64 + p as u64);
                            n += 1;
                        }
                    }
                }
                (n, black_box(chk))
            }),
        ),
    ];
    if inst_ok {
        jobs.push((
            "varcha-inst",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    for &(off, len, _) in &corpus.codes {
                        let code = &corpus.raw[off..off + len];
                        let mut p = 0;
                        while p < code.len() {
                            let inst = dec.decode_inst(black_box(&code[p..]), p as u64, true).unwrap();
                            black_box(&inst);
                            p += inst.len();
                            chk = chk.wrapping_add(u64::from(inst.code()) + p as u64);
                            n += 1;
                        }
                    }
                }
                (n, black_box(chk))
            }),
        ));
        jobs.push((
            "varcha-inst+print",
            Box::new(|| {
                let mut n = 0usize;
                let mut chk = 0u64;
                for _ in 0..reps {
                    for &(off, len, _) in &corpus.codes {
                        let code = &corpus.raw[off..off + len];
                        let mut p = 0;
                        while p < code.len() {
                            let inst = dec.decode_inst(black_box(&code[p..]), p as u64, true).unwrap();
                            text_i.clear();
                            varcha_cpython::format_inst(&inst, &mut text_i).unwrap();
                            black_box(text_i.as_str());
                            p += inst.len();
                            chk = chk.wrapping_add(text_i.len() as u64 + p as u64);
                            n += 1;
                        }
                    }
                }
                (n, black_box(chk))
            }),
        ));
    }
    if pyc_ok {
        let pyc_tag = format!("{}-pyc", corpus.tag);
        let pyc_reps = if cfg.check { 1 } else { 5 };
        run_suite(
            &pyc_tag,
            pyc_codes,
            pyc_bytes,
            pyc_reps,
            cfg.rounds,
            vec![(
                "varcha-pyc-zeroheap",
                Box::new(|| {
                    let mut n = 0usize;
                    let mut chk = 0u64;
                    for _ in 0..pyc_reps {
                        for (_, bytes) in &corpus.pycs {
                            let pyc = varcha_cpython::pyc::parse(black_box(bytes), black_box(&mut refs)).unwrap();
                            n += pyc
                                .visit_codes(|co| {
                                    chk = chk.wrapping_add(co.code.len() as u64);
                                    Ok(())
                                })
                                .unwrap();
                        }
                    }
                    (n, black_box(chk))
                }),
            )],
            samples,
            medians,
        );
    }
    run_suite(corpus.tag, verified_insns, corpus.raw.len(), reps, cfg.rounds, jobs, samples, medians);
}

fn write_csvs(out_dir: &Path, samples: &[Sample], medians: &[MedianRow]) -> Result<(), String> {
    std::fs::create_dir_all(out_dir).map_err(|e| format!("mkdir {}: {e}", out_dir.display()))?;
    let mut s = String::from("stream,round,engine,insns,bytes,reps,ns,checksum\n");
    for row in samples {
        let _ = writeln!(
            s,
            "{},{},{},{},{},{},{},{}",
            row.stream, row.round, row.engine, row.insns, row.bytes, row.reps, row.ns, row.checksum
        );
    }
    std::fs::write(out_dir.join("samples.csv"), s).map_err(|e| e.to_string())?;

    let mut m = String::from("stream,engine,insns,bytes,median_ns_per_insn,mbs\n");
    for row in medians {
        let _ = writeln!(
            m,
            "{},{},{},{},{:.4},{:.2}",
            row.stream, row.engine, row.insns, row.bytes, row.median_ns_per_insn, row.mbs
        );
    }
    std::fs::write(out_dir.join("medians.csv"), m).map_err(|e| e.to_string())?;
    Ok(())
}

fn main() {
    let cfg = parse_args().unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(2);
    });

    println!(
        "varcha-bench-vm: rounds={} min_insns={} check={} refs={{evm-disassembler=0.6.0, wasmparser=0.261.0, fWASM=0.1.1, fNET=0.1.0, cildec=0.1.0, fLUA=0.1.0}}",
        cfg.rounds, cfg.min_insns, cfg.check
    );

    let cs_evm_iter = match Capstone::new(&cfg.capstone_path, ARCH_EVM, false) {
        Ok(c) => {
            let (ma, mi) = c.version();
            println!("loaded Capstone {ma}.{mi} EVM from {}", cfg.capstone_path.display());
            Some(RefCell::new(c))
        }
        Err(e) => {
            eprintln!("note: Capstone EVM unavailable ({e})");
            None
        }
    };
    let cs_evm_detail = Capstone::new(&cfg.capstone_path, ARCH_EVM, true)
        .ok()
        .map(RefCell::new);
    let cs_wasm = match Capstone::new(&cfg.capstone_path, ARCH_WASM, false) {
        Ok(c) => Some(RefCell::new(c)),
        Err(e) => {
            eprintln!("note: Capstone Wasm unavailable ({e})");
            None
        }
    };
    let llvm_wasm = match LlvmWasm::new(
        &cfg.llvm_path,
        "+simd128,+relaxed-simd,+bulk-memory,+sign-ext,+nontrapping-fptoint,+mutable-globals,+reference-types,+tail-call,+multivalue",
    ) {
        Ok(l) => {
            println!("loaded LLVM-C WebAssembly from {}", cfg.llvm_path.display());
            Some(l)
        }
        Err(e) => {
            eprintln!("note: LLVM-C WebAssembly unavailable ({e})");
            None
        }
    };

    let mut samples = Vec::new();
    let mut medians = Vec::new();

    // EVM
    if want(&cfg, "evm-contract") || want(&cfg, "evm-osaka-grid") {
        let mut filter_cs = Capstone::new(&cfg.capstone_path, ARCH_EVM, false).ok();
        if want(&cfg, "evm-contract") {
            let s = streams::evm_contract(&mut filter_cs);
            bench_evm(&s, &cs_evm_iter, &cs_evm_detail, &cfg, &mut samples, &mut medians);
        }
        if want(&cfg, "evm-osaka-grid") {
            let s = streams::evm_osaka_grid(&mut filter_cs);
            bench_evm(&s, &cs_evm_iter, &cs_evm_detail, &cfg, &mut samples, &mut medians);
        }
    }

    // WebAssembly
    if want(&cfg, "wasm-mvp") {
        let b = streams::wasm_mvp_body(16);
        bench_wasm_body(
            "wasm-mvp",
            &b,
            varcha_wasm::MVP,
            WasmFeatures::MVP,
            fWASM::WasmFeatures::mvp(),
            false,
            &cs_wasm,
            &llvm_wasm,
            &cfg,
            &mut samples,
            &mut medians,
        );
    }
    if want(&cfg, "wasm-simd") {
        let b = streams::wasm_simd_body(32);
        bench_wasm_body(
            "wasm-simd",
            &b,
            varcha_wasm::DEFAULT,
            WasmFeatures::MVP | WasmFeatures::SIMD,
            fWASM::WasmFeatures::core(),
            true,
            &cs_wasm,
            &llvm_wasm,
            &cfg,
            &mut samples,
            &mut medians,
        );
    }
    if want(&cfg, "wasm-gc-eh") {
        let b = streams::wasm_gc_eh_body(32);
        let profile = varcha_wasm::DEFAULT.with_options(
            varcha_wasm::FUNCTION_REFERENCES | varcha_wasm::GC | varcha_wasm::EXCEPTIONS,
        );
        bench_wasm_body(
            "wasm-gc-eh",
            &b,
            profile,
            WasmFeatures::WASM3,
            fWASM::WasmFeatures::core(),
            false,
            &None,
            &None,
            &cfg,
            &mut samples,
            &mut medians,
        );
    }
    if want(&cfg, "wasm-validate") {
        let m = streams::wasm_validate_module();
        bench_wasm_validate(&m, &cfg, &mut samples, &mut medians);
    }

    // CIL
    if want(&cfg, "cil-ecma") {
        let b = streams::cil_ecma_stream();
        let dec = varcha_cil::CompactDecoder::new(varcha_cil::DEFAULT).unwrap();
        let mut p = 0;
        let mut n = 0;
        let mut fd = fNET::Decoder::new(&b, 0, fNET::DecoderOptions::ECMA335);
        let mut ci = cildec::FoldedIter::new(&b);
        while p < b.len() {
            let (v, _) = dec.read(&b[p..], p as u64, State::default(), true).unwrap();
            let fi = fd.decode_prefixed();
            assert_eq!(fd.last_error(), fNET::DecodeError::None);
            assert_eq!(fi.len(), v.len());
            let cf = ci.next().unwrap().unwrap();
            assert_eq!((cf.end_offset() - cf.first_offset) as usize, v.len());
            p += v.len();
            n += 1;
        }
        assert_eq!(p, b.len());
        println!("preflight cil-ecma: {} bytes, {n} insns (exact match)", b.len());
        bench_cil_bodies(
            "cil-ecma",
            &[b.as_slice()],
            n,
            b.len(),
            varcha_cil::DEFAULT,
            fNET::DecoderOptions::ECMA335,
            true,
            &cfg,
            &mut samples,
            &mut medians,
        );
    }
    if want(&cfg, "cil-mono") {
        let s = streams::cil_mono_stream();
        let dec = varcha_cil::CompactDecoder::new(varcha_cil::MONO).unwrap();
        let mut p = 0;
        let mut n = 0;
        while p < s.bytes.len() {
            let (v, _) = dec.read(&s.bytes[p..], p as u64, State::default(), true).unwrap();
            p += v.len();
            n += 1;
        }
        println!(
            "preflight cil-mono: {} bytes, {n} insns, dropped=[{}]",
            s.bytes.len(),
            fmt_dropped(&s.dropped)
        );
        bench_cil_bodies(
            "cil-mono",
            &[s.bytes.as_slice()],
            n,
            s.bytes.len(),
            varcha_cil::MONO,
            fNET::DecoderOptions::NONE,
            false,
            &cfg,
            &mut samples,
            &mut medians,
        );
    }
    if (want(&cfg, "cil-corelib") || want(&cfg, "cil-pe-walk"))
        && let Some(dir) = &cfg.dotnet_dir
    {
        let dll = dir.join("System.Private.CoreLib.dll");
        if dll.is_file() {
            let pe_bytes = std::fs::read(&dll).unwrap_or_else(|e| {
                eprintln!("error reading {}: {e}", dll.display());
                std::process::exit(1);
            });
            if want(&cfg, "cil-corelib") {
                let c = streams::cil_corelib_bodies(&pe_bytes).unwrap();
                println!(
                    "preflight {}: {} methods total, {} accepted, {} skipped_parse, {} skipped_mismatch, {} bytes, {} insns",
                    c.name,
                    c.total_methods,
                    c.accepted_methods,
                    c.skipped_parse,
                    c.skipped_mismatch,
                    c.total_bytes,
                    c.total_insns
                );
                bench_cil_bodies(
                    c.name,
                    &c.bodies,
                    c.total_insns,
                    c.total_bytes,
                    varcha_cil::DEFAULT.with_options(varcha_cil::STATIC_VIRTUAL),
                    fNET::DecoderOptions::ECMA335,
                    true,
                    &cfg,
                    &mut samples,
                    &mut medians,
                );
            }
            if want(&cfg, "cil-pe-walk") {
                bench_cil_pe_walk(&pe_bytes, &cfg, &mut samples, &mut medians);
            }
        } else {
            eprintln!("note: {} not found, skipping cil-corelib/cil-pe-walk", dll.display());
        }
    }

    // Lua & LuaJIT
    if want(&cfg, "lua54-words") {
        let s = streams::lua_words("lua54-words", varcha_lua::Dialect::Lua54, fLUA::Version::Lua54);
        bench_lua_words(&s, varcha_lua::Dialect::Lua54, fLUA::Version::Lua54, &cfg, &mut samples, &mut medians);
    }
    if want(&cfg, "lua51-words") {
        let s = streams::lua_words("lua51-words", varcha_lua::Dialect::Lua51, fLUA::Version::Lua51);
        bench_lua_words(&s, varcha_lua::Dialect::Lua51, fLUA::Version::Lua51, &cfg, &mut samples, &mut medians);
    }
    if want(&cfg, "luajit21-words") {
        let s = streams::lua_words("luajit21-words", varcha_lua::Dialect::Jit21, fLUA::Version::LuaJit21);
        bench_lua_words(&s, varcha_lua::Dialect::Jit21, fLUA::Version::LuaJit21, &cfg, &mut samples, &mut medians);
    }
    if want(&cfg, "luajit21-bitops-words") {
        let s = streams::lua_words("luajit21-bitops-words", varcha_lua::Dialect::Jit21BitOps, fLUA::Version::LuaJit21);
        bench_lua_words(&s, varcha_lua::Dialect::Jit21BitOps, fLUA::Version::LuaJit21, &cfg, &mut samples, &mut medians);
    }
    if want(&cfg, "lua54-chunk") {
        let (bytes, expected) = streams::lua54_chunk();
        bench_lua54_chunk(&bytes, expected, &cfg, &mut samples, &mut medians);
    }

    // CPython
    if let Some(pyc_dir) = &cfg.pyc_dir {
        for (stream, sub) in [("cpython-311", "py311"), ("cpython-312", "py312")] {
            if want(&cfg, stream) && pyc_dir.join(sub).join("index.txt").is_file() {
                let c = streams::load_pyc_corpus(pyc_dir, sub).unwrap();
                bench_cpython(&c, &cfg, &mut samples, &mut medians);
            }
        }
    }

    if let Some(out_dir) = &cfg.out_dir {
        write_csvs(out_dir, &samples, &medians).unwrap();
    }
}
