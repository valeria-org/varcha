//! Varcha external differential fuzzer. See fuzz/README.md.
mod asm;
mod check;
mod check_arm32;
mod check_cil;
mod check_cpython;
mod check_evm;
mod check_lua;
mod check_mips;
mod check_power;
mod check_riscv;
mod check_wasm;
mod classify;
mod cpu;
mod gen_a64;
mod gen_arm32;
mod gen_cil;
mod gen_cpython;
mod gen_evm;
mod gen_lua;
mod gen_mips;
mod gen_power;
mod gen_riscv;
mod gen_wasm;
mod gen_x86;
mod llvm;
mod mishegos;
// Operand parser and reviewed XED conventions shared with the static
// comparison (backends/x86/XED-INVENTORY.md, operand-level comparison).
#[path = "../../benchmarks/comparison/src/bin/operands/mod.rs"]
mod operands;
mod oracle;
mod rng;
mod sink;
mod stream;
mod xed;
mod xedcheck;

use check::{Ctx, Family as BaseFamily};
use rng::Rng;
use sink::{AsmItem, Finding, Sink, hex, unhex};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    X86,
    A64,
    A32,
    T32,
    Cil,
    Wasm,
    Evm,
    Lua,
    CPython,
    Riscv32,
    Riscv64,
    Mips,
    Power,
}

impl Family {
    pub fn name(self) -> &'static str {
        match self {
            Family::X86 => "x86",
            Family::A64 => "a64",
            Family::A32 => "a32",
            Family::T32 => "t32",
            Family::Cil => "cil",
            Family::Wasm => "wasm",
            Family::Evm => "evm",
            Family::Lua => "lua",
            Family::CPython => "cpython",
            Family::Riscv32 => "rv32",
            Family::Riscv64 => "rv64",
            Family::Mips => "mips",
            Family::Power => "power",
        }
    }
    fn from_base(b: BaseFamily) -> Self {
        match b {
            BaseFamily::X86 => Family::X86,
            BaseFamily::A64 => Family::A64,
            BaseFamily::A32 => Family::A32,
            BaseFamily::T32 => Family::T32,
            BaseFamily::Riscv32 => Family::Riscv32,
            BaseFamily::Riscv64 => Family::Riscv64,
        }
    }
    fn base(self) -> Option<BaseFamily> {
        match self {
            Family::X86 => Some(BaseFamily::X86),
            Family::A64 => Some(BaseFamily::A64),
            Family::A32 => Some(BaseFamily::A32),
            Family::T32 => Some(BaseFamily::T32),
            Family::Riscv32 => Some(BaseFamily::Riscv32),
            Family::Riscv64 => Some(BaseFamily::Riscv64),
            Family::Cil
            | Family::Wasm
            | Family::Evm
            | Family::Lua
            | Family::CPython
            | Family::Mips
            | Family::Power => None,
        }
    }
}

const USAGE: &str = "\
varcha-fuzz run --family x86|a64|a32|t32|cil|wasm|evm|lua|cpython|rv32|rv64|mips|power [--mode 16|32|64] [--gen random|structured|corpus|mix]
                [--seed N] [--iters N | --time SECONDS] [--threads N] [--out DIR]
                [--corpus DIR] [--a64-corpus FILE[,FILE...]] [--stream-every N]
                [--asm-batch N] [--no-asm] [--llvm-dll|--llvm-lib PATH]
                [--xed-dll|--xed-lib PATH | --no-xed]
                [--regressions DIR]
varcha-fuzz case --family x86|a64|a32|t32|cil|wasm|evm|lua|cpython|rv32|rv64|mips|power [--mode M] (--bytes HEX [--ip N] | --gen G --case-seed N)
varcha-fuzz replay [--regressions DIR]
varcha-fuzz mishegos --records FILE[.zst] [--report DIR] [run options] (fuzz/mishegos/README.md)
";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Gen {
    Random,
    Structured,
    Corpus,
    Mix,
}

impl Gen {
    fn parse(s: &str) -> Result<Self, String> {
        Ok(match s {
            "random" => Gen::Random,
            "structured" => Gen::Structured,
            "corpus" => Gen::Corpus,
            "mix" => Gen::Mix,
            _ => return Err(format!("unknown generator {s}")),
        })
    }
    fn name(self) -> &'static str {
        match self {
            Gen::Random => "random",
            Gen::Structured => "structured",
            Gen::Corpus => "corpus",
            Gen::Mix => "mix",
        }
    }
}

struct Config {
    family: BaseFamily,
    run_family: Family,
    mode: u32,
    generator: Gen,
    seed: u64,
    iters: Option<u64>,
    time: Option<f64>,
    threads: usize,
    out: PathBuf,
    regressions: PathBuf,
    corpus: Option<PathBuf>,
    a64_corpus: Vec<PathBuf>,
    stream_every: u64,
    asm_batch: usize,
    reassemble: bool,
    dll: PathBuf,
    /// XED library for the x86 oracle; None disables it.
    xed_dll: Option<PathBuf>,
    bytes: Option<Vec<u8>>,
    ip: Option<u64>,
    case_seed: Option<u64>,
    dump: Option<PathBuf>,
}

fn parse_u64(s: &str) -> Result<u64, String> {
    let r = if let Some(h) = s.strip_prefix("0x") {
        u64::from_str_radix(h, 16)
    } else {
        s.parse()
    };
    r.map_err(|e| format!("{s}: {e}"))
}

/// The checkout that contains this package and, when it is a git worktree,
/// the main checkout, whose `target/` holds the shared XED kit.
fn checkouts(root: &Path) -> Vec<PathBuf> {
    let checkout = root.join("..");
    let mut all = vec![checkout.clone()];
    // A worktree's `.git` is a file: `gitdir: MAIN/.git/worktrees/NAME`.
    if let Ok(text) = std::fs::read_to_string(checkout.join(".git"))
        && let Some(dir) = text.trim().strip_prefix("gitdir:")
        && let Some(main) = checkout
            .join(dir.trim())
            .parent()
            .filter(|p| p.ends_with("worktrees"))
            .and_then(Path::parent)
            .and_then(Path::parent)
    {
        all.push(main.to_path_buf());
    }
    all
}

fn parse_args(args: &[String]) -> Result<Config, String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut c = Config {
        family: BaseFamily::X86,
        run_family: Family::X86,
        mode: 64,
        generator: Gen::Mix,
        seed: 1,
        iters: None,
        time: None,
        threads: 1,
        out: root.join("../target/fuzz"),
        regressions: root.join("regressions"),
        corpus: None,
        a64_corpus: Vec::new(),
        stream_every: 16,
        asm_batch: 8000,
        reassemble: true,
        dll: PathBuf::from(llvm::DEFAULT_DLL),
        xed_dll: xed::default_dll(&checkouts(root)),
        bytes: None,
        ip: None,
        case_seed: None,
        dump: None,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{a} needs a value"))
        };
        match a.as_str() {
            "--family" => {
                c.run_family = match val()?.as_str() {
                    "x86" => Family::X86,
                    "a64" | "arm" => Family::A64,
                    "a32" => Family::A32,
                    "t32" => Family::T32,
                    "cil" => Family::Cil,
                    "wasm" => Family::Wasm,
                    "evm" => Family::Evm,
                    "lua" => Family::Lua,
                    "cpython" => Family::CPython,
                    "rv32" => Family::Riscv32,
                    "rv64" => Family::Riscv64,
                    "mips" => Family::Mips,
                    "power" => Family::Power,
                    f => return Err(format!("unknown family {f}")),
                };
                if let Some(b) = c.run_family.base() {
                    c.family = b;
                }
            }
            "--mode" => c.mode = val()?.parse().map_err(|e| format!("mode: {e}"))?,
            "--gen" => c.generator = Gen::parse(&val()?)?,
            "--seed" => c.seed = parse_u64(&val()?)?,
            "--iters" => c.iters = Some(parse_u64(&val()?)?),
            "--time" => c.time = Some(val()?.parse().map_err(|e| format!("time: {e}"))?),
            "--threads" => c.threads = val()?.parse().map_err(|e| format!("threads: {e}"))?,
            "--out" => c.out = PathBuf::from(val()?),
            "--regressions" => c.regressions = PathBuf::from(val()?),
            "--corpus" => c.corpus = Some(PathBuf::from(val()?)),
            "--a64-corpus" => c.a64_corpus = val()?.split(',').map(PathBuf::from).collect(),
            "--stream-every" => c.stream_every = parse_u64(&val()?)?,
            "--asm-batch" => c.asm_batch = val()?.parse().map_err(|e| format!("asm-batch: {e}"))?,
            "--no-asm" => c.reassemble = false,
            "--llvm-dll" | "--llvm-lib" => c.dll = PathBuf::from(val()?),
            "--xed-dll" | "--xed-lib" => c.xed_dll = Some(PathBuf::from(val()?)),
            "--no-xed" => c.xed_dll = None,
            "--bytes" => c.bytes = Some(unhex(&val()?).ok_or("bad hex")?),
            "--ip" => c.ip = Some(parse_u64(&val()?)?),
            "--case-seed" => c.case_seed = Some(parse_u64(&val()?)?),
            "--dump" => c.dump = Some(PathBuf::from(val()?)),
            _ => return Err(format!("unknown argument {a}\n{USAGE}")),
        }
    }
    match c.run_family {
        Family::A64 | Family::Riscv64 => c.mode = 64,
        Family::A32 | Family::Riscv32 => c.mode = 32,
        Family::T32 => c.mode = 16,
        Family::Cil => c.mode = 335,
        Family::Wasm => c.mode = 2,
        Family::Evm => c.mode = 10,
        Family::Lua => c.mode = 54,
        Family::CPython => c.mode = 312,
        Family::Mips => c.mode = 32,
        Family::Power => c.mode = 64,
        Family::X86 => {}
    }
    if matches!(
        c.run_family,
        Family::X86 | Family::A64 | Family::A32 | Family::T32 | Family::Riscv32 | Family::Riscv64
    ) && !matches!(c.mode, 16 | 32 | 64)
    {
        return Err("mode must be 16, 32 or 64".into());
    }
    if c.threads == 0 {
        c.threads = 1;
    }
    Ok(c)
}

/// Shared generator inputs.
struct Inputs {
    x86: Option<gen_x86::Corpus>,
    a64: Option<gen_a64::Words>,
}

fn load_inputs(c: &Config) -> Result<Inputs, String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let want_corpus = matches!(c.generator, Gen::Corpus | Gen::Mix);
    let mut inputs = Inputs {
        x86: None,
        a64: None,
    };
    if !want_corpus {
        return Ok(inputs);
    }
    match c.run_family {
        Family::X86 => {
            let dir = c.corpus.clone().unwrap_or_else(|| {
                checkouts(root)
                    .into_iter()
                    .map(|checkout| checkout.join("target/inputs"))
                    .find(|p| p.is_dir())
                    .unwrap_or_else(|| root.join("../target/inputs"))
            });
            match gen_x86::Corpus::load_x86(&dir) {
                Ok(x) => inputs.x86 = Some(x),
                Err(e) if c.generator == Gen::Mix => {
                    eprintln!("note: no x86 corpus ({e}); mix omits mutation")
                }
                Err(e) => return Err(e),
            }
        }
        Family::A64 => {
            let paths: Vec<&Path> = c.a64_corpus.iter().map(|p| p.as_path()).collect();
            match gen_a64::Words::load(&paths) {
                Ok(w) => inputs.a64 = Some(w),
                Err(e) if c.generator == Gen::Mix => {
                    eprintln!("note: no A64 corpus ({e}); mix omits mutation")
                }
                Err(e) => return Err(e),
            }
        }
        Family::A32
        | Family::T32
        | Family::Cil
        | Family::Wasm
        | Family::Evm
        | Family::Lua
        | Family::CPython
        | Family::Riscv32
        | Family::Riscv64
        | Family::Mips
        | Family::Power => {}
    }
    Ok(inputs)
}

/// Pick the concrete generator for one case and produce its bytes.
fn generate(
    family: Family,
    mode: u32,
    g: Gen,
    rng: &mut Rng,
    inputs: &Inputs,
) -> (&'static str, Vec<u8>) {
    let g = if g == Gen::Mix {
        let have = match family {
            Family::X86 => inputs.x86.is_some(),
            Family::A64 => inputs.a64.is_some(),
            Family::A32
            | Family::T32
            | Family::Wasm
            | Family::Evm
            | Family::Lua
            | Family::CPython
            | Family::Riscv32
            | Family::Riscv64
            | Family::Mips
            | Family::Power => false,
            Family::Cil => gen_cil::corelib().is_some(),
        };
        match rng.below(if have { 3 } else { 2 }) {
            0 => Gen::Random,
            1 => Gen::Structured,
            _ => Gen::Corpus,
        }
    } else {
        g
    };
    let bytes = match (family, g) {
        (Family::X86, Gen::Random) => gen_x86::random(rng),
        (Family::X86, Gen::Structured) => gen_x86::structured(rng, mode),
        (Family::X86, _) => gen_x86::corpus(rng, inputs.x86.as_ref().unwrap(), mode),
        (Family::A64, Gen::Random) => gen_a64::random(rng).to_le_bytes().to_vec(),
        (Family::A64, Gen::Structured) => gen_a64::structured(rng).0.to_le_bytes().to_vec(),
        (Family::A64, _) => gen_a64::corpus(rng, inputs.a64.as_ref().unwrap())
            .to_le_bytes()
            .to_vec(),
        (Family::A32, Gen::Random) => gen_arm32::a32_random(rng),
        (Family::A32, _) => gen_arm32::a32_structured(rng),
        (Family::T32, Gen::Random) => gen_arm32::t32_random(rng),
        (Family::T32, _) => gen_arm32::t32_structured(rng),
        (Family::Cil, Gen::Random) => gen_cil::random(rng),
        (Family::Cil, Gen::Structured) => gen_cil::structured(rng),
        (Family::Cil, _) => gen_cil::corpus(rng),
        (Family::Wasm, Gen::Random) => gen_wasm::random(rng),
        (Family::Wasm, _) => gen_wasm::structured(rng),
        (Family::Evm, Gen::Random) => gen_evm::random(rng),
        (Family::Evm, _) => gen_evm::structured(rng),
        (Family::Lua, Gen::Random) => gen_lua::random(rng),
        (Family::Lua, _) => {
            let d = varcha::lua::DIALECTS[(rng.next_u64() as usize) % varcha::lua::DIALECTS.len()];
            gen_lua::structured(rng, d.profile())
        }
        (Family::CPython, Gen::Random) => gen_cpython::random(rng),
        (Family::CPython, _) => {
            let p = match rng.below(5) {
                0 => varcha::cpython::PY311,
                1 => varcha::cpython::PY312,
                2 => varcha::cpython::PY311_ADAPTIVE,
                3 => varcha::cpython::PY312_ADAPTIVE,
                _ => varcha::cpython::PY312_MONITORED,
            };
            gen_cpython::structured(rng, p)
        }
        (Family::Riscv32, Gen::Random) => gen_riscv::random(rng),
        (Family::Riscv32, _) => gen_riscv::structured(rng, false),
        (Family::Riscv64, Gen::Random) => gen_riscv::random(rng),
        (Family::Riscv64, _) => gen_riscv::structured(rng, true),
        (Family::Mips, Gen::Random) => gen_mips::random(rng, varcha::mips::MIPS32),
        (Family::Mips, _) => gen_mips::structured(rng, varcha::mips::MIPS32),
        (Family::Power, Gen::Random) => gen_power::random(rng, varcha::power::PPC64),
        (Family::Power, _) => gen_power::structured(rng, varcha::power::PPC64),
    };
    (g.name(), bytes)
}

fn case_ip(family: Family, mode: u32, rng: &mut Rng) -> u64 {
    let width_mask = match (family, mode) {
        (Family::X86, 16) => 0xffff,
        (Family::X86, 32) | (Family::A32, _) | (Family::T32, _) | (Family::Riscv32, _) => {
            0xffff_ffff
        }
        _ => u64::MAX,
    };
    let ip = match rng.below(4) {
        0 => 0x1000,
        1 => width_mask - rng.below(32),
        _ => rng.next_u64() & width_mask,
    };
    match family {
        Family::X86
        | Family::Cil
        | Family::Wasm
        | Family::Evm
        | Family::Lua
        | Family::CPython => ip,
        Family::A64 | Family::A32 => ip & !3,
        Family::T32 | Family::Riscv32 | Family::Riscv64 | Family::Mips | Family::Power => ip & !1,
    }
}

/// Build a stream sequence: generated instructions cut to Varcha's first
/// instruction span, then sometimes a malformed or truncated tail.
fn sequence(ctx: &Ctx, family: Family, g: Gen, rng: &mut Rng, inputs: &Inputs) -> Vec<u8> {
    let mut buf = Vec::new();
    let want = rng.range(2, 10);
    let mut tries = 0;
    let mut count = 0;
    while count < want && tries < 4 * want {
        tries += 1;
        let (_, b) = generate(family, ctx.mode, g, rng, inputs);
        match varcha::step(ctx.profile, &b, 0, varcha::State::default(), true) {
            Ok((i, _)) => {
                buf.extend_from_slice(i.bytes);
                count += 1;
            }
            // Keep some malformed input inside the sequence.
            Err(_) if rng.chance(1, 4) => {
                let n = rng.range(1, b.len());
                buf.extend_from_slice(&b[..n]);
                break;
            }
            Err(_) => {}
        }
    }
    if rng.chance(1, 4) {
        let (_, b) = generate(family, ctx.mode, g, rng, inputs);
        let n = rng.range(1, b.len().min(3));
        buf.extend_from_slice(&b[..n]);
    }
    buf
}

thread_local! {
    static PANIC: RefCell<Option<String>> = const { RefCell::new(None) };
}

fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "panic".to_string()
        };
        let loc = info
            .location()
            .map(|l| format!("{}:{}", l.file().replace('\\', "/"), l.line()))
            .unwrap_or_default();
        PANIC.with(|p| *p.borrow_mut() = Some(format!("{loc}: {msg}")));
    }));
}

fn take_panic() -> String {
    PANIC
        .with(|p| p.borrow_mut().take())
        .unwrap_or_else(|| "panic".into())
}

/// Run the single-input checks in isolation, converting a panic to a finding.
fn guarded_case(
    ctx: &Ctx,
    bytes: &[u8],
    ip: u64,
    generator: &'static str,
    seed: u64,
    s: &mut Sink,
) {
    let mut local = Sink::default();
    let r = catch_unwind(AssertUnwindSafe(|| {
        check::check(ctx, bytes, ip, generator, seed, &mut local)
    }));
    if r.is_err() {
        let msg = take_panic();
        let loc = msg.split(": ").next().unwrap_or("").to_string();
        local.fail(
            "panic",
            loc,
            format!("bytes {} mode {} ip {ip:#x}\n  {msg}", hex(bytes), ctx.mode),
        );
    }
    s.merge_counts(&local.counts);
    s.findings.extend(local.findings);
    s.asm.extend(local.asm);
    s.softfail.extend(local.softfail);
}

fn guarded_stream(ctx: &Ctx, bytes: &[u8], ip: u64, s: &mut Sink) {
    let mut local = Sink::default();
    let r = catch_unwind(AssertUnwindSafe(|| {
        stream::check(ctx.profile, bytes, ip, &mut local)
    }));
    if r.is_err() {
        let msg = take_panic();
        let loc = msg.split(": ").next().unwrap_or("").to_string();
        local.fail(
            "panic",
            loc,
            format!(
                "stream bytes {} mode {} ip {ip:#x}\n  {msg}",
                hex(bytes),
                ctx.mode
            ),
        );
    }
    s.merge_counts(&local.counts);
    s.findings.extend(local.findings);
}

fn guarded_arm32_case(
    ctx: &check_arm32::Arm32Ctx,
    bytes: &[u8],
    ip: u64,
    generator: &'static str,
    seed: u64,
    s: &mut Sink,
) {
    let mut local = Sink::default();
    let r = catch_unwind(AssertUnwindSafe(|| {
        check_arm32::check_case(ctx, bytes, ip, generator, seed, &mut local)
    }));
    if r.is_err() {
        let msg = take_panic();
        let loc = msg.split(": ").next().unwrap_or("").to_string();
        local.fail(
            "panic",
            loc,
            format!("bytes {} ip {ip:#x}\n  {msg}", hex(bytes)),
        );
    }
    s.merge_counts(&local.counts);
    s.findings.extend(local.findings);
    s.asm.extend(local.asm);
}

fn guarded_arm32_stream(p: varcha::Profile, bytes: &[u8], ip: u64, s: &mut Sink) {
    let mut local = Sink::default();
    let r = catch_unwind(AssertUnwindSafe(|| stream::check(p, bytes, ip, &mut local)));
    if r.is_err() {
        let msg = take_panic();
        let loc = msg.split(": ").next().unwrap_or("").to_string();
        local.fail(
            "panic",
            loc,
            format!(
                "stream bytes {} mode {} ip {ip:#x}\n  {msg}",
                hex(bytes),
                p.mode
            ),
        );
    }
    s.merge_counts(&local.counts);
    s.findings.extend(local.findings);
}

fn guarded_cil_case(ctx: &check_cil::CilCtx, bytes: &[u8], ip: u64, seed: u64, s: &mut Sink) {
    let mut local = Sink::default();
    let r = catch_unwind(AssertUnwindSafe(|| {
        check_cil::check_case(ctx, bytes, ip, seed, &mut local)
    }));
    if r.is_err() {
        let msg = take_panic();
        let loc = msg.split(": ").next().unwrap_or("").to_string();
        local.fail(
            "panic",
            loc,
            format!("bytes {} ip {ip:#x}\n  {msg}", hex(bytes)),
        );
    }
    s.merge_counts(&local.counts);
    s.findings.extend(local.findings);
}

fn guarded_cil_stream(ctx: &check_cil::CilCtx, bytes: &[u8], ip: u64, seed: u64, s: &mut Sink) {
    let mut local = Sink::default();
    let r = catch_unwind(AssertUnwindSafe(|| {
        check_cil::check_stream(ctx, bytes, ip, seed, &mut local)
    }));
    if r.is_err() {
        let msg = take_panic();
        let loc = msg.split(": ").next().unwrap_or("").to_string();
        local.fail(
            "panic",
            loc,
            format!("stream bytes {} ip {ip:#x}\n  {msg}", hex(bytes)),
        );
    }
    s.merge_counts(&local.counts);
    s.findings.extend(local.findings);
}

fn guarded_cil_container(seed: u64, s: &mut Sink) {
    let mut local = Sink::default();
    let mut rng = Rng::new(seed);
    let r = catch_unwind(AssertUnwindSafe(|| {
        check_cil::check_container(&mut rng, &mut local)
    }));
    if r.is_err() {
        let msg = take_panic();
        let loc = msg.split(": ").next().unwrap_or("").to_string();
        local.fail(
            "panic",
            loc,
            format!("cil container seed {seed:#x}\n  {msg}"),
        );
    }
    s.merge_counts(&local.counts);
    s.findings.extend(local.findings);
}

/// A recorded failure with enough context to reproduce it.
#[derive(Clone)]
struct Repro {
    kind: &'static str,
    family: BaseFamily,
    mode: u32,
    ip: u64,
    bytes: Vec<u8>,
    syntax: Option<varcha::Syntax>,
    finding: Finding,
    generator: String,
    case_seed: u64,
    campaign_seed: u64,
}

/// Does running `kind` on `bytes` still produce a finding with this key and signature?
fn reproduces(
    ctx: &Ctx,
    kind: &str,
    bytes: &[u8],
    ip: u64,
    key: &str,
    signature: Option<&str>,
) -> bool {
    let mut s = Sink::default();
    match kind {
        "stream" => guarded_stream(ctx, bytes, ip, &mut s),
        _ => guarded_case(ctx, bytes, ip, "minimize", 0, &mut s),
    }
    if !s.softfail.is_empty() {
        let mut a = llvm::scratch_assembler("min");
        let words: Vec<Vec<u8>> = s.softfail.iter().map(|it| it.bytes.clone()).collect();
        let status = a.a64_word_status(&words).unwrap_or_default();
        for (k, it) in s.softfail.drain(..).enumerate() {
            if status.get(k) != Some(&llvm::WordStatus::SoftFail) {
                s.findings.push(Finding {
                    key: "diff.llvm".into(),
                    signature: it.signature,
                    detail: it.detail,
                });
            }
        }
    }
    s.findings
        .iter()
        .any(|f| f.key == key && signature.is_none_or(|sig| f.signature == sig))
}

/// Greedy minimisation: drop trailing bytes, then single bytes, then zero bytes.
fn minimize(ctx: &Ctx, r: &mut Repro) {
    if r.kind == "asm"
        || matches!(
            r.family,
            BaseFamily::A64 | BaseFamily::A32 | BaseFamily::T32
        ) && r.kind == "case"
    {
        return;
    }
    let key = r.finding.key.clone();
    let sig = r.finding.signature.clone();
    let strict = Some(sig.as_str());
    let mut budget = 400;
    let mut cur = r.bytes.clone();
    let check = |b: &[u8], budget: &mut i32| -> bool {
        if *budget <= 0 || b.is_empty() {
            return false;
        }
        *budget -= 1;
        reproduces(ctx, r.kind, b, r.ip, &key, strict)
    };
    while cur.len() > 1 && check(&cur[..cur.len() - 1], &mut budget) {
        cur.pop();
    }
    let mut i = 0;
    while i < cur.len() && cur.len() > 1 {
        let mut c = cur.clone();
        c.remove(i);
        if check(&c, &mut budget) {
            cur = c;
        } else {
            i += 1;
        }
    }
    for i in 0..cur.len() {
        if cur[i] != 0 {
            let mut c = cur.clone();
            c[i] = 0;
            if check(&c, &mut budget) {
                cur = c;
            }
        }
    }
    if cur != r.bytes {
        // Re-derive the evidence for the minimised input.
        let mut s = Sink::default();
        match r.kind {
            "stream" => guarded_stream(ctx, &cur, r.ip, &mut s),
            _ => guarded_case(ctx, &cur, r.ip, "minimize", 0, &mut s),
        }
        if let Some(f) = s
            .findings
            .into_iter()
            .find(|f| f.key == key && f.signature == sig)
        {
            r.finding = f;
        }
        r.bytes = cur;
    }
}

fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(60)
        .collect()
}

fn write_repro(dir: &Path, r: &Repro) -> std::io::Result<PathBuf> {
    write_repro_ext(dir, Family::from_base(r.family), r)
}

fn write_repro_ext(dir: &Path, family: Family, r: &Repro) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let name = format!(
        "{}-{}-{}-{}-{}.repro",
        family.name(),
        r.mode,
        sanitize(&r.finding.key),
        sanitize(&r.finding.signature),
        &hex(&r.bytes)[..hex(&r.bytes).len().min(24)]
    );
    let path = dir.join(name);
    let mut t = String::new();
    let _ = writeln!(
        t,
        "# varcha-fuzz reproducer. Replay: cargo run --release --frozen -- replay"
    );
    let _ = writeln!(t, "kind = {}", r.kind);
    let _ = writeln!(t, "family = {}", family.name());
    let _ = writeln!(t, "mode = {}", r.mode);
    let _ = writeln!(t, "ip = {:#x}", r.ip);
    let _ = writeln!(t, "bytes = {}", hex(&r.bytes));
    if let Some(s) = r.syntax {
        let _ = writeln!(t, "syntax = {}", asm::syntax_tag(r.family, s));
    }
    let _ = writeln!(t, "key = {}", r.finding.key);
    let _ = writeln!(t, "signature = {}", r.finding.signature);
    let _ = writeln!(t, "generator = {}", r.generator);
    let _ = writeln!(t, "case_seed = {:#x}", r.case_seed);
    let _ = writeln!(t, "campaign_seed = {:#x}", r.campaign_seed);
    let _ = writeln!(t, "status = open");
    let _ = writeln!(t, "evidence:");
    for l in r.finding.detail.lines() {
        let _ = writeln!(t, "  {l}");
    }
    std::fs::write(&path, t)?;
    Ok(path)
}

#[derive(Default)]
struct Totals {
    counts: BTreeMap<String, u64>,
    repros: Vec<Repro>,
    seen: BTreeSet<(String, String)>,
    per_key: BTreeMap<String, usize>,
    findings: u64,
    cpu: f64,
    child_cpu: f64,
    asm_runs: u64,
    cases: u64,
}

const REPROS_PER_KEY: usize = 40;

fn run(c: Config) -> Result<bool, String> {
    install_panic_hook();
    llvm::set_dll(c.dll.clone());
    xed::set_dll(c.xed_dll.clone());
    if matches!(c.run_family, Family::A32 | Family::T32) {
        return run_arm32(c);
    }
    if c.run_family == Family::Cil {
        return run_cil(c);
    }
    if c.run_family == Family::Wasm {
        return run_wasm(c);
    }
    if c.run_family == Family::Evm {
        return run_evm(c);
    }
    if c.run_family == Family::Lua {
        return run_lua(c);
    }
    if c.run_family == Family::CPython {
        return run_cpython(c);
    }
    if matches!(c.run_family, Family::Riscv32 | Family::Riscv64) {
        return run_riscv(c);
    }
    if c.run_family == Family::Mips {
        return run_mips(c);
    }
    if c.run_family == Family::Power {
        return run_power(c);
    }
    let base_family = c.family;
    if c.family == BaseFamily::X86 {
        xed::check()?;
    }
    let inputs = Arc::new(load_inputs(&c)?);
    let tmp = c.out.join("tmp");
    std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    llvm::set_tmp(tmp.clone());
    let mc = llvm::find_llvm_mc(&c.dll);
    let totals = Mutex::new(Totals::default());
    let stop = AtomicBool::new(false);
    let issued = AtomicU64::new(0);
    let started = Instant::now();
    let deadline = c.time.map(|t| started + Duration::from_secs_f64(t));
    let profile_note = Mutex::new(String::new());
    std::thread::scope(|scope| {
        for worker in 0..c.threads {
            let c = &c;
            let inputs = inputs.clone();
            let totals = &totals;
            let stop = &stop;
            let issued = &issued;
            let tmp = tmp.clone();
            let mc = mc.clone();
            let profile_note = &profile_note;
            scope.spawn(move || {
                let cpu0 = cpu::thread_seconds();
                let ctx = match Ctx::new(base_family, c.mode, c.reassemble) {
                    Ok(x) => x,
                    Err(e) => {
                        eprintln!("worker {worker}: {e}");
                        stop.store(true, Ordering::Relaxed);
                        return;
                    }
                };
                if worker == 0 {
                    *profile_note.lock().unwrap() = format!("{:?}", ctx.profile);
                }
                let mut assembler = llvm::Assembler::new(mc, tmp, format!("w{worker}-{}", c.seed));
                let mut sink = Sink::default();
                let mut local_iter = 0u64;
                let mut pending_repro: Vec<Repro> = Vec::new();
                let mut gen_of: Vec<(&'static str, u64, u64, Vec<u8>)> = Vec::new();
                let mut dump = c.dump.as_ref().map(|p| {
                    let mut name = p.as_os_str().to_owned();
                    name.push(format!(".w{worker}"));
                    std::io::BufWriter::new(std::fs::File::create(PathBuf::from(name)).unwrap())
                });
                loop {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Some(limit) = c.iters
                        && issued.fetch_add(1, Ordering::Relaxed) >= limit
                    {
                        break;
                    }
                    if let Some(d) = deadline
                        && local_iter.is_multiple_of(64)
                        && Instant::now() >= d
                    {
                        break;
                    }
                    let seed = rng::case_seed(c.seed, worker as u64, local_iter);
                    local_iter += 1;
                    let mut rng = Rng::new(seed);
                    let (gname, bytes) =
                        generate(c.run_family, c.mode, c.generator, &mut rng, &inputs);
                    let ip = case_ip(c.run_family, c.mode, &mut rng);
                    let before = sink.findings.len();
                    guarded_case(&ctx, &bytes, ip, gname, seed, &mut sink);
                    sink.count(format!("cases.{gname}"));
                    for f in &sink.findings[before..] {
                        gen_of.push((gname, seed, ip, bytes.clone()));
                        let _ = f;
                    }
                    if c.stream_every > 0 && rng.below(c.stream_every) == 0 {
                        let buf = sequence(&ctx, c.run_family, c.generator, &mut rng, &inputs);
                        let base = case_ip(c.run_family, c.mode, &mut rng);
                        let before = sink.findings.len();
                        guarded_stream(&ctx, &buf, base, &mut sink);
                        for _ in before..sink.findings.len() {
                            gen_of.push(("stream", seed, base, buf.clone()));
                        }
                    }
                    // Turn new findings into reproducers.
                    let new: Vec<Finding> = std::mem::take(&mut sink.findings);
                    for (f, (g, sd, ip, b)) in new.into_iter().zip(gen_of.drain(..)) {
                        pending_repro.push(Repro {
                            kind: if g == "stream" { "stream" } else { "case" },
                            family: c.family,
                            mode: c.mode,
                            ip,
                            bytes: b,
                            syntax: None,
                            finding: f,
                            generator: (if g == "stream" { c.generator.name() } else { g })
                                .to_string(),
                            case_seed: sd,
                            campaign_seed: c.seed,
                        });
                    }
                    if sink.asm.len() >= c.asm_batch || sink.softfail.len() >= 256 {
                        flush_asm(&ctx, &mut assembler, &mut sink, &mut pending_repro, c);
                    }
                    if !pending_repro.is_empty() || local_iter.is_multiple_of(4096) {
                        publish(&ctx, c, totals, &mut sink, &mut pending_repro, &mut dump);
                    }
                }
                flush_asm(&ctx, &mut assembler, &mut sink, &mut pending_repro, c);
                publish(&ctx, c, totals, &mut sink, &mut pending_repro, &mut dump);
                let mut t = totals.lock().unwrap();
                t.cpu += cpu::thread_seconds() - cpu0;
                t.child_cpu += assembler.child_cpu;
                t.asm_runs += assembler.invocations;
                t.cases += local_iter;
            });
        }
    });
    let wall = started.elapsed().as_secs_f64();
    let t = totals.into_inner().unwrap();
    let profile = profile_note.into_inner().unwrap();
    write_summary(&c, &t, wall, &profile)
}

fn flush_asm(
    ctx: &Ctx,
    assembler: &mut llvm::Assembler,
    sink: &mut Sink,
    pending: &mut Vec<Repro>,
    c: &Config,
) {
    if !sink.softfail.is_empty() {
        let items = std::mem::take(&mut sink.softfail);
        let words: Vec<Vec<u8>> = items.iter().map(|it| it.bytes.clone()).collect();
        let status = assembler.a64_word_status(&words);
        for (k, it) in items.into_iter().enumerate() {
            match status.as_ref().map(|s| s[k]) {
                Ok(llvm::WordStatus::SoftFail) => {
                    sink.count("diff.llvm.llvm-softfail-unpredictable")
                }
                other => {
                    sink.count("FAIL.diff.llvm");
                    pending.push(Repro {
                        kind: "case",
                        family: c.family,
                        mode: c.mode,
                        ip: it.ip,
                        bytes: it.bytes,
                        syntax: None,
                        finding: Finding {
                            key: "diff.llvm".into(),
                            signature: it.signature,
                            detail: format!("{}  llvm-mc -disassemble: {other:?}", it.detail),
                        },
                        generator: it.generator.to_string(),
                        case_seed: it.case_seed,
                        campaign_seed: c.seed,
                    })
                }
            }
        }
    }
    if sink.asm.is_empty() {
        return;
    }
    let items: Vec<AsmItem> = std::mem::take(&mut sink.asm);
    for syntax in [
        varcha::Syntax::Default,
        varcha::Syntax::Intel,
        varcha::Syntax::Gas,
        varcha::Syntax::Nasm,
    ] {
        let all: Vec<&AsmItem> = items.iter().filter(|it| it.syntax == syntax).collect();
        let (branches, others): (Vec<&AsmItem>, Vec<&AsmItem>) =
            all.iter().partition(|it| asm::is_branch(ctx, &it.bytes));
        let mut local = Sink::default();
        for batch in [&others, &branches] {
            if batch.is_empty() {
                continue;
            }
            let r = catch_unwind(AssertUnwindSafe(|| {
                asm::run_batch(ctx, assembler, syntax, batch, &mut local)
            }));
            if r.is_err() {
                local.fail("panic", "asm-batch", take_panic());
            }
        }
        let batch = all;
        sink.merge_counts(&local.counts);
        for f in local.findings {
            // Recover the item from the evidence's byte string.
            let item = f
                .detail
                .split_whitespace()
                .nth(1)
                .and_then(unhex)
                .and_then(|b| batch.iter().find(|it| it.bytes == b).copied());
            let (bytes, seed, generator) = item.map_or((Vec::new(), 0, "?"), |it| {
                (it.bytes.clone(), it.case_seed, it.generator)
            });
            pending.push(Repro {
                kind: "asm",
                family: c.family,
                mode: c.mode,
                ip: asm::asm_ip(c.family),
                bytes,
                syntax: Some(syntax),
                finding: f,
                generator: generator.to_string(),
                case_seed: seed,
                campaign_seed: c.seed,
            });
        }
    }
}

fn publish(
    ctx: &Ctx,
    c: &Config,
    totals: &Mutex<Totals>,
    sink: &mut Sink,
    pending: &mut Vec<Repro>,
    dump: &mut Option<std::io::BufWriter<std::fs::File>>,
) {
    if let Some(w) = dump.as_mut() {
        use std::io::Write as _;
        for r in pending.iter() {
            let _ = writeln!(
                w,
                "{}\t{}\t{}\t{}",
                r.finding.key,
                r.finding.signature,
                hex(&r.bytes),
                r.finding.detail.replace('\n', " | ")
            );
        }
    }
    let counts = std::mem::take(&mut sink.counts);
    let mut fresh = Vec::new();
    {
        let mut t = totals.lock().unwrap();
        for (k, v) in &counts {
            *t.counts.entry(k.clone()).or_default() += v;
        }
        for r in pending.drain(..) {
            t.findings += 1;
            let id = (r.finding.key.clone(), r.finding.signature.clone());
            let n = *t.per_key.get(&r.finding.key).unwrap_or(&0);
            if !t.seen.contains(&id) && n < REPROS_PER_KEY {
                *t.per_key.entry(r.finding.key.clone()).or_default() += 1;
                t.seen.insert(id);
                fresh.push(r);
            }
        }
    }
    for mut r in fresh {
        minimize(ctx, &mut r);
        match write_repro(&c.regressions, &r) {
            Ok(p) => eprintln!(
                "FAIL {} [{}] -> {}",
                r.finding.key,
                r.finding.signature,
                p.display()
            ),
            Err(e) => eprintln!("cannot write reproducer: {e}"),
        }
        totals.lock().unwrap().repros.push(r);
    }
}

fn write_summary(c: &Config, t: &Totals, wall: f64, profile: &str) -> Result<bool, String> {
    std::fs::create_dir_all(&c.out).map_err(|e| e.to_string())?;
    let cpu = t.cpu + t.child_cpu;
    let mut s = String::new();
    let _ = writeln!(s, "# varcha-fuzz summary");
    let _ = writeln!(s);
    let _ = writeln!(s, "| Field | Value |");
    let _ = writeln!(s, "|---|---|");
    let _ = writeln!(s, "| family | {} |", c.run_family.name());
    let _ = writeln!(s, "| mode | {} |", c.mode);
    let _ = writeln!(s, "| generator | {} |", c.generator.name());
    let _ = writeln!(s, "| campaign seed | {:#x} |", c.seed);
    let _ = writeln!(s, "| threads | {} |", c.threads);
    let _ = writeln!(s, "| cases | {} |", t.cases);
    let _ = writeln!(s, "| wall seconds | {wall:.1} |");
    let _ = writeln!(s, "| worker CPU seconds | {:.1} |", t.cpu);
    let _ = writeln!(
        s,
        "| llvm-mc CPU seconds | {:.1} ({} runs) |",
        t.child_cpu, t.asm_runs
    );
    let _ = writeln!(s, "| total CPU hours | {:.4} |", cpu / 3600.0);
    let _ = writeln!(s, "| failures (unexplained) | {} |", t.findings);
    let _ = writeln!(s, "| distinct reproducers | {} |", t.repros.len());
    let _ = writeln!(s, "| profile | `{profile}` |");
    if c.run_family == Family::X86 {
        let _ = writeln!(s, "| xed | {} |", xed::describe().replace('\\', "/"));
    }
    let _ = writeln!(s);
    let _ = writeln!(s, "## Counts");
    let _ = writeln!(s);
    let _ = writeln!(s, "| Key | Count |");
    let _ = writeln!(s, "|---|---:|");
    for (k, v) in &t.counts {
        let _ = writeln!(s, "| {k} | {v} |");
    }
    if !t.repros.is_empty() {
        let _ = writeln!(s);
        let _ = writeln!(s, "## Reproducers");
        let _ = writeln!(s);
        for r in &t.repros {
            let _ = writeln!(
                s,
                "- `{}` [{}] bytes `{}` seed `{:#x}`",
                r.finding.key,
                r.finding.signature,
                hex(&r.bytes),
                r.case_seed
            );
        }
    }
    let name = format!(
        "summary-{}-{}-{}-{:x}.md",
        c.run_family.name(),
        c.mode,
        c.generator.name(),
        c.seed
    );
    let path = c.out.join(name);
    std::fs::write(&path, &s).map_err(|e| e.to_string())?;
    println!("{s}");
    println!("summary written to {}", path.display());
    Ok(t.findings == 0)
}

fn publish_findings(
    c: &Config,
    totals: &Mutex<Totals>,
    sink: &mut Sink,
    pending: &mut Vec<Repro>,
    dump: &mut Option<std::io::BufWriter<std::fs::File>>,
) {
    if let Some(w) = dump.as_mut() {
        use std::io::Write as _;
        for r in pending.iter() {
            let _ = writeln!(
                w,
                "{}\t{}\t{}\t{}",
                r.finding.key,
                r.finding.signature,
                hex(&r.bytes),
                r.finding.detail.replace('\n', " | ")
            );
        }
    }
    let counts = std::mem::take(&mut sink.counts);
    let mut fresh = Vec::new();
    {
        let mut t = totals.lock().unwrap();
        for (k, v) in &counts {
            *t.counts.entry(k.clone()).or_default() += v;
        }
        for r in pending.drain(..) {
            t.findings += 1;
            let id = (r.finding.key.clone(), r.finding.signature.clone());
            let n = *t.per_key.get(&r.finding.key).unwrap_or(&0);
            if !t.seen.contains(&id) && n < REPROS_PER_KEY {
                *t.per_key.entry(r.finding.key.clone()).or_default() += 1;
                t.seen.insert(id);
                fresh.push(r);
            }
        }
    }
    for r in fresh {
        match write_repro_ext(&c.regressions, c.run_family, &r) {
            Ok(p) => eprintln!(
                "FAIL {} [{}] -> {}",
                r.finding.key,
                r.finding.signature,
                p.display()
            ),
            Err(e) => eprintln!("cannot write reproducer: {e}"),
        }
        totals.lock().unwrap().repros.push(r);
    }
}

fn run_arm32(c: Config) -> Result<bool, String> {
    let thumb = c.run_family == Family::T32;
    let base_family = c.family;
    let tmp = c.out.join("tmp");
    std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    llvm::set_tmp(tmp.clone());
    let mc = llvm::find_llvm_mc(&c.dll);
    let totals = Mutex::new(Totals::default());
    let stop = AtomicBool::new(false);
    let issued = AtomicU64::new(0);
    let started = Instant::now();
    let deadline = c.time.map(|t| started + Duration::from_secs_f64(t));
    let profile_note = format!(
        "{:?}",
        if thumb {
            varcha::arm::THUMB
        } else {
            varcha::arm::A32
        }
    );
    let inputs = Inputs {
        x86: None,
        a64: None,
    };
    std::thread::scope(|scope| {
        for worker in 0..c.threads {
            let c = &c;
            let totals = &totals;
            let stop = &stop;
            let issued = &issued;
            let inputs = &inputs;
            let tmp = tmp.clone();
            let mc = mc.clone();
            scope.spawn(move || {
                let cpu0 = cpu::thread_seconds();
                let ctx = match check_arm32::Arm32Ctx::new(thumb, c.reassemble) {
                    Ok(x) => x,
                    Err(e) => {
                        eprintln!("worker {worker}: {e}");
                        stop.store(true, Ordering::Relaxed);
                        return;
                    }
                };
                let asm_ctx = match Ctx::new(base_family, c.mode, c.reassemble) {
                    Ok(x) => x,
                    Err(e) => {
                        eprintln!("worker {worker}: {e}");
                        stop.store(true, Ordering::Relaxed);
                        return;
                    }
                };
                let mut assembler = llvm::Assembler::new(mc, tmp, format!("w{worker}-{}", c.seed));
                let mut sink = Sink::default();
                let mut local_iter = 0u64;
                let mut pending = Vec::new();
                let mut dump = c.dump.as_ref().map(|p| {
                    let mut name = p.as_os_str().to_owned();
                    name.push(format!(".w{worker}"));
                    std::io::BufWriter::new(std::fs::File::create(PathBuf::from(name)).unwrap())
                });
                loop {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Some(limit) = c.iters
                        && issued.fetch_add(1, Ordering::Relaxed) >= limit
                    {
                        break;
                    }
                    if let Some(d) = deadline
                        && local_iter.is_multiple_of(64)
                        && Instant::now() >= d
                    {
                        break;
                    }
                    let seed = rng::case_seed(c.seed, worker as u64, local_iter);
                    local_iter += 1;
                    let mut rng = Rng::new(seed);
                    let (gname, bytes) =
                        generate(c.run_family, c.mode, c.generator, &mut rng, inputs);
                    let ip = case_ip(c.run_family, c.mode, &mut rng);
                    let before = sink.findings.len();
                    guarded_arm32_case(&ctx, &bytes, ip, gname, seed, &mut sink);
                    sink.count(format!("cases.{gname}"));
                    for f in sink.findings.drain(before..) {
                        pending.push(Repro {
                            kind: "case",
                            family: base_family,
                            mode: c.mode,
                            ip,
                            bytes: bytes.clone(),
                            syntax: None,
                            finding: f,
                            generator: gname.to_string(),
                            case_seed: seed,
                            campaign_seed: c.seed,
                        });
                    }
                    if c.stream_every > 0 && rng.below(c.stream_every) == 0 {
                        let sidx = ctx.secondary_index(seed);
                        let sp = if rng.chance(1, 2) {
                            ctx.primary
                        } else {
                            ctx.secondary[sidx].1
                        };
                        let buf = if thumb {
                            gen_arm32::t32_sequence(sp, &mut rng, c.generator == Gen::Random)
                        } else {
                            gen_arm32::a32_sequence(sp, &mut rng, c.generator == Gen::Random)
                        };
                        let base = case_ip(c.run_family, c.mode, &mut rng);
                        let before = sink.findings.len();
                        guarded_arm32_stream(sp, &buf, base, &mut sink);
                        for f in sink.findings.drain(before..) {
                            pending.push(Repro {
                                kind: "stream",
                                family: base_family,
                                mode: c.mode,
                                ip: base,
                                bytes: buf.clone(),
                                syntax: None,
                                finding: f,
                                generator: c.generator.name().to_string(),
                                case_seed: seed,
                                campaign_seed: c.seed,
                            });
                        }
                    }
                    if sink.asm.len() >= c.asm_batch {
                        flush_asm(&asm_ctx, &mut assembler, &mut sink, &mut pending, c);
                    }
                    if !pending.is_empty() || local_iter.is_multiple_of(4096) {
                        publish_findings(c, totals, &mut sink, &mut pending, &mut dump);
                    }
                }
                flush_asm(&asm_ctx, &mut assembler, &mut sink, &mut pending, c);
                publish_findings(c, totals, &mut sink, &mut pending, &mut dump);
                let mut t = totals.lock().unwrap();
                t.cpu += cpu::thread_seconds() - cpu0;
                t.child_cpu += assembler.child_cpu;
                t.asm_runs += assembler.invocations;
                t.cases += local_iter;
            });
        }
    });
    let wall = started.elapsed().as_secs_f64();
    let t = totals.into_inner().unwrap();
    write_summary(&c, &t, wall, &profile_note)
}

fn run_cil(c: Config) -> Result<bool, String> {
    if matches!(c.generator, Gen::Corpus | Gen::Mix) {
        let _ = gen_cil::corelib();
    }
    let _ = gen_cil::pe_template();
    let totals = Mutex::new(Totals::default());
    let stop = AtomicBool::new(false);
    let issued = AtomicU64::new(0);
    let started = Instant::now();
    let deadline = c.time.map(|t| started + Duration::from_secs_f64(t));
    let profile_note = "10 CIL presets (ecma335 + 9 Mono dialects)".to_string();
    let inputs = Inputs {
        x86: None,
        a64: None,
    };
    std::thread::scope(|scope| {
        for worker in 0..c.threads {
            let c = &c;
            let totals = &totals;
            let stop = &stop;
            let issued = &issued;
            let inputs = &inputs;
            scope.spawn(move || {
                let cpu0 = cpu::thread_seconds();
                let ctx = match check_cil::CilCtx::new() {
                    Ok(x) => x,
                    Err(e) => {
                        eprintln!("worker {worker}: {e}");
                        stop.store(true, Ordering::Relaxed);
                        return;
                    }
                };
                let mut sink = Sink::default();
                let mut local_iter = 0u64;
                let mut pending = Vec::new();
                let mut dump = c.dump.as_ref().map(|p| {
                    let mut name = p.as_os_str().to_owned();
                    name.push(format!(".w{worker}"));
                    std::io::BufWriter::new(std::fs::File::create(PathBuf::from(name)).unwrap())
                });
                loop {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Some(limit) = c.iters
                        && issued.fetch_add(1, Ordering::Relaxed) >= limit
                    {
                        break;
                    }
                    if let Some(d) = deadline
                        && local_iter.is_multiple_of(64)
                        && Instant::now() >= d
                    {
                        break;
                    }
                    let seed = rng::case_seed(c.seed, worker as u64, local_iter);
                    local_iter += 1;
                    let mut rng = Rng::new(seed);
                    let (gname, bytes) =
                        generate(c.run_family, c.mode, c.generator, &mut rng, inputs);
                    let ip = case_ip(c.run_family, c.mode, &mut rng);
                    let before = sink.findings.len();
                    guarded_cil_case(&ctx, &bytes, ip, seed, &mut sink);
                    sink.count(format!("cases.{gname}"));
                    for f in sink.findings.drain(before..) {
                        pending.push(Repro {
                            kind: "case",
                            family: BaseFamily::X86,
                            mode: c.mode,
                            ip,
                            bytes: bytes.clone(),
                            syntax: None,
                            finding: f,
                            generator: gname.to_string(),
                            case_seed: seed,
                            campaign_seed: c.seed,
                        });
                    }
                    if local_iter.is_multiple_of(4) {
                        let cseed = rng.next_u64();
                        let before = sink.findings.len();
                        guarded_cil_container(cseed, &mut sink);
                        for f in sink.findings.drain(before..) {
                            pending.push(Repro {
                                kind: "container",
                                family: BaseFamily::X86,
                                mode: c.mode,
                                ip: 0,
                                bytes: Vec::new(),
                                syntax: None,
                                finding: f,
                                generator: c.generator.name().to_string(),
                                case_seed: cseed,
                                campaign_seed: c.seed,
                            });
                        }
                    }
                    if c.stream_every > 0 && rng.below(c.stream_every) == 0 {
                        let (_, sp, _) = ctx.pick(seed);
                        let buf = gen_cil::sequence(
                            sp,
                            &mut rng,
                            matches!(c.generator, Gen::Corpus | Gen::Mix),
                        );
                        let base = case_ip(c.run_family, c.mode, &mut rng);
                        let before = sink.findings.len();
                        guarded_cil_stream(&ctx, &buf, base, seed, &mut sink);
                        for f in sink.findings.drain(before..) {
                            pending.push(Repro {
                                kind: "stream",
                                family: BaseFamily::X86,
                                mode: c.mode,
                                ip: base,
                                bytes: buf.clone(),
                                syntax: None,
                                finding: f,
                                generator: c.generator.name().to_string(),
                                case_seed: seed,
                                campaign_seed: c.seed,
                            });
                        }
                    }
                    if !pending.is_empty() || local_iter.is_multiple_of(4096) {
                        publish_findings(c, totals, &mut sink, &mut pending, &mut dump);
                    }
                }
                publish_findings(c, totals, &mut sink, &mut pending, &mut dump);
                let mut t = totals.lock().unwrap();
                t.cpu += cpu::thread_seconds() - cpu0;
                t.cases += local_iter;
            });
        }
    });
    let wall = started.elapsed().as_secs_f64();
    let t = totals.into_inner().unwrap();
    write_summary(&c, &t, wall, &profile_note)
}

/// Run one input verbosely.
fn run_case(c: Config) -> Result<bool, String> {
    install_panic_hook();
    llvm::set_dll(c.dll.clone());
    xed::set_dll(c.xed_dll.clone());
    if matches!(c.run_family, Family::A32 | Family::T32) {
        let thumb = c.run_family == Family::T32;
        let ctx = check_arm32::Arm32Ctx::new(thumb, c.reassemble)?;
        let asm_ctx = Ctx::new(c.family, c.mode, c.reassemble)?;
        let inputs = load_inputs(&c)?;
        let (gname, bytes, ip, seed) = if let Some(b) = c.bytes.clone() {
            ("bytes", b, c.ip.unwrap_or(0x1000), 0)
        } else {
            let seed = c.case_seed.ok_or("--bytes or --case-seed required")?;
            let mut rng = Rng::new(seed);
            let (g, b) = generate(c.run_family, c.mode, c.generator, &mut rng, &inputs);
            let ip =
                c.ip.unwrap_or_else(|| case_ip(c.run_family, c.mode, &mut rng));
            (g, b, ip, seed)
        };
        let mut sink = Sink::default();
        guarded_arm32_case(&ctx, &bytes, ip, gname, seed, &mut sink);
        let tmp = c.out.join("tmp");
        std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
        llvm::set_tmp(tmp.clone());
        let mut assembler = llvm::Assembler::new(llvm::find_llvm_mc(&c.dll), tmp, "case".into());
        let mut pending = Vec::new();
        flush_asm(&asm_ctx, &mut assembler, &mut sink, &mut pending, &c);
        println!("bytes {} ip {ip:#x} generator {gname}", hex(&bytes));
        println!(
            "varcha: {}",
            check::outcome(&varcha::step(
                ctx.primary,
                &bytes,
                ip,
                varcha::State::default(),
                true
            ))
        );
        if let Some((n, t)) = ctx.llvm.decode(&bytes, ip) {
            println!("llvm: {n} {t}");
        } else {
            println!("llvm: reject");
        }
        for (k, v) in &sink.counts {
            println!("  {k} = {v}");
        }
        let mut ok = sink.findings.is_empty() && pending.is_empty();
        for f in sink
            .findings
            .iter()
            .chain(pending.iter().map(|r| &r.finding))
        {
            println!("FAIL {} [{}]\n{}", f.key, f.signature, f.detail);
        }
        let mut ss = Sink::default();
        guarded_arm32_stream(ctx.primary, &bytes, ip, &mut ss);
        for f in &ss.findings {
            ok = false;
            println!("FAIL {} [{}]\n{}", f.key, f.signature, f.detail);
        }
        return Ok(ok);
    }
    if c.run_family == Family::Cil {
        let ctx = check_cil::CilCtx::new()?;
        let inputs = load_inputs(&c)?;
        let (gname, bytes, ip, seed) = if let Some(b) = c.bytes.clone() {
            ("bytes", b, c.ip.unwrap_or(0x1000), 0)
        } else {
            let seed = c.case_seed.ok_or("--bytes or --case-seed required")?;
            let mut rng = Rng::new(seed);
            let (g, b) = generate(c.run_family, c.mode, c.generator, &mut rng, &inputs);
            let ip =
                c.ip.unwrap_or_else(|| case_ip(c.run_family, c.mode, &mut rng));
            (g, b, ip, seed)
        };
        let mut sink = Sink::default();
        guarded_cil_case(&ctx, &bytes, ip, seed, &mut sink);
        let (label, p, _) = ctx.pick(seed);
        println!(
            "preset {label} bytes {} ip {ip:#x} generator {gname}",
            hex(&bytes)
        );
        println!(
            "varcha: {}",
            check::outcome(&varcha::step(p, &bytes, ip, varcha::State::default(), true))
        );
        for (k, v) in &sink.counts {
            println!("  {k} = {v}");
        }
        let mut ok = sink.findings.is_empty();
        for f in &sink.findings {
            println!("FAIL {} [{}]\n{}", f.key, f.signature, f.detail);
        }
        let mut ss = Sink::default();
        guarded_cil_stream(&ctx, &bytes, ip, seed, &mut ss);
        for f in &ss.findings {
            ok = false;
            println!("FAIL {} [{}]\n{}", f.key, f.signature, f.detail);
        }
        return Ok(ok);
    }
    if matches!(
        c.run_family,
        Family::Wasm
            | Family::Evm
            | Family::Lua
            | Family::CPython
            | Family::Riscv32
            | Family::Riscv64
            | Family::Mips
            | Family::Power
    ) {
        return run_ext_case(c);
    }
    let base_family = c.family;
    let ctx = Ctx::new(base_family, c.mode, c.reassemble)?;
    let inputs = load_inputs(&c)?;
    let (gname, bytes, ip, seed) = if let Some(b) = c.bytes.clone() {
        ("bytes", b, c.ip.unwrap_or(0x1000), 0)
    } else {
        let seed = c.case_seed.ok_or("--bytes or --case-seed required")?;
        let mut rng = Rng::new(seed);
        let (g, b) = generate(c.run_family, c.mode, c.generator, &mut rng, &inputs);
        let ip =
            c.ip.unwrap_or_else(|| case_ip(c.run_family, c.mode, &mut rng));
        (g, b, ip, seed)
    };
    let mut sink = Sink::default();
    guarded_case(&ctx, &bytes, ip, gname, seed, &mut sink);
    let tmp = c.out.join("tmp");
    std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    llvm::set_tmp(tmp.clone());
    let mut assembler = llvm::Assembler::new(llvm::find_llvm_mc(&c.dll), tmp, "case".into());
    let mut pending = Vec::new();
    flush_asm(&ctx, &mut assembler, &mut sink, &mut pending, &c);
    println!("bytes {} ip {ip:#x} generator {gname}", hex(&bytes));
    println!("varcha: {}", check::describe_bytes(&ctx, &bytes, ip));
    if let Some((n, t)) = ctx.llvm.decode(&bytes, ip) {
        println!("llvm: {n} {t}");
    } else {
        println!("llvm: reject");
    }
    if c.run_family == Family::X86 {
        println!(
            "iced: {}",
            oracle::iced_text(c.mode, &bytes, ip, oracle::ICED_DEFAULT)
        );
        println!(
            "iced-nic: {}",
            oracle::iced_text(c.mode, &bytes, ip, oracle::ICED_NO_INVALID_CHECK)
        );
        let (v, t) = oracle::yaxpeax(c.mode, &bytes);
        println!("yaxpeax: {} {}", v.tag(), t);
        if let Some(x) = &ctx.xed {
            let d = x.decode(&bytes, Some(xedcheck::XED_IP));
            println!("xed: {} {}", d.tag(), d.text.as_deref().unwrap_or(""));
        } else {
            println!("xed: {}", xed::describe());
        }
    }
    for (k, v) in &sink.counts {
        println!("  {k} = {v}");
    }
    let mut ok = sink.findings.is_empty() && pending.is_empty();
    for f in sink
        .findings
        .iter()
        .chain(pending.iter().map(|r| &r.finding))
    {
        println!("FAIL {} [{}]\n{}", f.key, f.signature, f.detail);
    }
    // Also stream-check the bytes as a sequence.
    let mut ss = Sink::default();
    guarded_stream(&ctx, &bytes, ip, &mut ss);
    for f in &ss.findings {
        ok = false;
        println!("FAIL {} [{}]\n{}", f.key, f.signature, f.detail);
    }
    Ok(ok)
}

/// Re-run every reproducer. Reports which still fail.
fn replay(c: Config) -> Result<bool, String> {
    install_panic_hook();
    llvm::set_dll(c.dll.clone());
    xed::set_dll(c.xed_dll.clone());
    let mut files: Vec<PathBuf> = std::fs::read_dir(&c.regressions)
        .map_err(|e| format!("{}: {e}", c.regressions.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "repro"))
        .collect();
    files.sort();
    let tmp = c.out.join("tmp");
    std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    llvm::set_tmp(tmp.clone());
    let mut contexts: BTreeMap<(String, u32), Ctx> = BTreeMap::new();
    let (mut open, mut fixed) = (0, 0);
    for path in &files {
        let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        let field = |name: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(&format!("{name} = ")))
                .map(str::trim)
                .unwrap_or("")
                .to_string()
        };
        let fam_name = field("family");
        let family = match fam_name.as_str() {
            "a64" => Family::A64,
            "a32" => Family::A32,
            "t32" => Family::T32,
            "cil" => Family::Cil,
            "wasm" => Family::Wasm,
            "evm" => Family::Evm,
            "lua" => Family::Lua,
            "cpython" => Family::CPython,
            "rv32" => Family::Riscv32,
            "rv64" => Family::Riscv64,
            "mips" => Family::Mips,
            "power" => Family::Power,
            _ => Family::X86,
        };
        let mode: u32 = field("mode").parse().unwrap_or(64);
        let ip = parse_u64(&field("ip")).unwrap_or(0);
        let bytes = unhex(&field("bytes")).unwrap_or_default();
        let key = field("key");
        let kind = field("kind");
        let still = if matches!(family, Family::A32 | Family::T32) && kind != "asm" {
            let ctx = check_arm32::Arm32Ctx::new(family == Family::T32, false)?;
            let seed = parse_u64(&field("case_seed")).unwrap_or(0);
            let mut s = Sink::default();
            match kind.as_str() {
                "stream" => guarded_arm32_stream(ctx.primary, &bytes, ip, &mut s),
                _ => guarded_arm32_case(&ctx, &bytes, ip, "replay", seed, &mut s),
            }
            s.findings.iter().any(|f| f.key == key)
        } else if family == Family::Cil {
            let ctx = check_cil::CilCtx::new()?;
            let seed = parse_u64(&field("case_seed")).unwrap_or(0);
            let mut s = Sink::default();
            match kind.as_str() {
                "stream" => guarded_cil_stream(&ctx, &bytes, ip, seed, &mut s),
                "container" => {
                    guarded_cil_container(seed, &mut s);
                }
                _ => guarded_cil_case(&ctx, &bytes, ip, seed, &mut s),
            }
            s.findings.iter().any(|f| f.key == key)
        } else if matches!(
            family,
            Family::Wasm | Family::Evm | Family::Lua | Family::CPython | Family::Mips | Family::Power
        ) || (matches!(family, Family::Riscv32 | Family::Riscv64) && kind != "asm")
        {
            let seed = parse_u64(&field("case_seed")).unwrap_or(0);
            replay_ext(family, &kind, &bytes, ip, seed, &key)?
        } else {
            let base_family = family.base().unwrap();
            let ctx = match contexts.entry((family.name().to_string(), mode)) {
                std::collections::btree_map::Entry::Occupied(o) => o.into_mut(),
                std::collections::btree_map::Entry::Vacant(v) => {
                    v.insert(Ctx::new(base_family, mode, true)?)
                }
            };
            match kind.as_str() {
                "asm" => {
                    let syntax = match field("syntax").as_str() {
                        "intel" => varcha::Syntax::Intel,
                        "att" => varcha::Syntax::Gas,
                        "no-aliases" => varcha::Syntax::Nasm,
                        _ => varcha::Syntax::Default,
                    };
                    let mut assembler = llvm::Assembler::new(
                        llvm::find_llvm_mc(&c.dll),
                        tmp.clone(),
                        "replay".into(),
                    );
                    let item = AsmItem {
                        bytes: bytes.clone(),
                        ip,
                        syntax,
                        case_seed: 0,
                        generator: "replay",
                    };
                    let mut s = Sink::default();
                    asm::run_batch(ctx, &mut assembler, syntax, &[&item], &mut s);
                    s.findings.iter().any(|f| f.key == key)
                }
                k => reproduces(ctx, k, &bytes, ip, &key, None),
            }
        };
        if still {
            open += 1;
            println!("OPEN  {}", path.display());
        } else {
            fixed += 1;
            println!("FIXED {}", path.display());
        }
    }
    println!(
        "{} reproducers: {open} still fail, {fixed} pass",
        files.len()
    );
    Ok(open == 0)
}

fn catch_into(s: &mut Sink, kind: &str, bytes: &[u8], ip: u64, f: impl FnOnce(&mut Sink)) {
    let mut local = Sink::default();
    let r = catch_unwind(AssertUnwindSafe(|| f(&mut local)));
    if r.is_err() {
        let msg = take_panic();
        let loc = msg.split(": ").next().unwrap_or("").to_string();
        local.fail(
            "panic",
            loc,
            format!("{kind} bytes {} ip {ip:#x}\n  {msg}", hex(bytes)),
        );
    }
    s.merge_counts(&local.counts);
    s.findings.extend(local.findings);
    s.asm.extend(local.asm);
}

macro_rules! run_vm_family {
    ($fn_name:ident, $ctx_ty:path, $note:expr, $check_case:path, $check_stream:path, $gen_seq:expr, $container_kind:expr, $check_container:expr) => {
        fn $fn_name(c: Config) -> Result<bool, String> {
            let totals = Mutex::new(Totals::default());
            let stop = AtomicBool::new(false);
            let issued = AtomicU64::new(0);
            let started = Instant::now();
            let deadline = c.time.map(|t| started + Duration::from_secs_f64(t));
            let profile_note = $note.to_string();
            let inputs = Inputs {
                x86: None,
                a64: None,
            };
            std::thread::scope(|scope| {
                for worker in 0..c.threads {
                    let c = &c;
                    let totals = &totals;
                    let stop = &stop;
                    let issued = &issued;
                    let inputs = &inputs;
                    scope.spawn(move || {
                        let cpu0 = cpu::thread_seconds();
                        let ctx = match <$ctx_ty>::new() {
                            Ok(x) => x,
                            Err(e) => {
                                eprintln!("worker {worker}: {e}");
                                stop.store(true, Ordering::Relaxed);
                                return;
                            }
                        };
                        let mut sink = Sink::default();
                        let mut local_iter = 0u64;
                        let mut pending = Vec::new();
                        let mut dump = c.dump.as_ref().map(|p| {
                            let mut name = p.as_os_str().to_owned();
                            name.push(format!(".w{worker}"));
                            std::io::BufWriter::new(std::fs::File::create(PathBuf::from(name)).unwrap())
                        });
                        loop {
                            if stop.load(Ordering::Relaxed) {
                                break;
                            }
                            if let Some(limit) = c.iters
                                && issued.fetch_add(1, Ordering::Relaxed) >= limit
                            {
                                break;
                            }
                            if let Some(d) = deadline
                                && local_iter.is_multiple_of(64)
                                && Instant::now() >= d
                            {
                                break;
                            }
                            let seed = rng::case_seed(c.seed, worker as u64, local_iter);
                            local_iter += 1;
                            let mut rng = Rng::new(seed);
                            let (gname, bytes) =
                                generate(c.run_family, c.mode, c.generator, &mut rng, inputs);
                            let ip = case_ip(c.run_family, c.mode, &mut rng);
                            let before = sink.findings.len();
                            catch_into(&mut sink, "case", &bytes, ip, |ls| {
                                $check_case(&ctx, &bytes, ip, seed, ls)
                            });
                            sink.count(format!("cases.{gname}"));
                            for f in sink.findings.drain(before..) {
                                pending.push(Repro {
                                    kind: "case",
                                    family: BaseFamily::X86,
                                    mode: c.mode,
                                    ip,
                                    bytes: bytes.clone(),
                                    syntax: None,
                                    finding: f,
                                    generator: gname.to_string(),
                                    case_seed: seed,
                                    campaign_seed: c.seed,
                                });
                            }
                            if local_iter.is_multiple_of(4) {
                                let cseed = rng.next_u64();
                                let before = sink.findings.len();
                                catch_into(&mut sink, $container_kind, &[], 0, |ls| {
                                    let mut crng = Rng::new(cseed);
                                    $check_container(&ctx, &mut crng, ls);
                                });
                                for f in sink.findings.drain(before..) {
                                    pending.push(Repro {
                                        kind: $container_kind,
                                        family: BaseFamily::X86,
                                        mode: c.mode,
                                        ip: 0,
                                        bytes: Vec::new(),
                                        syntax: None,
                                        finding: f,
                                        generator: c.generator.name().to_string(),
                                        case_seed: cseed,
                                        campaign_seed: c.seed,
                                    });
                                }
                            }
                            if c.stream_every > 0 && rng.below(c.stream_every) == 0 {
                                let buf = $gen_seq(&ctx, seed, &mut rng, c.generator == Gen::Random);
                                let base = case_ip(c.run_family, c.mode, &mut rng);
                                let before = sink.findings.len();
                                catch_into(&mut sink, "stream", &buf, base, |ls| {
                                    $check_stream(&ctx, &buf, base, seed, ls)
                                });
                                for f in sink.findings.drain(before..) {
                                    pending.push(Repro {
                                        kind: "stream",
                                        family: BaseFamily::X86,
                                        mode: c.mode,
                                        ip: base,
                                        bytes: buf.clone(),
                                        syntax: None,
                                        finding: f,
                                        generator: c.generator.name().to_string(),
                                        case_seed: seed,
                                        campaign_seed: c.seed,
                                    });
                                }
                            }
                            if !pending.is_empty() || local_iter.is_multiple_of(4096) {
                                publish_findings(c, totals, &mut sink, &mut pending, &mut dump);
                            }
                        }
                        publish_findings(c, totals, &mut sink, &mut pending, &mut dump);
                        let mut t = totals.lock().unwrap();
                        t.cpu += cpu::thread_seconds() - cpu0;
                        t.cases += local_iter;
                    });
                }
            });
            let wall = started.elapsed().as_secs_f64();
            let t = totals.into_inner().unwrap();
            write_summary(&c, &t, wall, &profile_note)
        }
    };
}

run_vm_family!(
    run_wasm,
    check_wasm::WasmCtx,
    "6 WASM profiles (MVP, DEFAULT, mem64/multi, simd/threads/tail, exn/funcref/extconst, all)",
    check_wasm::check_case,
    check_wasm::check_stream,
    |ctx: &check_wasm::WasmCtx, seed: u64, rng: &mut Rng, ro: bool| {
        gen_wasm::sequence(ctx.pick(seed).1, rng, ro)
    },
    "module",
    |ctx: &check_wasm::WasmCtx, rng: &mut Rng, ls: &mut Sink| check_wasm::check_module(ctx, rng, ls)
);

run_vm_family!(
    run_evm,
    check_evm::EvmCtx,
    "11 EVM forks (Frontier..Osaka)",
    check_evm::check_case,
    check_evm::check_stream,
    |ctx: &check_evm::EvmCtx, seed: u64, rng: &mut Rng, ro: bool| {
        gen_evm::sequence(ctx.pick(seed).1, rng, ro)
    },
    "eof",
    |_ctx: &check_evm::EvmCtx, rng: &mut Rng, ls: &mut Sink| check_evm::check_eof(rng, ls)
);

run_vm_family!(
    run_lua,
    check_lua::LuaCtx,
    "24 Lua profiles (6 dialects x BIG_ENDIAN x RAW_WORDS)",
    check_lua::check_case,
    check_lua::check_stream,
    |ctx: &check_lua::LuaCtx, seed: u64, rng: &mut Rng, ro: bool| {
        gen_lua::sequence(ctx.pick(seed).1, rng, ro)
    },
    "chunk",
    |_ctx: &check_lua::LuaCtx, rng: &mut Rng, ls: &mut Sink| check_lua::check_chunks(rng, ls)
);

run_vm_family!(
    run_cpython,
    check_cpython::CPythonCtx,
    "5 CPython profiles (PY311, PY312, PY311_ADAPTIVE, PY312_ADAPTIVE, PY312_MONITORED)",
    check_cpython::check_case,
    check_cpython::check_stream,
    |ctx: &check_cpython::CPythonCtx, seed: u64, rng: &mut Rng, ro: bool| {
        gen_cpython::sequence(ctx.pick(seed).1, rng, ro)
    },
    "pyc",
    |_ctx: &check_cpython::CPythonCtx, rng: &mut Rng, ls: &mut Sink| {
        check_cpython::check_pyc_and_stack(rng, ls)
    }
);

fn run_riscv(c: Config) -> Result<bool, String> {
    let rv64 = c.run_family == Family::Riscv64;
    let base_family = c.family;
    let tmp = c.out.join("tmp");
    std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    llvm::set_tmp(tmp.clone());
    let mc = llvm::find_llvm_mc(&c.dll);
    let totals = Mutex::new(Totals::default());
    let stop = AtomicBool::new(false);
    let issued = AtomicU64::new(0);
    let started = Instant::now();
    let deadline = c.time.map(|t| started + Duration::from_secs_f64(t));
    let profile_note = format!("{:?}", check_riscv::all_profile(rv64, 0));
    let inputs = Inputs {
        x86: None,
        a64: None,
    };
    std::thread::scope(|scope| {
        for worker in 0..c.threads {
            let c = &c;
            let totals = &totals;
            let stop = &stop;
            let issued = &issued;
            let inputs = &inputs;
            let tmp = tmp.clone();
            let mc = mc.clone();
            scope.spawn(move || {
                let cpu0 = cpu::thread_seconds();
                let ctx = match check_riscv::RiscvCtx::new(rv64, c.reassemble) {
                    Ok(x) => x,
                    Err(e) => {
                        eprintln!("worker {worker}: {e}");
                        stop.store(true, Ordering::Relaxed);
                        return;
                    }
                };
                let asm_ctx = match Ctx::new(base_family, c.mode, c.reassemble) {
                    Ok(x) => x,
                    Err(e) => {
                        eprintln!("worker {worker}: {e}");
                        stop.store(true, Ordering::Relaxed);
                        return;
                    }
                };
                let mut assembler = llvm::Assembler::new(mc, tmp, format!("w{worker}-{}", c.seed));
                let mut sink = Sink::default();
                let mut local_iter = 0u64;
                let mut pending = Vec::new();
                let mut dump = c.dump.as_ref().map(|p| {
                    let mut name = p.as_os_str().to_owned();
                    name.push(format!(".w{worker}"));
                    std::io::BufWriter::new(std::fs::File::create(PathBuf::from(name)).unwrap())
                });
                loop {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Some(limit) = c.iters
                        && issued.fetch_add(1, Ordering::Relaxed) >= limit
                    {
                        break;
                    }
                    if let Some(d) = deadline
                        && local_iter.is_multiple_of(64)
                        && Instant::now() >= d
                    {
                        break;
                    }
                    let seed = rng::case_seed(c.seed, worker as u64, local_iter);
                    local_iter += 1;
                    let mut rng = Rng::new(seed);
                    let (gname, bytes) =
                        generate(c.run_family, c.mode, c.generator, &mut rng, inputs);
                    let ip = case_ip(c.run_family, c.mode, &mut rng);
                    let before = sink.findings.len();
                    catch_into(&mut sink, "case", &bytes, ip, |ls| {
                        check_riscv::check_case(&ctx, &bytes, ip, gname, seed, ls)
                    });
                    sink.count(format!("cases.{gname}"));
                    for f in sink.findings.drain(before..) {
                        pending.push(Repro {
                            kind: "case",
                            family: base_family,
                            mode: c.mode,
                            ip,
                            bytes: bytes.clone(),
                            syntax: None,
                            finding: f,
                            generator: gname.to_string(),
                            case_seed: seed,
                            campaign_seed: c.seed,
                        });
                    }
                    if c.stream_every > 0 && rng.below(c.stream_every) == 0 {
                        let sidx = ctx.secondary_index(seed);
                        let sp = if rng.chance(1, 2) {
                            ctx.primary
                        } else {
                            ctx.secondary[sidx].1
                        };
                        let buf = gen_riscv::sequence(sp, &mut rng, c.generator == Gen::Random);
                        let base = case_ip(c.run_family, c.mode, &mut rng);
                        let before = sink.findings.len();
                        catch_into(&mut sink, "stream", &buf, base, |ls| {
                            stream::check(sp, &buf, base, ls)
                        });
                        for f in sink.findings.drain(before..) {
                            pending.push(Repro {
                                kind: "stream",
                                family: base_family,
                                mode: c.mode,
                                ip: base,
                                bytes: buf.clone(),
                                syntax: None,
                                finding: f,
                                generator: c.generator.name().to_string(),
                                case_seed: seed,
                                campaign_seed: c.seed,
                            });
                        }
                    }
                    if sink.asm.len() >= c.asm_batch {
                        flush_asm(&asm_ctx, &mut assembler, &mut sink, &mut pending, c);
                    }
                    if !pending.is_empty() || local_iter.is_multiple_of(4096) {
                        publish_findings(c, totals, &mut sink, &mut pending, &mut dump);
                    }
                }
                flush_asm(&asm_ctx, &mut assembler, &mut sink, &mut pending, c);
                publish_findings(c, totals, &mut sink, &mut pending, &mut dump);
                let mut t = totals.lock().unwrap();
                t.cpu += cpu::thread_seconds() - cpu0;
                t.child_cpu += assembler.child_cpu;
                t.asm_runs += assembler.invocations;
                t.cases += local_iter;
            });
        }
    });
    let wall = started.elapsed().as_secs_f64();
    let t = totals.into_inner().unwrap();
    write_summary(&c, &t, wall, &profile_note)
}

fn run_mips(c: Config) -> Result<bool, String> {
    let tmp = c.out.join("tmp");
    std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    llvm::set_tmp(tmp.clone());
    let mc = llvm::find_llvm_mc(&c.dll);
    let totals = Mutex::new(Totals::default());
    let stop = AtomicBool::new(false);
    let issued = AtomicU64::new(0);
    let started = Instant::now();
    let deadline = c.time.map(|t| started + Duration::from_secs_f64(t));
    let profile_note = format!(
        "{} MIPS profiles (17 presets x LE/BE + option combinations)",
        check_mips::build_profiles().len()
    );
    std::thread::scope(|scope| {
        for worker in 0..c.threads {
            let c = &c;
            let totals = &totals;
            let stop = &stop;
            let issued = &issued;
            let tmp = tmp.clone();
            let mc = mc.clone();
            scope.spawn(move || {
                let cpu0 = cpu::thread_seconds();
                let mut ctx = match check_mips::MipsCtx::new(c.reassemble) {
                    Ok(x) => x,
                    Err(e) => {
                        eprintln!("worker {worker}: {e}");
                        stop.store(true, Ordering::Relaxed);
                        return;
                    }
                };
                let mut assembler = llvm::Assembler::new(mc, tmp, format!("w{worker}-{}", c.seed));
                let mut sink = Sink::default();
                let mut local_iter = 0u64;
                let mut pending = Vec::new();
                let mut dump = c.dump.as_ref().map(|p| {
                    let mut name = p.as_os_str().to_owned();
                    name.push(format!(".w{worker}"));
                    std::io::BufWriter::new(std::fs::File::create(PathBuf::from(name)).unwrap())
                });
                loop {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Some(limit) = c.iters
                        && issued.fetch_add(1, Ordering::Relaxed) >= limit
                    {
                        break;
                    }
                    if let Some(d) = deadline
                        && local_iter.is_multiple_of(64)
                        && Instant::now() >= d
                    {
                        break;
                    }
                    let seed = rng::case_seed(c.seed, worker as u64, local_iter);
                    local_iter += 1;
                    let mut rng = Rng::new(seed);
                    let pidx = ctx.pick_index(seed);
                    let p = ctx.profiles[pidx].profile;
                    let g = if c.generator == Gen::Mix {
                        if rng.below(2) == 0 {
                            Gen::Random
                        } else {
                            Gen::Structured
                        }
                    } else {
                        c.generator
                    };
                    let bytes = match g {
                        Gen::Random => gen_mips::random(&mut rng, p),
                        _ => gen_mips::structured(&mut rng, p),
                    };
                    let ip_bucket = rng.below(4);
                    let ip = check_mips::case_ip(p, rng.next_u64(), ip_bucket);
                    let before = sink.findings.len();
                    catch_into(&mut sink, "case", &bytes, ip, |ls| {
                        check_mips::check_case(&mut ctx, pidx, &bytes, ip, g.name(), seed, ls)
                    });
                    sink.count(format!("cases.{}", g.name()));
                    for f in sink.findings.drain(before..) {
                        pending.push(Repro {
                            kind: "case",
                            family: BaseFamily::X86,
                            mode: p.mode,
                            ip,
                            bytes: bytes.clone(),
                            syntax: None,
                            finding: f,
                            generator: g.name().to_string(),
                            case_seed: seed,
                            campaign_seed: c.seed,
                        });
                    }
                    if c.stream_every > 0 && rng.below(c.stream_every) == 0 {
                        let buf = gen_mips::sequence(p, &mut rng, c.generator == Gen::Random);
                        let base = check_mips::case_ip(p, rng.next_u64(), rng.below(4));
                        let before = sink.findings.len();
                        catch_into(&mut sink, "stream", &buf, base, |ls| {
                            stream::check(p, &buf, base, ls)
                        });
                        for f in sink.findings.drain(before..) {
                            pending.push(Repro {
                                kind: "stream",
                                family: BaseFamily::X86,
                                mode: p.mode,
                                ip: base,
                                bytes: buf.clone(),
                                syntax: None,
                                finding: f,
                                generator: c.generator.name().to_string(),
                                case_seed: seed,
                                campaign_seed: c.seed,
                            });
                        }
                    }
                    if ctx.asm_queue.len() >= c.asm_batch {
                        let before = sink.findings.len();
                        check_mips::flush_asm(&mut ctx, &mut assembler, &mut sink);
                        for f in sink.findings.drain(before..) {
                            pending.push(Repro {
                                kind: "asm",
                                family: BaseFamily::X86,
                                mode: p.mode,
                                ip: 0,
                                bytes: Vec::new(),
                                syntax: None,
                                finding: f,
                                generator: c.generator.name().to_string(),
                                case_seed: seed,
                                campaign_seed: c.seed,
                            });
                        }
                    }
                    if !pending.is_empty() || local_iter.is_multiple_of(4096) {
                        publish_findings(c, totals, &mut sink, &mut pending, &mut dump);
                    }
                }
                let before = sink.findings.len();
                check_mips::flush_asm(&mut ctx, &mut assembler, &mut sink);
                for f in sink.findings.drain(before..) {
                    pending.push(Repro {
                        kind: "asm",
                        family: BaseFamily::X86,
                        mode: 32,
                        ip: 0,
                        bytes: Vec::new(),
                        syntax: None,
                        finding: f,
                        generator: c.generator.name().to_string(),
                        case_seed: 0,
                        campaign_seed: c.seed,
                    });
                }
                publish_findings(c, totals, &mut sink, &mut pending, &mut dump);
                let mut t = totals.lock().unwrap();
                t.cpu += cpu::thread_seconds() - cpu0;
                t.child_cpu += assembler.child_cpu;
                t.asm_runs += assembler.invocations;
                t.cases += local_iter;
            });
        }
    });
    let wall = started.elapsed().as_secs_f64();
    let t = totals.into_inner().unwrap();
    write_summary(&c, &t, wall, &profile_note)
}

fn run_power(c: Config) -> Result<bool, String> {
    let tmp = c.out.join("tmp");
    std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    llvm::set_tmp(tmp.clone());
    let mc = llvm::find_llvm_mc(&c.dll);
    let totals = Mutex::new(Totals::default());
    let stop = AtomicBool::new(false);
    let issued = AtomicU64::new(0);
    let started = Instant::now();
    let deadline = c.time.map(|t| started + Duration::from_secs_f64(t));
    let profile_note = format!(
        "{} Power profiles (8 presets x BE/LE, VLE BE only)",
        check_power::build_profiles().len()
    );
    std::thread::scope(|scope| {
        for worker in 0..c.threads {
            let c = &c;
            let totals = &totals;
            let stop = &stop;
            let issued = &issued;
            let tmp = tmp.clone();
            let mc = mc.clone();
            scope.spawn(move || {
                let cpu0 = cpu::thread_seconds();
                let mut ctx = match check_power::PowerCtx::new(c.reassemble) {
                    Ok(x) => x,
                    Err(e) => {
                        eprintln!("worker {worker}: {e}");
                        stop.store(true, Ordering::Relaxed);
                        return;
                    }
                };
                let mut assembler = llvm::Assembler::new(mc, tmp, format!("w{worker}-{}", c.seed));
                let mut sink = Sink::default();
                let mut local_iter = 0u64;
                let mut pending = Vec::new();
                let mut dump = c.dump.as_ref().map(|p| {
                    let mut name = p.as_os_str().to_owned();
                    name.push(format!(".w{worker}"));
                    std::io::BufWriter::new(std::fs::File::create(PathBuf::from(name)).unwrap())
                });
                loop {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Some(limit) = c.iters
                        && issued.fetch_add(1, Ordering::Relaxed) >= limit
                    {
                        break;
                    }
                    if let Some(d) = deadline
                        && local_iter.is_multiple_of(64)
                        && Instant::now() >= d
                    {
                        break;
                    }
                    let seed = rng::case_seed(c.seed, worker as u64, local_iter);
                    local_iter += 1;
                    let mut rng = Rng::new(seed);
                    let pidx = ctx.pick_index(seed);
                    let p = ctx.profiles[pidx].profile;
                    let g = if c.generator == Gen::Mix {
                        if rng.below(2) == 0 {
                            Gen::Random
                        } else {
                            Gen::Structured
                        }
                    } else {
                        c.generator
                    };
                    let bytes = match g {
                        Gen::Random => gen_power::random(&mut rng, p),
                        _ => gen_power::structured(&mut rng, p),
                    };
                    let ip_bucket = rng.below(4);
                    let ip = check_power::case_ip(p, rng.next_u64(), ip_bucket);
                    let before = sink.findings.len();
                    catch_into(&mut sink, "case", &bytes, ip, |ls| {
                        check_power::check_case(&mut ctx, pidx, &bytes, ip, g.name(), seed, ls)
                    });
                    sink.count(format!("cases.{}", g.name()));
                    for f in sink.findings.drain(before..) {
                        pending.push(Repro {
                            kind: "case",
                            family: BaseFamily::X86,
                            mode: p.mode,
                            ip,
                            bytes: bytes.clone(),
                            syntax: None,
                            finding: f,
                            generator: g.name().to_string(),
                            case_seed: seed,
                            campaign_seed: c.seed,
                        });
                    }
                    if c.stream_every > 0 && rng.below(c.stream_every) == 0 {
                        let buf = gen_power::sequence(p, &mut rng, c.generator == Gen::Random);
                        let base = check_power::case_ip(p, rng.next_u64(), rng.below(4));
                        let before = sink.findings.len();
                        catch_into(&mut sink, "stream", &buf, base, |ls| {
                            stream::check(p, &buf, base, ls)
                        });
                        for f in sink.findings.drain(before..) {
                            pending.push(Repro {
                                kind: "stream",
                                family: BaseFamily::X86,
                                mode: p.mode,
                                ip: base,
                                bytes: buf.clone(),
                                syntax: None,
                                finding: f,
                                generator: c.generator.name().to_string(),
                                case_seed: seed,
                                campaign_seed: c.seed,
                            });
                        }
                    }
                    if ctx.asm_queue.len() >= c.asm_batch {
                        let before = sink.findings.len();
                        check_power::flush_asm(&mut ctx, &mut assembler, &mut sink);
                        for f in sink.findings.drain(before..) {
                            pending.push(Repro {
                                kind: "asm",
                                family: BaseFamily::X86,
                                mode: p.mode,
                                ip: 0,
                                bytes: Vec::new(),
                                syntax: None,
                                finding: f,
                                generator: c.generator.name().to_string(),
                                case_seed: seed,
                                campaign_seed: c.seed,
                            });
                        }
                    }
                    if !pending.is_empty() || local_iter.is_multiple_of(4096) {
                        publish_findings(c, totals, &mut sink, &mut pending, &mut dump);
                    }
                }
                let before = sink.findings.len();
                check_power::flush_asm(&mut ctx, &mut assembler, &mut sink);
                for f in sink.findings.drain(before..) {
                    pending.push(Repro {
                        kind: "asm",
                        family: BaseFamily::X86,
                        mode: 64,
                        ip: 0,
                        bytes: Vec::new(),
                        syntax: None,
                        finding: f,
                        generator: c.generator.name().to_string(),
                        case_seed: 0,
                        campaign_seed: c.seed,
                    });
                }
                publish_findings(c, totals, &mut sink, &mut pending, &mut dump);
                let mut t = totals.lock().unwrap();
                t.cpu += cpu::thread_seconds() - cpu0;
                t.child_cpu += assembler.child_cpu;
                t.asm_runs += assembler.invocations;
                t.cases += local_iter;
            });
        }
    });
    let wall = started.elapsed().as_secs_f64();
    let t = totals.into_inner().unwrap();
    write_summary(&c, &t, wall, &profile_note)
}

fn run_ext_case(c: Config) -> Result<bool, String> {
    let inputs = load_inputs(&c)?;
    let (gname, bytes, ip, seed) = if let Some(b) = c.bytes.clone() {
        ("bytes", b, c.ip.unwrap_or(0x1000), 0)
    } else {
        let seed = c.case_seed.ok_or("--bytes or --case-seed required")?;
        let mut rng = Rng::new(seed);
        let (g, b) = generate(c.run_family, c.mode, c.generator, &mut rng, &inputs);
        let ip =
            c.ip.unwrap_or_else(|| case_ip(c.run_family, c.mode, &mut rng));
        (g, b, ip, seed)
    };
    let mut sink = Sink::default();
    let mut pending = Vec::new();
    match c.run_family {
        Family::Wasm => {
            let ctx = check_wasm::WasmCtx::new()?;
            catch_into(&mut sink, "case", &bytes, ip, |ls| {
                check_wasm::check_case(&ctx, &bytes, ip, seed, ls)
            });
            catch_into(&mut sink, "stream", &bytes, ip, |ls| {
                check_wasm::check_stream(&ctx, &bytes, ip, seed, ls)
            });
        }
        Family::Evm => {
            let ctx = check_evm::EvmCtx::new()?;
            catch_into(&mut sink, "case", &bytes, ip, |ls| {
                check_evm::check_case(&ctx, &bytes, ip, seed, ls)
            });
            catch_into(&mut sink, "stream", &bytes, ip, |ls| {
                check_evm::check_stream(&ctx, &bytes, ip, seed, ls)
            });
        }
        Family::Lua => {
            let ctx = check_lua::LuaCtx::new()?;
            catch_into(&mut sink, "case", &bytes, ip, |ls| {
                check_lua::check_case(&ctx, &bytes, ip, seed, ls)
            });
            catch_into(&mut sink, "stream", &bytes, ip, |ls| {
                check_lua::check_stream(&ctx, &bytes, ip, seed, ls)
            });
        }
        Family::CPython => {
            let ctx = check_cpython::CPythonCtx::new()?;
            catch_into(&mut sink, "case", &bytes, ip, |ls| {
                check_cpython::check_case(&ctx, &bytes, ip, seed, ls)
            });
            catch_into(&mut sink, "stream", &bytes, ip, |ls| {
                check_cpython::check_stream(&ctx, &bytes, ip, seed, ls)
            });
        }
        Family::Riscv32 | Family::Riscv64 => {
            let rv64 = c.run_family == Family::Riscv64;
            let ctx = check_riscv::RiscvCtx::new(rv64, c.reassemble)?;
            let asm_ctx = Ctx::new(c.family, c.mode, c.reassemble)?;
            catch_into(&mut sink, "case", &bytes, ip, |ls| {
                check_riscv::check_case(&ctx, &bytes, ip, gname, seed, ls)
            });
            let tmp = c.out.join("tmp");
            std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
            llvm::set_tmp(tmp.clone());
            let mut assembler = llvm::Assembler::new(llvm::find_llvm_mc(&c.dll), tmp, "case".into());
            flush_asm(&asm_ctx, &mut assembler, &mut sink, &mut pending, &c);
            catch_into(&mut sink, "stream", &bytes, ip, |ls| {
                stream::check(ctx.primary, &bytes, ip, ls)
            });
        }
        Family::Mips => {
            let mut ctx = check_mips::MipsCtx::new(c.reassemble)?;
            let pidx = ctx.pick_index(seed);
            let p = ctx.profiles[pidx].profile;
            catch_into(&mut sink, "case", &bytes, ip, |ls| {
                check_mips::check_case(&mut ctx, pidx, &bytes, ip, gname, seed, ls)
            });
            let tmp = c.out.join("tmp");
            std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
            llvm::set_tmp(tmp.clone());
            let mut assembler = llvm::Assembler::new(llvm::find_llvm_mc(&c.dll), tmp, "case".into());
            check_mips::flush_asm(&mut ctx, &mut assembler, &mut sink);
            catch_into(&mut sink, "stream", &bytes, ip, |ls| {
                stream::check(p, &bytes, ip, ls)
            });
        }
        Family::Power => {
            let mut ctx = check_power::PowerCtx::new(c.reassemble)?;
            let pidx = ctx.pick_index(seed);
            let p = ctx.profiles[pidx].profile;
            catch_into(&mut sink, "case", &bytes, ip, |ls| {
                check_power::check_case(&mut ctx, pidx, &bytes, ip, gname, seed, ls)
            });
            let tmp = c.out.join("tmp");
            std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
            llvm::set_tmp(tmp.clone());
            let mut assembler = llvm::Assembler::new(llvm::find_llvm_mc(&c.dll), tmp, "case".into());
            check_power::flush_asm(&mut ctx, &mut assembler, &mut sink);
            catch_into(&mut sink, "stream", &bytes, ip, |ls| {
                stream::check(p, &bytes, ip, ls)
            });
        }
        _ => unreachable!(),
    }
    println!(
        "family {} bytes {} ip {ip:#x} generator {gname}",
        c.run_family.name(),
        hex(&bytes)
    );
    for (k, v) in &sink.counts {
        println!("  {k} = {v}");
    }
    let ok = sink.findings.is_empty() && pending.is_empty();
    for f in sink
        .findings
        .iter()
        .chain(pending.iter().map(|r| &r.finding))
    {
        println!("FAIL {} [{}]\n{}", f.key, f.signature, f.detail);
    }
    Ok(ok)
}

fn replay_ext(
    family: Family,
    kind: &str,
    bytes: &[u8],
    ip: u64,
    seed: u64,
    key: &str,
) -> Result<bool, String> {
    let mut s = Sink::default();
    match family {
        Family::Wasm => {
            let ctx = check_wasm::WasmCtx::new()?;
            match kind {
                "stream" => catch_into(&mut s, "stream", bytes, ip, |ls| {
                    check_wasm::check_stream(&ctx, bytes, ip, seed, ls)
                }),
                "module" => catch_into(&mut s, "module", &[], 0, |ls| {
                    let mut rng = Rng::new(seed);
                    check_wasm::check_module(&ctx, &mut rng, ls);
                }),
                _ => catch_into(&mut s, "case", bytes, ip, |ls| {
                    check_wasm::check_case(&ctx, bytes, ip, seed, ls)
                }),
            }
        }
        Family::Evm => {
            let ctx = check_evm::EvmCtx::new()?;
            match kind {
                "stream" => catch_into(&mut s, "stream", bytes, ip, |ls| {
                    check_evm::check_stream(&ctx, bytes, ip, seed, ls)
                }),
                "eof" => catch_into(&mut s, "eof", &[], 0, |ls| {
                    let mut rng = Rng::new(seed);
                    check_evm::check_eof(&mut rng, ls);
                }),
                _ => catch_into(&mut s, "case", bytes, ip, |ls| {
                    check_evm::check_case(&ctx, bytes, ip, seed, ls)
                }),
            }
        }
        Family::Lua => {
            let ctx = check_lua::LuaCtx::new()?;
            match kind {
                "stream" => catch_into(&mut s, "stream", bytes, ip, |ls| {
                    check_lua::check_stream(&ctx, bytes, ip, seed, ls)
                }),
                "chunk" => catch_into(&mut s, "chunk", &[], 0, |ls| {
                    let mut rng = Rng::new(seed);
                    check_lua::check_chunks(&mut rng, ls);
                }),
                _ => catch_into(&mut s, "case", bytes, ip, |ls| {
                    check_lua::check_case(&ctx, bytes, ip, seed, ls)
                }),
            }
        }
        Family::CPython => {
            let ctx = check_cpython::CPythonCtx::new()?;
            match kind {
                "stream" => catch_into(&mut s, "stream", bytes, ip, |ls| {
                    check_cpython::check_stream(&ctx, bytes, ip, seed, ls)
                }),
                "pyc" => catch_into(&mut s, "pyc", &[], 0, |ls| {
                    let mut rng = Rng::new(seed);
                    check_cpython::check_pyc_and_stack(&mut rng, ls);
                }),
                _ => catch_into(&mut s, "case", bytes, ip, |ls| {
                    check_cpython::check_case(&ctx, bytes, ip, seed, ls)
                }),
            }
        }
        Family::Riscv32 | Family::Riscv64 => {
            let ctx = check_riscv::RiscvCtx::new(family == Family::Riscv64, false)?;
            match kind {
                "stream" => catch_into(&mut s, "stream", bytes, ip, |ls| {
                    stream::check(ctx.primary, bytes, ip, ls)
                }),
                _ => catch_into(&mut s, "case", bytes, ip, |ls| {
                    check_riscv::check_case(&ctx, bytes, ip, "replay", seed, ls)
                }),
            }
        }
        Family::Mips => {
            let mut ctx = check_mips::MipsCtx::new(false)?;
            let pidx = ctx.pick_index(seed);
            let p = ctx.profiles[pidx].profile;
            match kind {
                "stream" => catch_into(&mut s, "stream", bytes, ip, |ls| {
                    stream::check(p, bytes, ip, ls)
                }),
                _ => catch_into(&mut s, "case", bytes, ip, |ls| {
                    check_mips::check_case(&mut ctx, pidx, bytes, ip, "replay", seed, ls)
                }),
            }
        }
        Family::Power => {
            let mut ctx = check_power::PowerCtx::new(false)?;
            let pidx = ctx.pick_index(seed);
            let p = ctx.profiles[pidx].profile;
            match kind {
                "stream" => catch_into(&mut s, "stream", bytes, ip, |ls| {
                    stream::check(p, bytes, ip, ls)
                }),
                _ => catch_into(&mut s, "case", bytes, ip, |ls| {
                    check_power::check_case(&mut ctx, pidx, bytes, ip, "replay", seed, ls)
                }),
            }
        }
        _ => unreachable!(),
    }
    Ok(s.findings.iter().any(|f| f.key == key))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        eprint!("{USAGE}");
        std::process::exit(2);
    };
    if cmd == "mishegos" {
        match mishegos::main(&args[1..]) {
            Ok(true) => return,
            Ok(false) => std::process::exit(1),
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(2);
            }
        }
    }
    let config = match parse_args(&args[1..]) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let r = match cmd.as_str() {
        "run" => run(config),
        "case" => run_case(config),
        "replay" => replay(config),
        _ => Err(format!("unknown command {cmd}\n{USAGE}")),
    };
    match r {
        Ok(true) => {}
        Ok(false) => std::process::exit(1),
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    }
}
