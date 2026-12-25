//! Multi-ISA benchmark harness comparing Varcha (Arm A32/T32, MIPS, Power,
//! RISC-V) against pure-Rust reference disassemblers (`yaxpeax-arm`,
//! `yaxpeax-mips`, `yaxpeax-power`, `raki`, `riscv-decode`), Capstone 6, and
//! LLVM-C 21 on deterministic, cross-engine-filtered streams.
mod capstone;
mod dl;
mod llvm;
mod streams;

use crate::capstone::{Capstone, CapstoneLib};
use crate::dl::{default_capstone, default_llvm};
use crate::llvm::{LlvmDisasm, LlvmLib};
use crate::streams::{ArmRefMode, BASE_IP, IsaKind, PowerRefMode, RiscvRefMode, Stream, all_specs, load_stream};
use raki::Decode as _;
use std::cell::RefCell;
use std::fmt::Write as _;
use std::fs;
use std::hint::black_box;
use std::path::PathBuf;
use std::time::Instant;
use varcha_core::{State, Syntax};
use yaxpeax_arch::{Decoder as _, LengthedInstruction as _, U8Reader};
use yaxpeax_arch2::{Decoder as _, U8Reader as U8Reader2};

struct Cli {
    capstone: PathBuf,
    llvm: PathBuf,
    only: Option<Vec<String>>,
    rounds: usize,
    min_insns: usize,
    check: bool,
    out: Option<PathBuf>,
}

fn parse_cli() -> Result<Cli, String> {
    let mut cli = Cli {
        capstone: default_capstone().to_path_buf(),
        llvm: default_llvm().to_path_buf(),
        only: None,
        rounds: 11,
        min_insns: 100_000,
        check: false,
        out: None,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--capstone" => {
                cli.capstone = PathBuf::from(args.next().ok_or("--capstone needs a path")?);
            }
            "--llvm" => {
                cli.llvm = PathBuf::from(args.next().ok_or("--llvm needs a path")?);
            }
            "--only" => {
                let raw = args.next().ok_or("--only needs a comma-separated list")?;
                cli.only = Some(
                    raw.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect(),
                );
            }
            "--rounds" => {
                let raw = args.next().ok_or("--rounds needs a number")?;
                cli.rounds = raw.parse().map_err(|_| format!("bad --rounds: {raw}"))?;
                if cli.rounds == 0 {
                    return Err("--rounds must be >= 1".into());
                }
            }
            "--min-insns" => {
                let raw = args.next().ok_or("--min-insns needs a number")?;
                cli.min_insns = raw.parse().map_err(|_| format!("bad --min-insns: {raw}"))?;
                if cli.min_insns == 0 {
                    return Err("--min-insns must be >= 1".into());
                }
            }
            "--check" => {
                cli.check = true;
            }
            "--out" => {
                cli.out = Some(PathBuf::from(args.next().ok_or("--out needs a directory")?));
            }
            "--help" | "-h" => {
                println!(
                    "Usage: varcha-bench-isa [--capstone PATH] [--llvm PATH] [--only LIST] \
                     [--rounds N] [--min-insns N] [--check] [--out DIR]"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    if cli.check {
        cli.rounds = 1;
        cli.min_insns = cli.min_insns.min(8192);
    }
    Ok(cli)
}

#[derive(Clone, Copy)]
enum JobKind {
    VarchaCompact,
    VarchaCompactPrint,
    VarchaRecord,
    VarchaRecordPrint,
    YaxpeaxArmDecode,
    YaxpeaxArmPrint,
    YaxpeaxMipsDecode,
    YaxpeaxMipsPrint,
    YaxpeaxPowerDecode,
    YaxpeaxPowerPrint,
    RakiDecode,
    RakiPrint,
    RiscvDecode,
    CapstoneIter,
    CapstoneDetail,
    LlvmDisasm,
}

impl JobKind {
    fn label(self) -> &'static str {
        match self {
            JobKind::VarchaCompact => "varcha-compact",
            JobKind::VarchaCompactPrint => "varcha-compact+print",
            JobKind::VarchaRecord => "varcha-record",
            JobKind::VarchaRecordPrint => "varcha-record+print",
            JobKind::YaxpeaxArmDecode => "yaxpeax-arm-decode",
            JobKind::YaxpeaxArmPrint => "yaxpeax-arm-decode+print",
            JobKind::YaxpeaxMipsDecode => "yaxpeax-mips-decode",
            JobKind::YaxpeaxMipsPrint => "yaxpeax-mips-decode+print",
            JobKind::YaxpeaxPowerDecode => "yaxpeax-power-decode",
            JobKind::YaxpeaxPowerPrint => "yaxpeax-power-decode+print",
            JobKind::RakiDecode => "raki-decode",
            JobKind::RakiPrint => "raki-decode+print",
            JobKind::RiscvDecode => "riscv-decode",
            JobKind::CapstoneIter => "capstone6-iter",
            JobKind::CapstoneDetail => "capstone6-detail",
            JobKind::LlvmDisasm => "llvm21-disasm",
        }
    }

    fn category(self) -> &'static str {
        match self {
            JobKind::VarchaCompact
            | JobKind::VarchaRecord
            | JobKind::YaxpeaxArmDecode
            | JobKind::YaxpeaxMipsDecode
            | JobKind::YaxpeaxPowerDecode
            | JobKind::RakiDecode
            | JobKind::RiscvDecode => "decode",
            JobKind::CapstoneDetail => "decode+detail+fmt",
            JobKind::VarchaCompactPrint
            | JobKind::VarchaRecordPrint
            | JobKind::YaxpeaxArmPrint
            | JobKind::YaxpeaxMipsPrint
            | JobKind::YaxpeaxPowerPrint
            | JobKind::RakiPrint
            | JobKind::CapstoneIter
            | JobKind::LlvmDisasm => "decode+fmt",
        }
    }
}

fn jobs_for_stream(s: &Stream) -> Vec<JobKind> {
    let mut jobs = vec![
        JobKind::VarchaCompact,
        JobKind::VarchaRecord,
        JobKind::VarchaCompactPrint,
        JobKind::VarchaRecordPrint,
    ];
    if s.spec.arm_ref.is_some() {
        jobs.push(JobKind::YaxpeaxArmDecode);
        jobs.push(JobKind::YaxpeaxArmPrint);
    }
    if s.spec.mips_yaxpeax {
        jobs.push(JobKind::YaxpeaxMipsDecode);
        jobs.push(JobKind::YaxpeaxMipsPrint);
    }
    if s.spec.power_ref != PowerRefMode::None {
        jobs.push(JobKind::YaxpeaxPowerDecode);
        jobs.push(JobKind::YaxpeaxPowerPrint);
    }
    if s.spec.rv_raki_isa.is_some() {
        jobs.push(JobKind::RakiDecode);
        jobs.push(JobKind::RakiPrint);
    }
    if s.spec.rv_ref == Some(RiscvRefMode::Word32) {
        jobs.push(JobKind::RiscvDecode);
    }
    jobs.push(JobKind::CapstoneIter);
    jobs.push(JobKind::CapstoneDetail);
    if s.spec.use_llvm {
        jobs.push(JobKind::LlvmDisasm);
    }
    jobs
}

struct StreamCtx {
    cs_iter: RefCell<Capstone>,
    cs_detail: RefCell<Capstone>,
    llvm: Option<LlvmDisasm>,
}

impl StreamCtx {
    fn open(s: &Stream, cs_lib: &CapstoneLib, llvm_lib: &LlvmLib) -> Result<Self, String> {
        Ok(Self {
            cs_iter: RefCell::new(cs_lib.open(s.spec.cs_arch, s.spec.cs_mode, false)?),
            cs_detail: RefCell::new(cs_lib.open(s.spec.cs_arch, s.spec.cs_mode, true)?),
            llvm: if s.spec.use_llvm {
                Some(llvm_lib.open(s.spec.llvm_triple, s.spec.llvm_cpu, s.spec.llvm_features)?)
            } else {
                None
            },
        })
    }
}

fn arm_yaxpeax_decoder(mode: ArmRefMode) -> yaxpeax_arm::armv7::InstDecoder {
    match mode {
        ArmRefMode::A32 => yaxpeax_arm::armv7::InstDecoder::armv7(),
        ArmRefMode::Thumb => yaxpeax_arm::armv7::InstDecoder::armv7_thumb(),
    }
}

fn power_yaxpeax_decoder(mode: PowerRefMode) -> yaxpeax_power::InstDecoder {
    match mode {
        PowerRefMode::Ppc64Le => {
            yaxpeax_power::InstDecoder::for_cpu(yaxpeax_power::IsaVersion::V2_07).with_be(false)
        }
        PowerRefMode::Ppc64BeV30 => {
            yaxpeax_power::InstDecoder::for_cpu(yaxpeax_power::IsaVersion::V3_0).with_be(true)
        }
        PowerRefMode::None => unreachable!(),
    }
}

#[inline]
fn fold_text(sum: u64, text: &str, len: usize) -> u64 {
    let b = text.as_bytes();
    let first = b.first().copied().unwrap_or(0) as u64;
    let last = b.last().copied().unwrap_or(0) as u64;
    sum.wrapping_add((len as u64) ^ first ^ (last << 8) ^ (b.len() as u64).rotate_left(16))
}

fn preflight(s: &Stream, cx: &StreamCtx) -> Result<(), String> {
    let b = &s.bytes;
    let mut offsets = Vec::with_capacity(s.insns);
    let mut lengths = Vec::with_capacity(s.insns);
    let mut text = String::with_capacity(128);
    let mut view_text = String::with_capacity(128);
    let mut llvm_buf = [0u8; 256];

    // 1. Varcha compact + record + format_inst
    let mut at = 0usize;
    let mut state = State::default();
    match s.spec.isa {
        IsaKind::Arm => {
            let d = varcha_arm::CompactDecoder::new(s.spec.profile).map_err(|e| format!("{e:?}"))?;
            while at < b.len() {
                let ip = BASE_IP + at as u64;
                let (v, next) = d
                    .read(&b[at..], ip, state, true)
                    .map_err(|e| format!("{} varcha compact @{at:#x}: {e:?}", s.spec.name))?;
                let inst = d
                    .decode_inst(&b[at..], ip, true)
                    .map_err(|e| format!("{} varcha record @{at:#x}: {e:?}", s.spec.name))?;
                if v.len() != inst.len() || v.code() != inst.code() {
                    return Err(format!("{} varcha compact!=record @{at:#x}", s.spec.name));
                }
                text.clear();
                varcha_arm::format_inst(&inst, s.spec.profile, &mut text)
                    .map_err(|_| format!("{} varcha format @{at:#x}", s.spec.name))?;
                if text.is_empty() {
                    return Err(format!("{} varcha empty format @{at:#x}", s.spec.name));
                }
                view_text.clear();
                v.format(Syntax::Default, &mut view_text)
                    .map_err(|_| format!("{} varcha view format @{at:#x}", s.spec.name))?;
                if view_text != text {
                    return Err(format!(
                        "{} varcha view!=record format @{at:#x}: {view_text:?} vs {text:?}",
                        s.spec.name
                    ));
                }
                offsets.push(at);
                lengths.push(v.len());
                at += v.len();
                state = next;
            }
        }
        IsaKind::Mips => {
            let d =
                varcha_mips::CompactDecoder::new(s.spec.profile).map_err(|e| format!("{e:?}"))?;
            while at < b.len() {
                let ip = BASE_IP + at as u64;
                let (v, next_c) = d
                    .read(&b[at..], ip, state, true)
                    .map_err(|e| format!("{} varcha compact @{at:#x}: {e:?}", s.spec.name))?;
                let (inst, next_r) = d
                    .decode_inst_state(&b[at..], ip, state, true)
                    .map_err(|e| format!("{} varcha record @{at:#x}: {e:?}", s.spec.name))?;
                if v.len() != inst.len() || v.code() != inst.code() || next_c != next_r {
                    return Err(format!("{} varcha compact!=record @{at:#x}", s.spec.name));
                }
                text.clear();
                varcha_mips::format_inst(&inst, Syntax::Default, &mut text)
                    .map_err(|_| format!("{} varcha format @{at:#x}", s.spec.name))?;
                if text.is_empty() {
                    return Err(format!("{} varcha empty format @{at:#x}", s.spec.name));
                }
                view_text.clear();
                v.format(Syntax::Default, &mut view_text)
                    .map_err(|_| format!("{} varcha view format @{at:#x}", s.spec.name))?;
                if view_text != text {
                    return Err(format!(
                        "{} varcha view!=record format @{at:#x}: {view_text:?} vs {text:?}",
                        s.spec.name
                    ));
                }
                offsets.push(at);
                lengths.push(v.len());
                at += v.len();
                state = next_c;
            }
        }
        IsaKind::Power => {
            let d =
                varcha_power::CompactDecoder::new(s.spec.profile).map_err(|e| format!("{e:?}"))?;
            while at < b.len() {
                let ip = BASE_IP + at as u64;
                let (v, next) = d
                    .read(&b[at..], ip, state, true)
                    .map_err(|e| format!("{} varcha compact @{at:#x}: {e:?}", s.spec.name))?;
                let inst = d
                    .decode_inst(&b[at..], ip, true)
                    .map_err(|e| format!("{} varcha record @{at:#x}: {e:?}", s.spec.name))?;
                if v.len() != inst.len() {
                    return Err(format!("{} varcha compact!=record @{at:#x}", s.spec.name));
                }
                text.clear();
                varcha_power::format_inst(&inst, Syntax::Default, &mut text)
                    .map_err(|_| format!("{} varcha format @{at:#x}", s.spec.name))?;
                if text.is_empty() {
                    return Err(format!("{} varcha empty format @{at:#x}", s.spec.name));
                }
                view_text.clear();
                v.format(Syntax::Default, &mut view_text)
                    .map_err(|_| format!("{} varcha view format @{at:#x}", s.spec.name))?;
                if view_text != text {
                    return Err(format!(
                        "{} varcha view!=record format @{at:#x}: {view_text:?} vs {text:?}",
                        s.spec.name
                    ));
                }
                offsets.push(at);
                lengths.push(v.len());
                at += v.len();
                state = next;
            }
        }
        IsaKind::Riscv => {
            let d =
                varcha_riscv::CompactDecoder::new(s.spec.profile).map_err(|e| format!("{e:?}"))?;
            while at < b.len() {
                let ip = BASE_IP + at as u64;
                let (v, next) = d
                    .read(&b[at..], ip, state, true)
                    .map_err(|e| format!("{} varcha compact @{at:#x}: {e:?}", s.spec.name))?;
                let inst = d
                    .decode_inst(&b[at..], ip, true)
                    .map_err(|e| format!("{} varcha record @{at:#x}: {e:?}", s.spec.name))?;
                if v.len() != inst.len() || v.word() != inst.word() {
                    return Err(format!("{} varcha compact!=record @{at:#x}", s.spec.name));
                }
                text.clear();
                varcha_riscv::format_inst(&inst, &mut text)
                    .map_err(|_| format!("{} varcha format @{at:#x}", s.spec.name))?;
                if text.is_empty() {
                    return Err(format!("{} varcha empty format @{at:#x}", s.spec.name));
                }
                view_text.clear();
                v.format(Syntax::Default, &mut view_text)
                    .map_err(|_| format!("{} varcha view format @{at:#x}", s.spec.name))?;
                if view_text != text {
                    return Err(format!(
                        "{} varcha view!=record format @{at:#x}: {view_text:?} vs {text:?}",
                        s.spec.name
                    ));
                }
                offsets.push(at);
                lengths.push(v.len());
                at += v.len();
                state = next;
            }
        }
    }
    if at != b.len() || offsets.len() != s.insns {
        return Err(format!(
            "{} varcha consumed {at}/{} bytes, {}/{} insns",
            s.spec.name,
            b.len(),
            offsets.len(),
            s.insns
        ));
    }

    // 2. Capstone 6 (iter & detail)
    {
        let mut cs_i = cx.cs_iter.borrow_mut();
        let mut cs_d = cx.cs_detail.borrow_mut();
        for (&off, &want) in offsets.iter().zip(lengths.iter()) {
            let ip = BASE_IP + off as u64;
            let (n_i, ill_i) = cs_i.next_checked(&b[off..], ip);
            let (n_d, ill_d) = cs_d.next_checked(&b[off..], ip);
            if n_i != want || n_d != want || ill_i || ill_d {
                return Err(format!(
                    "{} capstone mismatch @{off:#x}: want={want} iter={n_i} detail={n_d} illegal=({ill_i},{ill_d})",
                    s.spec.name,
                ));
            }
        }
    }

    // 3. LLVM-C 21
    if let Some(ref llvm) = cx.llvm {
        for (&off, &want) in offsets.iter().zip(lengths.iter()) {
            let ip = BASE_IP + off as u64;
            let n = llvm.disassemble(&b[off..], ip, &mut llvm_buf);
            if n != want {
                return Err(format!(
                    "{} llvm mismatch @{off:#x}: want={want} got={n}",
                    s.spec.name
                ));
            }
        }
    }

    // 4. Pure-Rust reference engines
    if let Some(mode) = s.spec.arm_ref {
        let dec = arm_yaxpeax_decoder(mode);
        let mut inst = yaxpeax_arm::armv7::Instruction::default();
        for (&off, &want) in offsets.iter().zip(lengths.iter()) {
            let mut r = U8Reader::new(&b[off..]);
            dec.decode_into(&mut inst, &mut r)
                .map_err(|e| format!("{} yaxpeax-arm @{off:#x}: {e:?}", s.spec.name))?;
            let got = inst.len().to_const() as usize;
            if got != want {
                return Err(format!(
                    "{} yaxpeax-arm len @{off:#x}: want={want} got={got}",
                    s.spec.name
                ));
            }
        }
    }
    if s.spec.mips_yaxpeax {
        let dec = yaxpeax_mips::MipsDecoder::default();
        let mut inst = yaxpeax_mips::Instruction::default();
        for (&off, &want) in offsets.iter().zip(lengths.iter()) {
            let mut r = U8Reader2::new(&b[off..]);
            dec.decode_into(&mut inst, &mut r)
                .map_err(|e| format!("{} yaxpeax-mips @{off:#x}: {e:?}", s.spec.name))?;
            if want != 4 {
                return Err(format!(
                    "{} yaxpeax-mips len @{off:#x}: want={want}",
                    s.spec.name
                ));
            }
        }
    }
    if s.spec.power_ref != PowerRefMode::None {
        let dec = power_yaxpeax_decoder(s.spec.power_ref);
        let mut inst = yaxpeax_power::Instruction::default();
        for (&off, &want) in offsets.iter().zip(lengths.iter()) {
            let mut r = U8Reader::new(&b[off..]);
            dec.decode_into(&mut inst, &mut r)
                .map_err(|e| format!("{} yaxpeax-power @{off:#x}: {e:?}", s.spec.name))?;
            let got = inst.len().to_const() as usize;
            if got != want {
                return Err(format!(
                    "{} yaxpeax-power len @{off:#x}: want={want} got={got}",
                    s.spec.name
                ));
            }
        }
    }
    if let Some(isa) = s.spec.rv_raki_isa {
        for (&off, &want) in offsets.iter().zip(lengths.iter()) {
            let lo = u16::from_le_bytes([b[off], b[off + 1]]);
            let got = if lo & 3 != 3 {
                lo.decode(isa)
                    .map_err(|e| format!("{} raki16 @{off:#x}: {e:?}", s.spec.name))?;
                2
            } else {
                u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
                    .decode(isa)
                    .map_err(|e| format!("{} raki32 @{off:#x}: {e:?}", s.spec.name))?;
                4
            };
            if got != want {
                return Err(format!(
                    "{} raki len @{off:#x}: want={want} got={got}",
                    s.spec.name
                ));
            }
        }
    }
    if s.spec.rv_ref == Some(RiscvRefMode::Word32) {
        for (&off, &want) in offsets.iter().zip(lengths.iter()) {
            if want != 4 {
                return Err(format!(
                    "{} riscv-decode non-4B @{off:#x}: {want}",
                    s.spec.name
                ));
            }
            let w = u32::from_le_bytes(b[off..off + 4].try_into().unwrap());
            riscv_decode::decode(w)
                .map_err(|e| format!("{} riscv-decode @{off:#x}: {e:?}", s.spec.name))?;
        }
    }
    Ok(())
}

fn run_job(
    job: JobKind,
    s: &Stream,
    cx: &StreamCtx,
    passes: usize,
    text: &mut String,
    llvm_buf: &mut [u8],
) -> u64 {
    let b = &s.bytes[..];
    let mut sum = 0u64;
    match job {
        JobKind::VarchaCompact => match s.spec.isa {
            IsaKind::Arm => {
                let d = varcha_arm::CompactDecoder::new(s.spec.profile).unwrap();
                for _ in 0..passes {
                    let (mut at, mut state) = (0usize, State::default());
                    while at < b.len() {
                        let (v, next) = d
                            .read(&b[at..], BASE_IP + at as u64, state, true)
                            .unwrap();
                        at += v.len();
                        state = next;
                        sum = sum.wrapping_add(at as u64 ^ u64::from(v.code()));
                        black_box(&v);
                    }
                }
            }
            IsaKind::Mips => {
                let d = varcha_mips::CompactDecoder::new(s.spec.profile).unwrap();
                for _ in 0..passes {
                    let (mut at, mut state) = (0usize, State::default());
                    while at < b.len() {
                        let (v, next) = d
                            .read(&b[at..], BASE_IP + at as u64, state, true)
                            .unwrap();
                        at += v.len();
                        state = next;
                        sum = sum.wrapping_add(at as u64 ^ u64::from(v.code()));
                        black_box(&v);
                    }
                }
            }
            IsaKind::Power => {
                let d = varcha_power::CompactDecoder::new(s.spec.profile).unwrap();
                for _ in 0..passes {
                    let (mut at, mut state) = (0usize, State::default());
                    while at < b.len() {
                        let (v, next) = d
                            .read(&b[at..], BASE_IP + at as u64, state, true)
                            .unwrap();
                        at += v.len();
                        state = next;
                        // Use O(1) metadata fields; `CompactInstruction::code()` re-decodes on Power.
                        sum = sum.wrapping_add(
                            at as u64 ^ (v.flow() as u64) ^ ((v.is_available() as u64) << 8),
                        );
                        black_box(&v);
                    }
                }
            }
            IsaKind::Riscv => {
                let d = varcha_riscv::CompactDecoder::new(s.spec.profile).unwrap();
                for _ in 0..passes {
                    let (mut at, mut state) = (0usize, State::default());
                    while at < b.len() {
                        let (v, next) = d
                            .read(&b[at..], BASE_IP + at as u64, state, true)
                            .unwrap();
                        at += v.len();
                        state = next;
                        // Use O(1) metadata fields; `CompactInstruction::code()` re-decodes on RISC-V.
                        sum = sum.wrapping_add(at as u64 ^ u64::from(v.word()));
                        black_box(&v);
                    }
                }
            }
        },
        JobKind::VarchaCompactPrint => match s.spec.isa {
            IsaKind::Arm => {
                let d = varcha_arm::CompactDecoder::new(s.spec.profile).unwrap();
                for _ in 0..passes {
                    let (mut at, mut state) = (0usize, State::default());
                    while at < b.len() {
                        let (v, next) = d
                            .read(&b[at..], BASE_IP + at as u64, state, true)
                            .unwrap();
                        text.clear();
                        v.format(Syntax::Default, text).unwrap();
                        let len = v.len();
                        at += len;
                        state = next;
                        sum = fold_text(sum, text, len);
                    }
                }
            }
            IsaKind::Mips => {
                let d = varcha_mips::CompactDecoder::new(s.spec.profile).unwrap();
                for _ in 0..passes {
                    let (mut at, mut state) = (0usize, State::default());
                    while at < b.len() {
                        let (v, next) = d
                            .read(&b[at..], BASE_IP + at as u64, state, true)
                            .unwrap();
                        text.clear();
                        v.format(Syntax::Default, text).unwrap();
                        let len = v.len();
                        at += len;
                        state = next;
                        sum = fold_text(sum, text, len);
                    }
                }
            }
            IsaKind::Power => {
                let d = varcha_power::CompactDecoder::new(s.spec.profile).unwrap();
                for _ in 0..passes {
                    let (mut at, mut state) = (0usize, State::default());
                    while at < b.len() {
                        let (v, next) = d
                            .read(&b[at..], BASE_IP + at as u64, state, true)
                            .unwrap();
                        text.clear();
                        v.format(Syntax::Default, text).unwrap();
                        let len = v.len();
                        at += len;
                        state = next;
                        sum = fold_text(sum, text, len);
                    }
                }
            }
            IsaKind::Riscv => {
                let d = varcha_riscv::CompactDecoder::new(s.spec.profile).unwrap();
                for _ in 0..passes {
                    let (mut at, mut state) = (0usize, State::default());
                    while at < b.len() {
                        let (v, next) = d
                            .read(&b[at..], BASE_IP + at as u64, state, true)
                            .unwrap();
                        text.clear();
                        v.format(Syntax::Default, text).unwrap();
                        let len = v.len();
                        at += len;
                        state = next;
                        sum = fold_text(sum, text, len);
                    }
                }
            }
        },
        JobKind::VarchaRecord => match s.spec.isa {
            IsaKind::Arm => {
                let d = varcha_arm::CompactDecoder::new(s.spec.profile).unwrap();
                for _ in 0..passes {
                    let mut at = 0usize;
                    while at < b.len() {
                        let i = d.decode_inst(&b[at..], BASE_IP + at as u64, true).unwrap();
                        at += i.len();
                        sum = sum.wrapping_add(at as u64 ^ u64::from(i.code()));
                        black_box(&i);
                    }
                }
            }
            IsaKind::Mips => {
                let d = varcha_mips::CompactDecoder::new(s.spec.profile).unwrap();
                for _ in 0..passes {
                    let (mut at, mut state) = (0usize, State::default());
                    while at < b.len() {
                        let (i, next) = d
                            .decode_inst_state(&b[at..], BASE_IP + at as u64, state, true)
                            .unwrap();
                        at += i.len();
                        state = next;
                        sum = sum.wrapping_add(at as u64 ^ u64::from(i.code()));
                        black_box(&i);
                    }
                }
            }
            IsaKind::Power => {
                let d = varcha_power::CompactDecoder::new(s.spec.profile).unwrap();
                for _ in 0..passes {
                    let mut at = 0usize;
                    while at < b.len() {
                        let i = d.decode_inst(&b[at..], BASE_IP + at as u64, true).unwrap();
                        at += i.len();
                        sum = sum.wrapping_add(at as u64 ^ u64::from(i.code()));
                        black_box(&i);
                    }
                }
            }
            IsaKind::Riscv => {
                let d = varcha_riscv::CompactDecoder::new(s.spec.profile).unwrap();
                for _ in 0..passes {
                    let mut at = 0usize;
                    while at < b.len() {
                        let i = d.decode_inst(&b[at..], BASE_IP + at as u64, true).unwrap();
                        at += i.len();
                        sum = sum.wrapping_add(at as u64 ^ u64::from(i.code()));
                        black_box(&i);
                    }
                }
            }
        },
        JobKind::VarchaRecordPrint => match s.spec.isa {
            IsaKind::Arm => {
                let d = varcha_arm::CompactDecoder::new(s.spec.profile).unwrap();
                for _ in 0..passes {
                    let mut at = 0usize;
                    while at < b.len() {
                        let i = d.decode_inst(&b[at..], BASE_IP + at as u64, true).unwrap();
                        text.clear();
                        varcha_arm::format_inst(&i, s.spec.profile, text).unwrap();
                        let len = i.len();
                        at += len;
                        sum = fold_text(sum, text, len);
                    }
                }
            }
            IsaKind::Mips => {
                let d = varcha_mips::CompactDecoder::new(s.spec.profile).unwrap();
                for _ in 0..passes {
                    let (mut at, mut state) = (0usize, State::default());
                    while at < b.len() {
                        let (i, next) = d
                            .decode_inst_state(&b[at..], BASE_IP + at as u64, state, true)
                            .unwrap();
                        text.clear();
                        varcha_mips::format_inst(&i, Syntax::Default, text).unwrap();
                        let len = i.len();
                        at += len;
                        state = next;
                        sum = fold_text(sum, text, len);
                    }
                }
            }
            IsaKind::Power => {
                let d = varcha_power::CompactDecoder::new(s.spec.profile).unwrap();
                for _ in 0..passes {
                    let mut at = 0usize;
                    while at < b.len() {
                        let i = d.decode_inst(&b[at..], BASE_IP + at as u64, true).unwrap();
                        text.clear();
                        varcha_power::format_inst(&i, Syntax::Default, text).unwrap();
                        let len = i.len();
                        at += len;
                        sum = fold_text(sum, text, len);
                    }
                }
            }
            IsaKind::Riscv => {
                let d = varcha_riscv::CompactDecoder::new(s.spec.profile).unwrap();
                for _ in 0..passes {
                    let mut at = 0usize;
                    while at < b.len() {
                        let i = d.decode_inst(&b[at..], BASE_IP + at as u64, true).unwrap();
                        text.clear();
                        varcha_riscv::format_inst(&i, text).unwrap();
                        let len = i.len();
                        at += len;
                        sum = fold_text(sum, text, len);
                    }
                }
            }
        },
        JobKind::YaxpeaxArmDecode => {
            let dec = arm_yaxpeax_decoder(s.spec.arm_ref.unwrap());
            let mut inst = yaxpeax_arm::armv7::Instruction::default();
            for _ in 0..passes {
                let mut at = 0usize;
                while at < b.len() {
                    let mut r = U8Reader::new(&b[at..]);
                    dec.decode_into(&mut inst, &mut r).unwrap();
                    let len = inst.len().to_const() as usize;
                    at += len;
                    sum = sum.wrapping_add(at as u64 ^ (len as u64));
                    black_box(&inst);
                }
            }
        }
        JobKind::YaxpeaxArmPrint => {
            let dec = arm_yaxpeax_decoder(s.spec.arm_ref.unwrap());
            let mut inst = yaxpeax_arm::armv7::Instruction::default();
            for _ in 0..passes {
                let mut at = 0usize;
                while at < b.len() {
                    let mut r = U8Reader::new(&b[at..]);
                    dec.decode_into(&mut inst, &mut r).unwrap();
                    let len = inst.len().to_const() as usize;
                    text.clear();
                    write!(text, "{inst}").unwrap();
                    at += len;
                    sum = fold_text(sum, text, len);
                }
            }
        }
        JobKind::YaxpeaxMipsDecode => {
            let dec = yaxpeax_mips::MipsDecoder::default();
            let mut inst = yaxpeax_mips::Instruction::default();
            for _ in 0..passes {
                let mut at = 0usize;
                while at < b.len() {
                    let mut r = U8Reader2::new(&b[at..]);
                    dec.decode_into(&mut inst, &mut r).unwrap();
                    at += 4;
                    sum = sum.wrapping_add(at as u64);
                    black_box(&inst);
                }
            }
        }
        JobKind::YaxpeaxMipsPrint => {
            let dec = yaxpeax_mips::MipsDecoder::default();
            let mut inst = yaxpeax_mips::Instruction::default();
            for _ in 0..passes {
                let mut at = 0usize;
                while at < b.len() {
                    let mut r = U8Reader2::new(&b[at..]);
                    dec.decode_into(&mut inst, &mut r).unwrap();
                    text.clear();
                    write!(text, "{inst}").unwrap();
                    at += 4;
                    sum = fold_text(sum, text, 4);
                }
            }
        }
        JobKind::YaxpeaxPowerDecode => {
            let dec = power_yaxpeax_decoder(s.spec.power_ref);
            let mut inst = yaxpeax_power::Instruction::default();
            for _ in 0..passes {
                let mut at = 0usize;
                while at < b.len() {
                    let mut r = U8Reader::new(&b[at..]);
                    dec.decode_into(&mut inst, &mut r).unwrap();
                    let len = inst.len().to_const() as usize;
                    at += len;
                    sum = sum.wrapping_add(at as u64 ^ (inst.opcode() as u64));
                    black_box(&inst);
                }
            }
        }
        JobKind::YaxpeaxPowerPrint => {
            let dec = power_yaxpeax_decoder(s.spec.power_ref);
            let mut inst = yaxpeax_power::Instruction::default();
            for _ in 0..passes {
                let mut at = 0usize;
                while at < b.len() {
                    let mut r = U8Reader::new(&b[at..]);
                    dec.decode_into(&mut inst, &mut r).unwrap();
                    let len = inst.len().to_const() as usize;
                    text.clear();
                    write!(text, "{inst}").unwrap();
                    at += len;
                    sum = fold_text(sum, text, len);
                }
            }
        }
        JobKind::RakiDecode => {
            let isa = s.spec.rv_raki_isa.unwrap();
            for _ in 0..passes {
                let mut at = 0usize;
                while at < b.len() {
                    let lo = u16::from_le_bytes([b[at], b[at + 1]]);
                    let (inst, len) = if lo & 3 != 3 {
                        (lo.decode(isa).unwrap(), 2)
                    } else {
                        let w = u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
                        (w.decode(isa).unwrap(), 4)
                    };
                    at += len;
                    sum = sum.wrapping_add(at as u64 ^ (len as u64));
                    black_box(&inst);
                }
            }
        }
        JobKind::RakiPrint => {
            let isa = s.spec.rv_raki_isa.unwrap();
            for _ in 0..passes {
                let mut at = 0usize;
                while at < b.len() {
                    let lo = u16::from_le_bytes([b[at], b[at + 1]]);
                    let (inst, len) = if lo & 3 != 3 {
                        (lo.decode(isa).unwrap(), 2)
                    } else {
                        let w = u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
                        (w.decode(isa).unwrap(), 4)
                    };
                    text.clear();
                    write!(text, "{inst}").unwrap();
                    at += len;
                    sum = fold_text(sum, text, len);
                }
            }
        }
        JobKind::RiscvDecode => {
            for _ in 0..passes {
                let mut at = 0usize;
                while at < b.len() {
                    let w = u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
                    let inst = riscv_decode::decode(w).unwrap();
                    at += 4;
                    sum = sum.wrapping_add(at as u64);
                    black_box(&inst);
                }
            }
        }
        JobKind::CapstoneIter => {
            let mut cs = cx.cs_iter.borrow_mut();
            for _ in 0..passes {
                let mut at = 0usize;
                while at < b.len() {
                    let len = cs.next(&b[at..], BASE_IP + at as u64);
                    debug_assert!(len > 0);
                    let (id, m0, o0) = cs.key();
                    at += len;
                    sum = sum.wrapping_add((len as u64) ^ u64::from(id) ^ (m0 as u64) ^ ((o0 as u64) << 8));
                }
            }
        }
        JobKind::CapstoneDetail => {
            let mut cs = cx.cs_detail.borrow_mut();
            for _ in 0..passes {
                let mut at = 0usize;
                while at < b.len() {
                    let len = cs.next(&b[at..], BASE_IP + at as u64);
                    debug_assert!(len > 0);
                    let (id, m0, o0) = cs.key();
                    at += len;
                    sum = sum.wrapping_add((len as u64) ^ u64::from(id) ^ (m0 as u64) ^ ((o0 as u64) << 8));
                }
            }
        }
        JobKind::LlvmDisasm => {
            let llvm = cx.llvm.as_ref().unwrap();
            for _ in 0..passes {
                let mut at = 0usize;
                while at < b.len() {
                    let len = llvm.disassemble(&b[at..], BASE_IP + at as u64, llvm_buf);
                    debug_assert!(len > 0);
                    let (f, l) = LlvmDisasm::first_and_last(llvm_buf);
                    at += len;
                    sum = sum.wrapping_add((len as u64) ^ (f as u64) ^ ((l as u64) << 8));
                }
            }
        }
    }
    black_box(sum)
}

fn rustc_version() -> &'static str {
    env!("VARCHA_BENCH_RUSTC")
}

fn median(vals: &mut [f64]) -> f64 {
    vals.sort_by(|a, b| a.total_cmp(b));
    let n = vals.len();
    if n % 2 == 1 {
        vals[n / 2]
    } else {
        0.5 * (vals[n / 2 - 1] + vals[n / 2])
    }
}

fn run() -> Result<(), String> {
    let cli = parse_cli()?;
    let cs_lib = CapstoneLib::load(&cli.capstone)?;
    let llvm_lib = LlvmLib::load(&cli.llvm)?;
    let rustc = rustc_version();

    println!("rustc: {rustc}");
    println!("capstone: {} ({})", cs_lib.version(), cli.capstone.display());
    println!("llvm: {} ({})", llvm_lib.version(), cli.llvm.display());
    println!(
        "mode: {}, rounds={}, min_insns={}",
        if cli.check { "check" } else { "bench" },
        cli.rounds,
        cli.min_insns
    );
    println!();

    let specs: Vec<_> = all_specs()
        .into_iter()
        .filter(|spec| {
            cli.only
                .as_ref()
                .is_none_or(|list| list.iter().any(|item| item == spec.name))
        })
        .collect();
    if specs.is_empty() {
        return Err("no streams matched --only filter".into());
    }

    let mut samples_csv = String::from(
        "stream,engine,category,round,pos,insns,bytes,ns,ns_per_inst,mib_per_s,checksum\n",
    );
    let mut medians_csv = String::from(
        "stream,engine,category,rounds,insns_per_pass,bytes_per_pass,passes,median_ns_per_inst,median_mib_per_s,min_ns_per_inst,max_ns_per_inst\n",
    );

    println!("| stream | engine | category | median ns/inst | median MiB/s | min..max ns/inst |");
    println!("|---|---|---|---:|---:|---:|");

    let mut text = String::with_capacity(128);
    let mut llvm_buf = [0u8; 256];

    for spec in specs {
        let stream = load_stream(spec, &cs_lib, &llvm_lib)?;
        let cx = StreamCtx::open(&stream, &cs_lib, &llvm_lib)?;
        preflight(&stream, &cx)?;

        let passes = cli.min_insns.div_ceil(stream.insns).max(1);
        let total_insns = stream.insns * passes;
        let total_bytes = stream.bytes.len() * passes;

        eprint!(
            "preflight OK {}: {} B, {} insns/pass x {} passes = {} insns (pool {}/{}, dropped:",
            stream.spec.name,
            stream.bytes.len(),
            stream.insns,
            passes,
            total_insns,
            stream.pool_kept,
            stream.pool_total,
        );
        for (name, count) in &stream.dropped {
            eprint!(" {name}={count}");
        }
        eprintln!(") -- {}", stream.spec.note);

        let jobs = jobs_for_stream(&stream);
        let k = jobs.len();

        // 1 untimed warm-up rotation.
        for &job in &jobs {
            let _ = run_job(job, &stream, &cx, 1, &mut text, &mut llvm_buf);
        }

        let mut ns_samples: Vec<Vec<f64>> = vec![Vec::with_capacity(cli.rounds); k];
        let mut mib_samples: Vec<Vec<f64>> = vec![Vec::with_capacity(cli.rounds); k];

        for round in 0..cli.rounds {
            for pos in 0..k {
                let job_idx = (round + pos) % k;
                let job = jobs[job_idx];
                let t0 = Instant::now();
                let checksum = run_job(job, &stream, &cx, passes, &mut text, &mut llvm_buf);
                let ns = t0.elapsed().as_nanos() as f64;
                let ns_per_inst = ns / total_insns as f64;
                let secs = ns * 1e-9;
                let mib_per_s = if secs > 0.0 {
                    (total_bytes as f64 / (1024.0 * 1024.0)) / secs
                } else {
                    0.0
                };
                ns_samples[job_idx].push(ns_per_inst);
                mib_samples[job_idx].push(mib_per_s);
                writeln!(
                    samples_csv,
                    "{},{},{},{},{},{},{},{:.0},{:.4},{:.2},{checksum:#x}",
                    stream.spec.name,
                    job.label(),
                    job.category(),
                    round,
                    pos,
                    total_insns,
                    total_bytes,
                    ns,
                    ns_per_inst,
                    mib_per_s
                )
                .unwrap();
            }
        }

        for (i, &job) in jobs.iter().enumerate() {
            let mut nsv = ns_samples[i].clone();
            let mut mibv = mib_samples[i].clone();
            let med_ns = median(&mut nsv);
            let med_mib = median(&mut mibv);
            let min_ns = nsv[0];
            let max_ns = nsv[nsv.len() - 1];
            println!(
                "| {} | {} | {} | {:.2} | {:.1} | {:.2}..{:.2} |",
                stream.spec.name,
                job.label(),
                job.category(),
                med_ns,
                med_mib,
                min_ns,
                max_ns
            );
            writeln!(
                medians_csv,
                "{},{},{},{},{},{},{},{:.4},{:.2},{:.4},{:.4}",
                stream.spec.name,
                job.label(),
                job.category(),
                cli.rounds,
                stream.insns,
                stream.bytes.len(),
                passes,
                med_ns,
                med_mib,
                min_ns,
                max_ns
            )
            .unwrap();
        }
    }

    if let Some(dir) = cli.out {
        fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        fs::write(dir.join("samples.csv"), samples_csv)
            .map_err(|e| format!("write samples.csv: {e}"))?;
        fs::write(dir.join("medians.csv"), medians_csv)
            .map_err(|e| format!("write medians.csv: {e}"))?;
        eprintln!("wrote {}/samples.csv and medians.csv", dir.display());
    }
    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
