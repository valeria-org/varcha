//! Gate C5: paired A64 decode and print timings for Varcha against fARM64,
//! LLVM-C and optionally Capstone on every stream. Varcha, fARM64 and LLVM
//! must accept every word with the same boundaries, and Varcha's owned
//! record must equal its compact view, before any timing runs. Capstone's
//! rejections are counted; its loop skips a rejected word.
//!
//! Usage: c5 DIR [ROUNDS] [MIN_WORDS_PER_SAMPLE] [--llvm DLL] [--capstone DLL]
//!        [--samples CSV]
//! VARCHA_C5_STREAMS and VARCHA_C5_JOBS select comma-separated subsets.
use std::cell::RefCell;
use std::fmt::Write as _;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::time::Instant;
use varcha_a64_c5::{BASE, FULL, Stream, capstone::Capstone, llvm::Disasm, load, sha256};
use varcha_arm::{CompactDecoder, decode, format, format_inst};
use varcha_core::{State, Syntax};

use fARM64::Formatter as _;

struct Ctx<'a> {
    llvm: &'a Disasm,
    // Without and with operand details.
    capstone: Option<[RefCell<Capstone>; 2]>,
}

fn check(s: &Stream, cx: &Ctx<'_>) {
    let d = CompactDecoder::new(FULL).unwrap();
    let b = &s.bytes;
    let mut text = String::new();
    let mut llvm_text = [0u8; 256];
    let mut same_text = 0usize;
    let mut capstone_rejects = 0usize;
    let mut fd = fARM64::Decoder::new(b, BASE, fARM64::DecoderOptions::NONE);
    let mut fi = fARM64::Instruction::default();
    for at in (0..b.len()).step_by(4) {
        let ip = BASE + at as u64;
        let src = &b[at..];
        let ctx = || {
            format!(
                "{} +{at:#x} {:08x}",
                s.name,
                u32::from_le_bytes(src[..4].try_into().unwrap())
            )
        };
        let (v, next) = d
            .read(src, ip, State::default(), true)
            .unwrap_or_else(|e| panic!("{}: {e:?}", ctx()));
        assert_eq!((v.len(), next), (4, State::default()), "{}", ctx());
        // The owned record agrees with the view it came from.
        let inst = d.decode_inst(src, ip, true).unwrap();
        assert_eq!(inst, v.inst(), "{}", ctx());
        assert_eq!(
            (
                inst.ip(),
                inst.word(),
                inst.code(),
                inst.modifiers(),
                inst.flow(),
                inst.is_available()
            ),
            (
                v.ip(),
                u32::from_le_bytes(v.bytes().try_into().unwrap()),
                v.code(),
                v.modifiers(),
                v.flow(),
                v.is_available()
            ),
            "{}",
            ctx()
        );
        assert_eq!(inst.mnemonic(), v.mnemonic(), "{}", ctx());
        assert_eq!(inst.operands(), v.operands(), "{}", ctx());
        let expanded = v.expand();
        assert_eq!(inst.to_instruction(FULL, src), expanded, "{}", ctx());
        // The view expands to the general decoder's record.
        let (full, _) = decode(FULL, src, ip, State::default(), true).unwrap();
        assert_eq!(expanded, full, "{}", ctx());
        let (summary, _) = d.scan(src, ip, State::default(), at, true).unwrap();
        assert_eq!(summary, v.summary(at), "{}", ctx());
        text.clear();
        format(&expanded, Syntax::Default, &mut text)
            .unwrap_or_else(|_| panic!("{} format", ctx()));
        assert!(!text.is_empty(), "{}", ctx());
        // The owned record prints the same text without the expansion.
        let mut owned = String::new();
        format_inst(&inst, FULL, &mut owned).unwrap_or_else(|_| panic!("{} format_inst", ctx()));
        assert_eq!(owned, text, "{}", ctx());
        fd.decode_into(&mut fi);
        assert!(!fi.is_invalid() && fi.len() == 4, "fARM64 {}", ctx());
        assert_eq!(fd.position(), at + 4, "fARM64 {}", ctx());
        assert_eq!(
            cx.llvm.disassemble(src, ip, &mut llvm_text),
            4,
            "LLVM {}",
            ctx()
        );
        if Disasm::text(&llvm_text).trim().replace('\t', " ") == text {
            same_text += 1;
        }
        if let Some([c, _]) = &cx.capstone
            && c.borrow_mut().next(&src[..4], ip) != 4
        {
            capstone_rejects += 1;
        }
    }
    let n = s.words();
    print!(
        "{}: {n} words, SHA-256 {}, all engines accept every word",
        s.name,
        sha256(b)
    );
    if s.dropped != [0; 3] {
        print!(
            " (candidates rejected by Varcha {}, fARM64 {}, LLVM {})",
            s.dropped[0], s.dropped[1], s.dropped[2]
        );
    }
    print!(", Varcha text equals LLVM's on {same_text}");
    if cx.capstone.is_some() {
        print!(", Capstone rejects {capstone_rejects}");
    }
    println!();
}

type Job = fn(&Stream, &Ctx<'_>, &mut String) -> u64;

fn compact(s: &Stream, _: &Ctx<'_>, _: &mut String) -> u64 {
    let d = CompactDecoder::new(FULL).unwrap();
    let (b, mut at, mut sum) = (&s.bytes[..], 0usize, 0u64);
    while at < b.len() {
        let (v, _) = d
            .read(&b[at..], BASE + at as u64, State::default(), true)
            .unwrap();
        at += v.len();
        sum = sum.wrapping_add(at as u64 ^ u64::from(v.code()));
        black_box(&v);
    }
    sum
}

fn record(s: &Stream, _: &Ctx<'_>, _: &mut String) -> u64 {
    let d = CompactDecoder::new(FULL).unwrap();
    let (b, mut at, mut sum) = (&s.bytes[..], 0usize, 0u64);
    while at < b.len() {
        let i = d.decode_inst(&b[at..], BASE + at as u64, true).unwrap();
        at += i.len();
        sum = sum.wrapping_add(at as u64 ^ u64::from(i.code()));
        black_box(&i);
    }
    sum
}

fn compact_operands(s: &Stream, _: &Ctx<'_>, _: &mut String) -> u64 {
    let d = CompactDecoder::new(FULL).unwrap();
    let (b, mut at, mut sum) = (&s.bytes[..], 0usize, 0u64);
    while at < b.len() {
        let (v, _) = d
            .read(&b[at..], BASE + at as u64, State::default(), true)
            .unwrap();
        at += v.len();
        sum = sum.wrapping_add(at as u64 ^ u64::from(v.code()));
        black_box(v.operands());
    }
    sum
}

fn record_operands(s: &Stream, _: &Ctx<'_>, _: &mut String) -> u64 {
    let d = CompactDecoder::new(FULL).unwrap();
    let (b, mut at, mut sum) = (&s.bytes[..], 0usize, 0u64);
    while at < b.len() {
        let i = d.decode_inst(&b[at..], BASE + at as u64, true).unwrap();
        at += i.len();
        sum = sum.wrapping_add(at as u64 ^ u64::from(i.code()));
        black_box(i.operands());
    }
    sum
}

fn expand(s: &Stream, _: &Ctx<'_>, _: &mut String) -> u64 {
    let d = CompactDecoder::new(FULL).unwrap();
    let (b, mut at, mut sum) = (&s.bytes[..], 0usize, 0u64);
    while at < b.len() {
        let (v, _) = d
            .read(&b[at..], BASE + at as u64, State::default(), true)
            .unwrap();
        let i = v.expand();
        at += i.bytes.len();
        sum = sum.wrapping_add(at as u64 ^ u64::from(i.code));
        black_box(&i);
    }
    sum
}

// Decode, expand and print into a reused buffer.
fn print(s: &Stream, _: &Ctx<'_>, text: &mut String) -> u64 {
    let d = CompactDecoder::new(FULL).unwrap();
    let (b, mut at, mut sum) = (&s.bytes[..], 0usize, 0u64);
    while at < b.len() {
        let (v, _) = d
            .read(&b[at..], BASE + at as u64, State::default(), true)
            .unwrap();
        let i = v.expand();
        text.clear();
        format(&i, Syntax::Default, text).unwrap();
        at += v.len();
        sum = sum.wrapping_add(at as u64 ^ text.len() as u64 ^ u64::from(text.as_bytes()[0]));
        black_box(&text);
    }
    sum
}

// Decode the owned record and print it without the expansion.
fn record_print(s: &Stream, _: &Ctx<'_>, text: &mut String) -> u64 {
    let d = CompactDecoder::new(FULL).unwrap();
    let (b, mut at, mut sum) = (&s.bytes[..], 0usize, 0u64);
    while at < b.len() {
        let i = d.decode_inst(&b[at..], BASE + at as u64, true).unwrap();
        text.clear();
        format_inst(&i, FULL, text).unwrap();
        at += i.len();
        sum = sum.wrapping_add(at as u64 ^ text.len() as u64 ^ u64::from(text.as_bytes()[0]));
        black_box(&text);
    }
    sum
}

fn farm(s: &Stream, _: &Ctx<'_>, _: &mut String) -> u64 {
    let mut d = fARM64::Decoder::new(&s.bytes, BASE, fARM64::DecoderOptions::NONE);
    let mut i = fARM64::Instruction::default();
    let mut sum = 0u64;
    while d.can_decode() {
        d.decode_into(&mut i);
        sum = sum.wrapping_add(d.position() as u64 ^ i.code() as u64);
        black_box(&i);
    }
    sum
}

fn farm_print(s: &Stream, _: &Ctx<'_>, text: &mut String) -> u64 {
    let mut d = fARM64::Decoder::new(&s.bytes, BASE, fARM64::DecoderOptions::NONE);
    let f = fARM64::format::FmtFormatter::new();
    let mut i = fARM64::Instruction::default();
    let mut sum = 0u64;
    while d.can_decode() {
        d.decode_into(&mut i);
        text.clear();
        f.format(&i, text);
        sum = sum
            .wrapping_add(d.position() as u64 ^ text.len() as u64 ^ u64::from(text.as_bytes()[0]));
        black_box(&text);
    }
    sum
}

fn llvm(s: &Stream, cx: &Ctx<'_>, _: &mut String) -> u64 {
    let mut out = [0u8; 256];
    let (b, mut at, mut sum) = (&s.bytes[..], 0usize, 0u64);
    while at < b.len() {
        let n = cx.llvm.disassemble(&b[at..], BASE + at as u64, &mut out);
        at += n;
        sum = sum.wrapping_add(at as u64 ^ u64::from(out[1]));
        black_box(&out);
    }
    sum
}

// Capstone always prints. A rejected word is skipped, as `check` reports.
fn capstone_job(s: &Stream, c: &RefCell<Capstone>) -> u64 {
    let mut c = c.borrow_mut();
    let (b, mut at, mut sum) = (&s.bytes[..], 0usize, 0u64);
    while at < b.len() {
        let n = c.next(&b[at..], BASE + at as u64);
        at += if n == 0 { 4 } else { n };
        let i = c.insn();
        sum = sum.wrapping_add(at as u64 ^ u64::from(i.id) ^ u64::from(i.mnemonic[0]));
        black_box(i);
    }
    sum
}

fn capstone(s: &Stream, cx: &Ctx<'_>, _: &mut String) -> u64 {
    capstone_job(s, &cx.capstone.as_ref().unwrap()[0])
}

fn capstone_detail(s: &Stream, cx: &Ctx<'_>, _: &mut String) -> u64 {
    capstone_job(s, &cx.capstone.as_ref().unwrap()[1])
}

const JOBS: [(&str, Job); 12] = [
    ("compact", compact),
    ("record", record),
    ("compact+ops", compact_operands),
    ("record+ops", record_operands),
    ("expand", expand),
    ("print", print),
    ("record+print", record_print),
    ("farm", farm),
    ("farm+print", farm_print),
    ("llvm", llvm),
    ("capstone", capstone),
    ("capstone+detail", capstone_detail),
];

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut flag = |name: &str| -> Option<String> {
        let at = args.iter().position(|a| a == name)?;
        let value = args.remove(at + 1);
        args.remove(at);
        Some(value)
    };
    let dll =
        flag("--llvm").map_or_else(|| varcha_a64_c5::dl::default_llvm().into(), PathBuf::from);
    let samples_path = flag("--samples");
    let capstone_dll = flag("--capstone").map(PathBuf::from);
    let dir = Path::new(&args[0]);
    let rounds: usize = args.get(1).map_or(7, |s| s.parse().unwrap());
    let target: usize = args.get(2).map_or(300_000, |s| s.parse().unwrap());
    let llvm = Disasm::new(&dll).unwrap();
    let capstone = capstone_dll
        .map(|dll| [false, true].map(|detail| RefCell::new(Capstone::new(&dll, detail).unwrap())));
    let cx = Ctx {
        llvm: &llvm,
        capstone,
    };
    let only = std::env::var("VARCHA_C5_STREAMS").ok();
    let streams = load(dir, only.as_deref(), &llvm);
    assert!(!streams.is_empty(), "no streams in {}", dir.display());
    for s in &streams {
        check(s, &cx);
    }
    let pick = std::env::var("VARCHA_C5_JOBS").ok();
    let jobs: Vec<(&str, Job)> = JOBS
        .iter()
        .copied()
        .filter(|(name, _)| cx.capstone.is_some() || !name.starts_with("capstone"))
        .filter(|(name, _)| {
            pick.as_ref()
                .is_none_or(|p| p.split(',').any(|x| x == *name))
        })
        .collect();
    let mut raw = String::from("stream,engine,round,ns_per_word,checksum\n");
    println!("stream,engine,median_ns,min_ns,max_ns");
    let mut text = String::with_capacity(256);
    for s in &streams {
        let n = s.words();
        let reps = target.div_ceil(n).max(1);
        let mut samples = vec![Vec::new(); jobs.len()];
        for round in 0..rounds {
            // Rotate and alternate the order so drift affects every engine.
            let mut order: Vec<usize> = (0..jobs.len()).collect();
            order.rotate_left(round % jobs.len());
            if round % 2 == 1 {
                order.reverse();
            }
            for &j in &order {
                let f = jobs[j].1;
                black_box(f(s, &cx, &mut text));
                let t = Instant::now();
                let mut acc = 0u64;
                for _ in 0..reps {
                    acc = acc.wrapping_add(f(black_box(s), &cx, &mut text));
                }
                let ns = t.elapsed().as_nanos() as f64 / (reps * n) as f64;
                black_box(acc);
                samples[j].push(ns);
                writeln!(raw, "{},{},{round},{ns:.3},{acc:016x}", s.name, jobs[j].0).unwrap();
            }
        }
        for (j, (name, _)) in jobs.iter().enumerate() {
            let v = &mut samples[j];
            v.sort_by(|a, b| a.partial_cmp(b).unwrap());
            println!(
                "{},{},{:.2},{:.2},{:.2}",
                s.name,
                name,
                v[v.len() / 2],
                v[0],
                v[v.len() - 1]
            );
        }
    }
    if let Some(path) = samples_path {
        std::fs::write(path, raw).unwrap();
    }
}
