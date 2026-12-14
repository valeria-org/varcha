mod construct;
mod derived;
mod errors;
mod stream;
mod timing;

use std::{collections::BTreeMap, env, fs, path::PathBuf};
use timing::Suite;
use varcha::{Instruction, Operand, Profile, x86 as x};

fn frequencies(label: &str, records: &[Instruction<'_>]) {
    let mut names = BTreeMap::new();
    let mut primary = 0;
    let mut memory = 0;
    let mut prefix = 0;
    let mut opcodes = BTreeMap::new();
    for i in records {
        *names.entry(i.mnemonic).or_insert(0usize) += 1;
        let raw = (i.code & 0x3ff) | ((i.code >> 20) & 0xc00);
        primary += usize::from(raw < 256);
        memory += usize::from(i.operands().iter().any(|a| matches!(a, Operand::Mem(_))));
        prefix += usize::from(i.opcode_offset != 0);
        *opcodes.entry(raw).or_insert(0usize) += 1;
    }
    let mut names: Vec<_> = names.into_iter().collect();
    names.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    let mut codes: Vec<_> = opcodes.into_iter().collect();
    codes.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    eprintln!(
        "{label} n={} primary={primary} memory={memory} opcode_offset>0={prefix} top={:?} key={:?}",
        records.len(),
        &names[..20.min(names.len())],
        codes[..20.min(codes.len())]
            .iter()
            .map(|&(op, n)| (format!("{op:x}"), n))
            .collect::<Vec<_>>()
    );
}

#[derive(Clone, Copy)]
struct Run {
    rounds: usize,
    target: usize,
    decode_only: bool,
    minimal: bool,
}

fn profile(name: &str) -> Profile {
    if name == "x86-64" {
        x::DEFAULT
    } else {
        x::processor(name).unwrap().profile(64).unwrap()
    }
}

fn stream(name: &str, who: &str, bytes: &[u8], widths: &[u8], derived: bool, run: Run) {
    let p = profile(who);
    let records = stream::check(p, bytes, widths);
    if who == "x86-64" {
        frequencies(name, &records);
    }
    let n = records.len();
    let count = records.iter().filter(|i| i.available).count();
    eprintln!("{name} {who} available={count}/{n}");
    let suite = Suite {
        stream: name,
        profile: who,
        bytes,
        units: n,
        available: count,
        rounds: run.rounds,
        target: run.target,
    };
    stream::measure(&suite, p);
    if !run.decode_only && derived {
        derived::measure(&suite, &records);
    }
}

fn main() {
    let mut args = env::args().skip(1);
    let path = PathBuf::from(
        args.next()
            .expect("supply corpus directory, rounds and target units"),
    );
    let rounds = args.next().unwrap().parse().unwrap();
    let target = args.next().unwrap().parse().unwrap();
    assert!(target > 0);
    let mode = args.next().unwrap_or_else(|| "all".into());
    assert!(matches!(mode.as_str(), "all" | "decode" | "basic"));
    assert!(args.next().is_none());
    let run = Run {
        rounds,
        target,
        decode_only: mode != "all",
        minimal: mode == "basic",
    };
    eprintln!(
        "sizes Profile={} Operand={} Instruction={} Decoded={} Decoder={} Summary={} Fields={}",
        size_of::<Profile>(),
        size_of::<Operand>(),
        size_of::<Instruction>(),
        size_of::<varcha::Decoded>(),
        size_of::<varcha::Decoder>(),
        size_of::<varcha::Summary>(),
        size_of::<x::Fields>()
    );
    #[cfg(feature = "compact")]
    eprintln!(
        "sizes CompactDecoder={} CompactInstruction={}",
        size_of::<x::CompactDecoder>(),
        size_of::<x::CompactInstruction>()
    );
    println!(
        "stream,profile,fnv64,bytes,units,available,stage,round,order,passes,total,elapsed_ns,thread_cycles,ns_per_unit,checksum"
    );
    let profiles = ["x86-64", "intel-i9-13900-p", "amd-ryzen-7-7700x"];
    for name in ["mixed", "backend", "cpp"] {
        if name == "cpp" && !path.join("cpp.bin").is_file() {
            continue;
        }
        let bytes = fs::read(path.join(format!("{name}.bin"))).unwrap();
        let widths = fs::read(path.join(format!("{name}.widths"))).unwrap();
        stream(name, profiles[0], &bytes, &widths, true, run);
        if name == "mixed" && !run.minimal {
            for who in &profiles[1..] {
                stream(name, who, &bytes, &widths, true, run);
            }
            errors::measure(&bytes, &widths, rounds, target);
        }
    }
    if !run.minimal {
        let advanced: &[&[u8]] = &[
            &[0x62, 0xf4, 0x7c, 8, 1, 0xcb],             // APX promoted ADD
            &[0xd5, 0x18, 0x89, 0xc8],                   // REX2
            &[0xc4, 0xe2, 0x68, 0xf5, 0xd8],             // BZHI
            &[0x62, 0xf1, 0x7c, 0x48, 0x58, 0xc1],       // EVEX VADDPS
            &[0xf3, 0x0f, 0x1e, 0xfa],                   // ENDBR64
            &[0x0f, 0x0f, 0xc1, 0xbf],                   // 3DNow PAVGUSB
            &[0xd9, 0xe8],                               // x87 FLD1
            &[0x48, 0x0f, 0xc7, 0x08],                   // CMPXCHG16B
            &[0x66, 0x0f, 0x1f, 0x84, 0x00, 0, 0, 0, 0], // wide NOP
        ];
        let bytes = advanced.concat();
        let widths: Vec<_> = advanced.iter().map(|b| b.len() as u8).collect();
        for who in profiles {
            stream("extensions", who, &bytes, &widths, who == "x86-64", run);
        }
    }
    if !run.decode_only {
        stream::startup(rounds, target);
        construct::measure(rounds, target);
    }
}
