//! Equality check for x86 effects and usage results across builds.
//!
//! `dump OUT` decodes every instruction of the four pinned streams and every
//! XED witness input in all three modes, under the default profile and each
//! named processor, plus the register and memory representative of every
//! form ID of the dialect profiles (with `encode`). For each record it hashes
//! the complete Debug output of `analyze`, `flags`, `flags_for`, `usage` and
//! its stack and repeat variants, the x87, MXCSR, string and masked-memory
//! queries and `audit`.
//! `dump` also packs every record that `Inst::from_instruction` accepts and
//! requires `analyze_inst`, `usage_inst` and `usage_inst_with_stack` to equal
//! `analyze`, `usage` and `usage_with_stack` on the record. It prints the
//! number of packed records and of differences, and fails on any difference.
//! `compare A B` reports every record whose results differ. `show` prints
//! the full results of one record so two builds can be diffed directly.
//!
//! ```text
//! cargo run --release -p varcha-x86 --all-features --example effects_digest -- \
//!     dump target/effects-new.bin INPUTS_DIR XED_INPUTS_TSV
//! cargo run --release -p varcha-x86 --all-features --example effects_digest -- \
//!     compare target/effects-old.bin target/effects-new.bin
//! cargo run --release -p varcha-x86 --all-features --example effects_digest -- \
//!     show SOURCE MODE PROFILE IP HEX
//! ```
//!
//! INPUTS_DIR holds the pinned `mixed`, `backend`, `cpp` and `holdout`
//! streams (see benchmarks/inst/README.md). XED_INPUTS_TSV is `inputs.tsv`
//! of the XED inventory report (see XED-INVENTORY.md). Stream positions are
//! byte offsets from IP 0x1_4000_1000. Form records use the form ID as the
//! position and the dialect index as the profile.
use std::fmt::{self, Write as _};
use std::io::{Read, Write};
use std::{env, fs, path::PathBuf, thread};
use varcha_core::{Instruction, State};
use varcha_x86::*;

const IP: u64 = 0x1_4000_1000;
const STREAMS: [&str; 4] = ["mixed", "backend", "cpp", "holdout"];
const MAGIC: &[u8; 8] = b"VAFXDG01";

type Query<'q> = &'q dyn Fn(&mut dyn FnMut(Usage)) -> varcha_core::Result<UsageSummary>;
/// Job index and (source, mode, profile); profile `None` walks the forms.
type Job = (usize, (u8, u32, Option<usize>));
/// The records of one job and its packed-record comparison counts.
type Part = (usize, Vec<(Key, u64)>, Packed);

/// FNV-1a over the formatted text, so no intermediate string is needed.
struct Hasher(u64);
impl fmt::Write for Hasher {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x0100_0000_01b3);
        }
        Ok(())
    }
}

/// Profiles by index: 0 is DEFAULT, 1.. are the named processors, and the
/// dialect profiles of the form walk follow.
fn profile(index: usize, mode: u32) -> Option<(String, varcha_core::Profile, CpuProfile)> {
    if index == 0 {
        let mut p = DEFAULT;
        p.mode = mode;
        return Some(("default".into(), p, CpuProfile::Architectural));
    }
    let cpu = PROCESSORS.get(index - 1)?;
    Some((cpu.name.into(), cpu.profile(mode).ok()?, cpu.flags))
}

/// Every query result for one instruction, in a fixed order.
fn results(i: &Instruction<'_>, cpu: CpuProfile, w: &mut dyn fmt::Write) -> fmt::Result {
    writeln!(w, "instruction {i:?}")?;
    for cl in [
        None,
        Some(0),
        Some(1),
        Some(7),
        Some(8),
        Some(9),
        Some(17),
        Some(33),
    ] {
        writeln!(w, "analyze {cl:?} {:?}", analyze(i, cl))?;
    }
    for cl in [None, Some(1), Some(4)] {
        writeln!(w, "flags {cl:?} {:?}", flags(i, cl))?;
        writeln!(w, "flags_for {cl:?} {:?}", flags_for(i, cpu, cl))?;
    }
    writeln!(w, "x87_condition {:?}", x87_condition(i))?;
    writeln!(w, "x87_stack {:?}", x87_stack(i))?;
    writeln!(w, "string_info {:?}", string_info(i))?;
    writeln!(w, "masked {:?}", masked_memory_use(i, 0x5a5a))?;
    writeln!(w, "mxcsr {:?}", mxcsr(i))?;
    writeln!(w, "x87_state {:?}", x87_state(i))?;
    writeln!(w, "audit {:?}", audit::audit(i))?;
    let mode = i.profile.mode;
    let mut events = String::new();
    let mut run = |label: &str, f: Query<'_>| {
        events.clear();
        let r = f(&mut |u| {
            let _ = writeln!(events, "  {u:?}");
        });
        writeln!(w, "{label} {r:?}\n{events}")
    };
    run("usage", &|v| usage(i, v))?;
    if mode != 64 {
        let other = if mode == 16 { 32 } else { 16 };
        run("usage_with_stack", &|v| usage_with_stack(i, other, v))?;
    }
    for count in [0u64, 1, 5, 0x1_0000_0003] {
        run("usage_with_repeat", &|v| {
            usage_with_repeat(i, mode, count, v)
        })?;
    }
    Ok(())
}

fn digest(i: &Instruction<'_>, cpu: CpuProfile) -> u64 {
    let mut h = Hasher(0xcbf2_9ce4_8422_2325);
    results(i, cpu, &mut h).expect("hash writer");
    h.0
}

const CLS: [Option<u8>; 8] = [
    None,
    Some(0),
    Some(1),
    Some(7),
    Some(8),
    Some(9),
    Some(17),
    Some(33),
];

/// The queries with a packed counterpart, on the record (`packed` None) or
/// on its packed form.
fn shared(i: &Instruction<'_>, packed: Option<&Inst>, w: &mut dyn fmt::Write) -> fmt::Result {
    let p = i.profile;
    for cl in CLS {
        let e = match packed {
            Some(r) => analyze_inst(r, p, cl),
            None => analyze(i, cl),
        };
        writeln!(w, "analyze {cl:?} {e:?}")?;
    }
    let mode = p.mode;
    let stacks: &[u32] = if mode == 64 { &[64] } else { &[16, 32] };
    let mut events = String::new();
    for &stack in stacks {
        events.clear();
        let mut visit = |u: Usage| {
            let _ = writeln!(events, "  {u:?}");
        };
        let r = match (packed, stack == mode) {
            (Some(r), true) => usage_inst(r, p, &mut visit),
            (Some(r), false) => usage_inst_with_stack(r, p, stack, &mut visit),
            (None, true) => usage(i, &mut visit),
            (None, false) => usage_with_stack(i, stack, &mut visit),
        };
        writeln!(w, "usage {stack} {r:?}\n{events}")?;
    }
    Ok(())
}

/// Packed-record comparison counts of one walk.
#[derive(Clone, Copy, Default)]
struct Packed {
    records: usize,
    differ: usize,
}

/// Compare the packed queries with the record queries on one record.
fn check_packed(i: &Instruction<'_>, label: &dyn Fn() -> String, out: &mut Packed) {
    let Ok(r) = Inst::from_instruction(i) else {
        return;
    };
    out.records += 1;
    let mut a = Hasher(0xcbf2_9ce4_8422_2325);
    let mut b = Hasher(0xcbf2_9ce4_8422_2325);
    shared(i, None, &mut a).expect("hash writer");
    shared(i, Some(&r), &mut b).expect("hash writer");
    if a.0 != b.0 {
        out.differ += 1;
        if out.differ <= 20 {
            eprintln!("packed record differs: {}", label());
        }
    }
}

/// One record: source, mode, profile and a position within the source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Key {
    source: u8,
    mode: u8,
    profile: u8,
    position: u32,
}

fn sources(inputs: &std::path::Path, xed: &std::path::Path) -> Vec<(String, Vec<Vec<u8>>)> {
    let mut out = Vec::new();
    for name in STREAMS {
        let bytes = fs::read(inputs.join(format!("{name}.bin")))
            .unwrap_or_else(|e| panic!("{}: {e}", inputs.join(name).display()));
        out.push((name.to_string(), vec![bytes]));
    }
    let text = fs::read_to_string(xed).unwrap_or_else(|e| panic!("{}: {e}", xed.display()));
    let mut list = Vec::new();
    for line in text.lines().skip(1) {
        let hex = line.split('\t').next().unwrap_or("");
        list.push(parse_hex(hex));
    }
    out.push(("xed".into(), list));
    out
}

fn parse_hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|k| u8::from_str_radix(&s[2 * k..2 * k + 2], 16).expect("hex"))
        .collect()
}

/// Records of one source in one mode under one profile, in input order.
fn walk(
    source: u8,
    items: &[Vec<u8>],
    mode: u32,
    pi: usize,
    out: &mut Vec<(Key, u64)>,
    packed: &mut Packed,
) {
    let Some((_, p, cpu)) = profile(pi, mode) else {
        return;
    };
    let key = |position: usize| Key {
        source,
        mode: mode as u8,
        profile: pi as u8,
        position: position as u32,
    };
    if items.len() == 1 && (source as usize) < STREAMS.len() {
        let bytes = &items[0];
        let mut at = 0;
        while at < bytes.len() {
            match decode(p, &bytes[at..], IP + at as u64, State::default(), true) {
                Ok((i, _)) => {
                    out.push((key(at), digest(&i, cpu)));
                    let label =
                        || format!("source {source} mode {mode} profile {pi} offset {at:#x}");
                    check_packed(&i, &label, packed);
                    at += i.bytes.len();
                }
                Err(e) => {
                    let mut h = Hasher(0);
                    let _ = write!(h, "{e:?}");
                    out.push((key(at), h.0));
                    at += 1;
                }
            }
        }
    } else {
        for (n, bytes) in items.iter().enumerate() {
            let value = match decode(p, bytes, IP, State::default(), true) {
                Ok((i, _)) => {
                    let label = || format!("source {source} mode {mode} profile {pi} item {n}");
                    check_packed(&i, &label, packed);
                    digest(&i, cpu)
                }
                Err(e) => {
                    let mut h = Hasher(0);
                    let _ = write!(h, "{e:?}");
                    h.0
                }
            };
            out.push((key(n), value));
        }
    }
}

#[cfg(feature = "encode")]
fn dialects(mode: u32) -> Vec<(&'static str, varcha_core::Profile)> {
    let mut base = DEFAULT;
    base.mode = mode;
    let hi = |p: varcha_core::Profile, bits| p.with_extensions_hi(p.extensions_hi | bits);
    let mut out = vec![
        ("default", base),
        ("mpx", hi(base, MPX)),
        ("reserved-nop", hi(base, FORCE_RESERVED_NOP)),
        ("historical", hi(base, HISTORICAL | OLD_FPU | MOV_TR)),
        (
            "amd",
            hi(
                base.with_options(base.options | AMD_BRANCHES | AMD_PREFETCH)
                    .with_extensions(base.extensions | ALT_MOV_CR8 | SHORT_UD0),
                AMD_SEGMENT_LOAD,
            ),
        ),
        ("no-hints", hi(base, NO_PAUSE | NO_WBNOINVD)),
    ];
    if mode != 64 {
        out.push(("cyrix", hi(base, CYRIX | CYRIX_DMI | CYRIX_SMINT_0F7E)));
        out.push(("p5", hi(base, P5_REP)));
    }
    if mode == 16 {
        out.push((
            "early",
            base.with_extensions_2(base.extensions_2 | EARLY_16),
        ));
    }
    if mode == 64 {
        out.push(("knc", KNIGHTS_CORNER));
    }
    // Early 486 CMPXCHG; HISTORICAL selects XBTS for the same opcodes.
    out.push(("cmpxchg486a", hi(base, CMPXCHG486A)));
    out
}

/// Representatives of every form: position = code, profile = dialect index,
/// source = forms (register shape) or forms + 1 (memory shape).
#[cfg(feature = "encode")]
fn walk_forms(source: u8, mode: u32, out: &mut Vec<(Key, u64)>, packed: &mut Packed) {
    for (d, (_, p)) in dialects(mode).into_iter().enumerate() {
        for code in forms(p) {
            for (s, shape) in [OperandShape::Register, OperandShape::Memory]
                .into_iter()
                .enumerate()
            {
                let key = Key {
                    source: source + s as u8,
                    mode: mode as u8,
                    profile: d as u8,
                    position: code,
                };
                let value = match representative(p, code, shape) {
                    Ok(i) => {
                        let label = || format!("form {code:#x} mode {mode} dialect {d} shape {s}");
                        check_packed(&i, &label, packed);
                        digest(&i, CpuProfile::Architectural)
                    }
                    Err(_) => 0,
                };
                out.push((key, value));
            }
        }
    }
}
#[cfg(not(feature = "encode"))]
fn walk_forms(_: u8, _: u32, _: &mut Vec<(Key, u64)>, _: &mut Packed) {}

fn dump(out: &str, inputs: PathBuf, xed: PathBuf) {
    let src = sources(&inputs, &xed);
    let forms_source = src.len() as u8;
    let mut jobs: Vec<(u8, u32, Option<usize>)> = Vec::new();
    for s in 0..src.len() as u8 {
        for mode in [16, 32, 64] {
            for pi in 0..=PROCESSORS.len() {
                jobs.push((s, mode, Some(pi)));
            }
        }
    }
    for mode in [16, 32, 64] {
        jobs.push((forms_source, mode, None));
    }
    let threads = env::var("VARCHA_DIGEST_THREADS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(3usize);
    let chunks: Vec<Vec<Job>> = (0..threads)
        .map(|t| {
            jobs.iter()
                .copied()
                .enumerate()
                .filter(|(n, _)| n % threads == t)
                .collect()
        })
        .collect();
    let mut parts: Vec<Part> = thread::scope(|scope| {
        let handles: Vec<_> = chunks
            .iter()
            .map(|chunk| {
                let src = &src;
                scope.spawn(move || {
                    let mut done = Vec::new();
                    for &(n, (s, mode, pi)) in chunk {
                        let mut v = Vec::new();
                        let mut packed = Packed::default();
                        match pi {
                            Some(pi) => walk(s, &src[s as usize].1, mode, pi, &mut v, &mut packed),
                            None => walk_forms(s, mode, &mut v, &mut packed),
                        }
                        done.push((n, v, packed));
                    }
                    done
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    });
    parts.sort_by_key(|(n, ..)| *n);
    let mut file = std::io::BufWriter::new(fs::File::create(out).expect("create output"));
    file.write_all(MAGIC).unwrap();
    let mut total = 0usize;
    let mut packed = Packed::default();
    for (_, records, p) in &parts {
        packed.records += p.records;
        packed.differ += p.differ;
        for (k, h) in records {
            file.write_all(&[k.source, k.mode, k.profile, 0]).unwrap();
            file.write_all(&k.position.to_le_bytes()).unwrap();
            file.write_all(&h.to_le_bytes()).unwrap();
            total += 1;
        }
    }
    file.flush().unwrap();
    let names: Vec<_> = src
        .iter()
        .map(|(n, v)| format!("{n} ({} items)", v.len()))
        .collect();
    println!(
        "{total} records from {} and form representatives",
        names.join(", ")
    );
    println!(
        "{} packed records compared with the record queries, {} differ",
        packed.records, packed.differ
    );
    if packed.differ != 0 {
        std::process::exit(1);
    }
}

fn load(path: &str) -> Vec<(Key, u64)> {
    let mut bytes = Vec::new();
    fs::File::open(path)
        .unwrap_or_else(|e| panic!("{path}: {e}"))
        .read_to_end(&mut bytes)
        .unwrap();
    assert_eq!(&bytes[..8], MAGIC, "{path}: not a digest file");
    bytes[8..]
        .as_chunks::<16>()
        .0
        .iter()
        .map(|r| {
            (
                Key {
                    source: r[0],
                    mode: r[1],
                    profile: r[2],
                    position: u32::from_le_bytes(r[4..8].try_into().unwrap()),
                },
                u64::from_le_bytes(r[8..16].try_into().unwrap()),
            )
        })
        .collect()
}

fn source_name(s: u8) -> String {
    match s as usize {
        n if n < STREAMS.len() => STREAMS[n].into(),
        n if n == STREAMS.len() => "xed".into(),
        n if n == STREAMS.len() + 1 => "forms-register".into(),
        _ => "forms-memory".into(),
    }
}

fn compare(a: &str, b: &str, limit: usize) -> bool {
    let (a, b) = (load(a), load(b));
    if a.len() != b.len() {
        println!("record counts differ: {} and {}", a.len(), b.len());
    }
    let mut differ = std::collections::BTreeMap::<(String, u8, u8), usize>::new();
    let mut shown = 0;
    let mut keys = 0;
    for ((ka, ha), (kb, hb)) in a.iter().zip(&b) {
        if ka != kb {
            keys += 1;
            if keys <= limit {
                println!("key mismatch: {ka:?} and {kb:?}");
            }
            continue;
        }
        if ha != hb {
            *differ
                .entry((source_name(ka.source), ka.mode, ka.profile))
                .or_default() += 1;
            if shown < limit {
                shown += 1;
                println!(
                    "differs: {} mode {} profile {} position {:#x}",
                    source_name(ka.source),
                    ka.mode,
                    ka.profile,
                    ka.position
                );
            }
        }
    }
    let total: usize = differ.values().sum();
    for ((s, m, p), n) in &differ {
        println!("{s}\t{m}\t{p}\t{n}");
    }
    println!(
        "{} records compared, {total} differ, {keys} key mismatches",
        a.len().min(b.len())
    );
    total == 0 && keys == 0 && a.len() == b.len()
}

fn show(args: &[String]) {
    let [source, mode, pi, ip, hex] = args else {
        panic!("show SOURCE MODE PROFILE IP HEX");
    };
    let mode: u32 = mode.parse().unwrap();
    let ip = u64::from_str_radix(ip.trim_start_matches("0x"), 16).unwrap();
    let bytes = parse_hex(hex);
    let mut text = String::new();
    if source.starts_with("forms") {
        #[cfg(feature = "encode")]
        {
            let (_, p) = dialects(mode)[pi.parse::<usize>().unwrap()];
            let shape = if source.ends_with("memory") {
                OperandShape::Memory
            } else {
                OperandShape::Register
            };
            match representative(p, ip as u32, shape) {
                Ok(i) => results(&i, CpuProfile::Architectural, &mut text).unwrap(),
                Err(e) => text = format!("{e:?}"),
            }
        }
    } else {
        let (name, p, cpu) = profile(pi.parse().unwrap(), mode).expect("profile");
        println!("profile {name}");
        match decode(p, &bytes, ip, State::default(), true) {
            Ok((i, _)) => results(&i, cpu, &mut text).unwrap(),
            Err(e) => text = format!("{e:?}"),
        }
    }
    println!("{text}");
}

fn main() {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("dump") if args.len() == 5 => {
            dump(&args[2], PathBuf::from(&args[3]), PathBuf::from(&args[4]))
        }
        Some("compare") if args.len() >= 4 => {
            let limit = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(40);
            if !compare(&args[2], &args[3], limit) {
                std::process::exit(1);
            }
        }
        Some("show") => show(&args[2..]),
        _ => {
            eprintln!(
                "usage: effects_digest dump OUT INPUTS_DIR XED_INPUTS_TSV | compare A B [LIMIT] | show SOURCE MODE PROFILE IP HEX"
            );
            std::process::exit(2);
        }
    }
}
