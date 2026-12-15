//! Per-form A64 effects ledger for release gate B2.
//!
//! EFFECTS.psv lists every A64 form ID that the decoder can produce, with a
//! representative word and the coverage of each effect category: `-` for no
//! effect, the name of the public query that reports it, or `?` and the
//! reason it stays unknown. The ordinary test checks each row against
//! `audit::audit`. The ignored release-mode sweep decodes all 2^32 words,
//! requires the form set to match and the coverage to be uniform within each
//! form. Set VARCHA_BLESS to a path to write a regenerated ledger there.
use std::collections::HashMap;
use varcha_arm::audit::{Audit, Category, Coverage, Gap, Source, audit};
use varcha_arm::*;
use varcha_core::{Instruction, Profile, State};

const LEDGER: &str = include_str!("../EFFECTS.psv");
const HEADER: &str = "form|word|mnemonic|registers|memory|flags|fp_status|predicates|matrix";

// Every non-conflicting option and extension, including both Apple options.
const FULL: Profile = A64
    .with_options(0xffff_1fff_fcff_ffc8 | APPLE_M1_SYS | APPLE_AMX)
    .with_extensions(0x7fff_c03f_ffff_ffff);

const SOURCES: [Source; 16] = [
    Source::Operands,
    Source::Scalar64,
    Source::Simd,
    Source::FpControls,
    Source::Saturation,
    Source::Streaming,
    Source::Load,
    Source::FpAtomic,
    Source::Mops,
    Source::Mte,
    Source::Pauth,
    Source::Sve,
    Source::Sme,
    Source::SveFp,
    Source::SmeFp,
    Source::Apple,
];
const GAPS: [Gap; 7] = [
    Gap::Exception,
    Gap::SystemOperation,
    Gap::Hint,
    Gap::SveFpStatus,
    Gap::SmeFpStatus,
    Gap::StreamingLegality,
    Gap::Vendor,
];

fn cell(c: Coverage) -> String {
    match c {
        Coverage::None => "-".into(),
        Coverage::Known(s) => s.name().into(),
        Coverage::Unknown(g) => format!("?{}", g.name()),
    }
}

fn parse(text: &str) -> Coverage {
    if text == "-" {
        return Coverage::None;
    }
    if let Some(reason) = text.strip_prefix('?') {
        let gap = GAPS.iter().find(|g| g.name() == reason);
        return Coverage::Unknown(*gap.unwrap_or_else(|| panic!("undocumented gap {text}")));
    }
    let source = SOURCES.iter().find(|s| s.name() == text);
    Coverage::Known(*source.unwrap_or_else(|| panic!("unknown source {text}")))
}

fn row(i: &Instruction<'_>, word: u32) -> String {
    let a = audit(i).unwrap();
    let cells: Vec<String> = Category::ALL.iter().map(|&c| cell(a.get(c))).collect();
    format!(
        "{:08x}|{word:08x}|{}|{}",
        i.code,
        i.mnemonic,
        cells.join("|")
    )
}

struct Entry {
    word: u32,
    audit: Audit,
}

fn ledger() -> HashMap<u32, Entry> {
    let mut lines = LEDGER.lines();
    assert_eq!(lines.next(), Some(HEADER));
    let mut out = HashMap::new();
    for line in lines {
        let f: Vec<&str> = line.split('|').collect();
        assert_eq!(f.len(), 9, "{line}");
        assert!(f.iter().all(|c| !c.is_empty()), "{line}");
        let code = u32::from_str_radix(f[0], 16).unwrap();
        let [registers, memory, flags, fp_status, predicates, matrix] =
            [3, 4, 5, 6, 7, 8].map(|k| parse(f[k]));
        let entry = Entry {
            word: u32::from_str_radix(f[1], 16).unwrap(),
            audit: Audit {
                registers,
                memory,
                flags,
                fp_status,
                predicates,
                matrix,
            },
        };
        assert!(out.insert(code, entry).is_none(), "duplicate {line}");
    }
    out
}

#[test]
fn every_form_has_effects_or_an_explicit_unknown() {
    let mut totals = [[0usize; 3]; 6];
    let mut complete = 0;
    for line in LEDGER.lines().skip(1) {
        let word = u32::from_str_radix(&line[9..17], 16).unwrap();
        let bytes = word.to_le_bytes();
        let (i, _) = decode(FULL, &bytes, 0, State::default(), true).unwrap();
        assert_eq!(row(&i, word), line);
        let a = audit(&i).unwrap();
        complete += usize::from(a.complete());
        for (k, &c) in Category::ALL.iter().enumerate() {
            totals[k][match a.get(c) {
                Coverage::None => 0,
                Coverage::Known(_) => 1,
                Coverage::Unknown(_) => 2,
            }] += 1;
        }
    }
    let forms = ledger().len();
    eprintln!("{forms} forms, {complete} complete, [none, known, unknown] {totals:?}");
    assert_eq!(forms, 7648);
}

#[test]
#[ignore = "release-mode sweep of all 2^32 words, about a minute on six cores"]
fn ledger_covers_every_form() {
    let expected = std::sync::Arc::new(ledger());
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get()) as u64;
    let chunk = (1u64 << 32).div_ceil(threads);
    let workers: Vec<_> = (0..threads)
        .map(|t| {
            let expected = expected.clone();
            std::thread::spawn(move || {
                // Form -> (smallest word, smallest available word, words seen).
                let mut first: HashMap<u32, (u32, Option<u32>, u32)> = HashMap::new();
                let mut uneven: HashMap<u32, u32> = HashMap::new();
                let bless = std::env::var_os("VARCHA_BLESS").is_some();
                let end = ((t + 1) * chunk).min(1 << 32);
                for w in t * chunk..end {
                    let w = w as u32;
                    let bytes = w.to_le_bytes();
                    let Ok((i, _)) = decode(FULL, &bytes, 0, State::default(), true) else {
                        continue;
                    };
                    let e = first.entry(i.code).or_insert((w, None, 0));
                    if i.available && e.1.is_none() {
                        e.1 = Some(w);
                    }
                    e.2 += 1;
                    // Coverage must not depend on operands. Audit the first
                    // 64 words of every form and a hashed 1/256 sample.
                    if bless || e.2 > 64 && w.wrapping_mul(0x9e37_79b1) >> 24 != 0 {
                        continue;
                    }
                    let a = audit(&i).unwrap();
                    let Some(entry) = expected.get(&i.code) else {
                        panic!("{w:08x}: form {:08x} missing from the ledger", i.code);
                    };
                    if a != entry.audit {
                        uneven.entry(i.code).or_insert(w);
                    }
                }
                (first, uneven)
            })
        })
        .collect();
    let mut found: HashMap<u32, (u32, Option<u32>)> = HashMap::new();
    let mut uneven = std::collections::BTreeMap::new();
    for worker in workers {
        let (first, mismatches) = worker.join().unwrap();
        uneven.extend(mismatches);
        for (code, (w, available, _)) in first {
            let e = found.entry(code).or_insert((w, available));
            e.0 = e.0.min(w);
            e.1 = match (e.1, available) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        }
    }
    for (code, w) in &uneven {
        let bytes = w.to_le_bytes();
        let (i, _) = decode(FULL, &bytes, 0, State::default(), true).unwrap();
        eprintln!(
            "{code:08x} {w:08x} {}: {:?}",
            i.mnemonic,
            audit(&i).unwrap()
        );
    }
    assert!(
        uneven.is_empty(),
        "{} forms with operand-dependent coverage",
        uneven.len()
    );
    // The representative is the smallest available word of the form, or
    // the smallest word if no word is available on the broad profile.
    let mut rows: Vec<(u32, u32)> = found
        .iter()
        .map(|(&code, &(w, available))| (code, available.unwrap_or(w)))
        .collect();
    rows.sort_unstable();
    if let Some(path) = std::env::var_os("VARCHA_BLESS") {
        let mut text = String::from(HEADER);
        for &(_, word) in &rows {
            let bytes = word.to_le_bytes();
            let (i, _) = decode(FULL, &bytes, 0, State::default(), true).unwrap();
            text.push('\n');
            text.push_str(&row(&i, word));
        }
        text.push('\n');
        std::fs::write(path, text).unwrap();
        return;
    }
    assert_eq!(rows.len(), expected.len());
    for (code, word) in rows {
        assert_eq!(expected[&code].word, word, "{code:08x}");
    }
}

/// Implicit-state facts derived from Varcha's queries. None where the
/// category is unknown or the query does not express the fact.
#[derive(Clone, Copy, Debug, Default)]
struct Facts {
    nzcv_read: bool,
    nzcv_write: bool,
    fpcr: Option<bool>,
    fpexc: Option<bool>,
    fpmr: Option<bool>,
    ffr_read: Option<bool>,
    ffr_write: Option<bool>,
    load: Option<bool>,
    store: Option<bool>,
}

fn facts(i: &Instruction<'_>) -> Facts {
    let a = audit(i).unwrap();
    let e = i.effects;
    let mut f = Facts {
        nzcv_read: e.read != 0,
        nzcv_write: e.written | e.cleared | e.set | e.undefined != 0,
        ..Facts::default()
    };
    match a.fp_status {
        Coverage::None | Coverage::Known(Source::Saturation) => {
            f.fpcr = Some(false);
            f.fpexc = Some(false);
            f.fpmr = Some(false);
        }
        Coverage::Known(source @ (Source::FpControls | Source::SveFp | Source::SmeFp)) => {
            let c = match source {
                Source::SveFp => sve::fp_controls(i),
                Source::SmeFp => sme::fp_controls(i),
                _ => simd::fp_controls(i),
            }
            .unwrap();
            f.fpcr = Some(c.fpcr_read != simd::scalar::FpcrRead::Never);
            f.fpexc = Some(c.fpsr_may_set != Some(0));
            f.fpmr = Some(c.fpmr_read != 0);
        }
        Coverage::Known(Source::FpAtomic) => {
            let c = fpatomic::info(i).unwrap();
            f.fpcr = Some(c.reads_fpcr);
            f.fpexc = Some(c.writes_fpsr);
            f.fpmr = Some(false);
        }
        _ => {}
    }
    match a.predicates {
        Coverage::None => {
            f.ffr_read = Some(false);
            f.ffr_write = Some(false);
        }
        Coverage::Known(Source::Sve) => {
            let s = sve::info(i).unwrap();
            f.ffr_read = Some(s.ffr_read);
            f.ffr_write = Some(s.ffr_written);
        }
        Coverage::Known(_) => {
            f.ffr_read = Some(false);
            f.ffr_write = Some(false);
        }
        Coverage::Unknown(_) => {}
    }
    let slot = i
        .operands()
        .iter()
        .position(|o| matches!(o, varcha_core::Operand::Mem(_)));
    let (load, store) = match a.memory {
        Coverage::None => (Some(false), Some(false)),
        Coverage::Known(Source::Load) => {
            let l = load::effects(i).unwrap();
            (Some(l.read_bytes > 0), Some(l.written_bytes > 0))
        }
        Coverage::Known(Source::Mops) => {
            let m = mops::info(i).unwrap();
            (Some(m.reads_data), Some(m.writes_data || m.writes_tags))
        }
        Coverage::Known(Source::Apple) => {
            let m = apple::operation(i).unwrap().effects().memory;
            (
                Some(m == Some(apple::Access::Load)),
                Some(m == Some(apple::Access::Store)),
            )
        }
        Coverage::Known(_) => {
            let s = slot.unwrap();
            (Some(e.reads & 1 << s != 0), Some(e.writes & 1 << s != 0))
        }
        Coverage::Unknown(_) => (None, None),
    };
    f.load = load;
    f.store = store;
    f
}

fn llvm_facts(words: &[u32]) -> Vec<String> {
    let records = std::env::var_os("VARCHA_LLVM_RECORDS").expect("VARCHA_LLVM_RECORDS");
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/a64_inventory/effects.py");
    let mut child = std::process::Command::new("python")
        .args(["-I", "-B"])
        .arg(script)
        .arg(records)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let input: String = words.iter().map(|w| format!("{w:08x}\n")).collect();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || {
        use std::io::Write;
        stdin.write_all(input.as_bytes())
    });
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(String::from)
        .collect()
}

fn inventory_words() -> Vec<u32> {
    let Some(source) = std::env::var_os("VARCHA_AARCHMRS") else {
        return Vec::new();
    };
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/a64_inventory/inventory.py");
    let output = std::process::Command::new("python")
        .args(["-I", "-B"])
        .arg(script)
        .arg(source)
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|l| u32::from_str_radix(&l[..8], 16).unwrap())
        .collect()
}

/// Compare implicit NZCV, FPCR, FPMR, FFR, FP exception and memory facts
/// with LLVM 21.1.0 TableGen records for every ledger representative and,
/// with VARCHA_AARCHMRS set, every corroborated inventory input.
#[test]
#[ignore = "requires llvm-mc 21.1.0 and VARCHA_LLVM_RECORDS from llvm-tblgen 21.1.0"]
fn llvm_implicit_state() {
    let mut words: Vec<u32> = ledger().values().map(|e| e.word).collect();
    words.extend(inventory_words());
    words.sort_unstable();
    words.dedup();
    let lines = llvm_facts(&words);
    assert_eq!(lines.len(), words.len());
    let names = [
        "nzcv-read",
        "nzcv-write",
        "fpcr-read",
        "fp-exceptions",
        "fpmr-read",
        "ffr-read",
        "ffr-write",
        "load",
        "store",
    ];
    let mut tally = [[0usize; 3]; 9];
    let mut differences: std::collections::BTreeMap<String, (usize, u32)> = Default::default();
    let mut unnamed = 0;
    let mut streaming: std::collections::BTreeMap<(&str, String), usize> = Default::default();
    for (&w, line) in words.iter().zip(&lines) {
        let f: Vec<&str> = line.split(' ').collect();
        assert_eq!(u32::from_str_radix(f[0], 16).unwrap(), w);
        if f[1] == "-" {
            unnamed += 1;
            continue;
        }
        let bytes = w.to_le_bytes();
        let (i, _) = decode(FULL, &bytes, 0, State::default(), true).unwrap();
        let v = facts(&i);
        let defs: Vec<&str> = f[2].split(',').collect();
        let uses: Vec<&str> = f[3].split(',').collect();
        let bit = |s: &str| match s {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        };
        let pairs = [
            (Some(v.nzcv_read), Some(uses.contains(&"NZCV"))),
            (Some(v.nzcv_write), Some(defs.contains(&"NZCV"))),
            (v.fpcr, Some(uses.contains(&"FPCR"))),
            (v.fpexc, bit(f[6])),
            (v.fpmr, Some(uses.contains(&"FPMR"))),
            (v.ffr_read, Some(uses.contains(&"FFR"))),
            (v.ffr_write, Some(defs.contains(&"FFR"))),
            (v.load, bit(f[4])),
            (v.store, bit(f[5])),
        ];
        // Streaming SVE legality of SIMD&FP forms against LLVM predicates.
        let ours = match simd::streaming(&i) {
            Some(simd::Streaming::Legal) => "legal",
            Some(simd::Streaming::RequiresFa64) => "fa64",
            None if simd::effects(&i).is_some() => "unresolved",
            None => "",
        };
        if !ours.is_empty() {
            *streaming.entry((ours, f[7].to_owned())).or_default() += 1;
            // LLVM's NEON predicate marks Advanced SIMD that needs FA64 in
            // Streaming SVE mode. Its streaming-safe and scalar FP
            // predicates mark legal instructions. Neither may contradict.
            assert!(
                !matches!((ours, f[7]), ("legal", "neon") | ("fa64", "safe" | "fp")),
                "{line} {ours}"
            );
        }
        for (k, (ours, theirs)) in pairs.into_iter().enumerate() {
            let (Some(ours), Some(theirs)) = (ours, theirs) else {
                continue;
            };
            let column = match (ours, theirs) {
                (true, false) => 1,
                (false, true) => 2,
                _ => 0,
            };
            tally[k][column] += 1;
            if column != 0 {
                let side = if column == 1 { "varcha" } else { "llvm" };
                let key = format!("{} {side} {} {}", names[k], f[1], i.mnemonic);
                differences.entry(key).or_insert((0, w)).0 += 1;
            }
        }
    }
    let mut classes: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
        Default::default();
    for (key, (count, w)) in &differences {
        println!("{key} x{count} e.g. {w:08x}");
        let f: Vec<&str> = key.split(' ').collect();
        classes
            .entry(format!("{} {}", f[0], f[1]))
            .or_default()
            .insert(f[3].to_owned());
    }
    println!("{} words, {unnamed} without an LLVM opcode", words.len());
    println!("streaming (varcha, llvm): {streaming:?}");
    for (name, t) in names.iter().zip(tally) {
        println!(
            "{name}: agree {} varcha-only {} llvm-only {}",
            t[0], t[1], t[2]
        );
    }
    // Every difference falls in a reviewed class. EFFECTS.md gives the
    // Arm rule for each. A new mnemonic in any class needs review.
    let reviewed: Vec<(&str, &str)> = REVIEWED.to_vec();
    let actual: Vec<(String, String)> = classes
        .iter()
        .map(|(k, v)| (k.clone(), v.iter().cloned().collect::<Vec<_>>().join(" ")))
        .collect();
    for ((k, v), (rk, rv)) in actual.iter().zip(&reviewed) {
        assert_eq!((k.as_str(), v.as_str()), (*rk, *rv));
    }
    assert_eq!(actual.len(), reviewed.len());
    if std::env::var_os("VARCHA_AARCHMRS").is_some() {
        assert_eq!((words.len(), unnamed), (50567, 567));
        let counts: Vec<_> = streaming
            .iter()
            .map(|((a, b), n)| (*a, b.as_str(), *n))
            .collect();
        assert_eq!(
            counts,
            [
                ("fa64", "-", 845),
                ("fa64", "neon", 7429),
                ("legal", "-", 882),
                ("legal", "fp", 2560),
                ("legal", "safe", 12),
                ("unresolved", "-", 1440),
                ("unresolved", "neon", 916),
                ("unresolved", "safe", 468),
            ]
        );
        assert_eq!(
            tally,
            [
                [49913, 26, 61],
                [49968, 4, 28],
                [42845, 6110, 20],
                [46341, 2411, 223],
                [48975, 0, 0],
                [50000, 0, 0],
                [50000, 0, 0],
                [20735, 0, 962],
                [19432, 0, 201],
            ]
        );
    }
}

/// Reviewed differences from LLVM 21.1.0, by property and the side that
/// reports the fact. See EFFECTS.md for the Arm rule behind each class.
const REVIEWED: [(&str, &str); 10] = [
    (
        "fp-exceptions llvm",
        "bfdot bfmmla fdot scvtf sqdmulh sqrdmulh ucvtf",
    ),
    (
        "fp-exceptions varcha",
        concat!(
            "bf1cvt bf1cvtl bf1cvtl2 bf1cvtlt bf2cvt bf2cvtl bf2cvtl2 bf2cvtlt bfcvt bfcvtn ",
            "bfmlal bfmlsl f1cvt f1cvtl f1cvtl2 f1cvtlt f2cvt f2cvtl f2cvtl2 f2cvtlt fadd ",
            "famax famin fclamp fcvt fcvtl fcvtn fcvtn2 fcvtnb fcvtnt fcvtzs fcvtzu fdot fmax ",
            "fmaxnm fmin fminnm fmla fmlal fmls fmlsl fmop4a fmop4s fmopa fmops fmul frinta ",
            "frintm frintn frintp fscale fsub ftmopa fvdot scvtf ucvtf"
        ),
    ),
    ("fpcr-read llvm", "sqdmulh sqrdmulh"),
    (
        "fpcr-read varcha",
        concat!(
            "bfcvt bfcvtn bfcvtnt bfdot bfmlal bfmlalb bfmlalt bfmlsl bfmlslb bfmlslt bfmmla ",
            "bfvdot fabd fabs facge facgt fadd fadda faddp faddqv faddv famax famin fcadd ",
            "fccmp fccmpe fclamp fcmeq fcmge fcmgt fcmla fcmle fcmlt fcmne fcmuo fcvt fcvtl ",
            "fcvtlt fcvtn fcvtnt fcvtx fcvtxnt fcvtzs fcvtzu fdiv fdivr fdot fmad fmax fmaxnm ",
            "fmaxnmp fmaxnmqv fmaxnmv fmaxp fmaxqv fmaxv fmin fminnm fminnmp fminnmqv fminnmv ",
            "fminp fminqv fminv fmla fmlal fmlalb fmlalt fmls fmlsl fmlslb fmlslt fmmla fmopa ",
            "fmops fmsb fmul fmulx fneg fnmad fnmla fnmls fnmsb frecpe frecps frecpx frint32x ",
            "frint32z frint64x frint64z frinta frinti frintm frintn frintp frintx frintz ",
            "frsqrte frsqrts fscale fsqrt fsub fsubr ftmad ftsmul ftssel fvdot ldbfadd ",
            "ldbfadda ldbfaddal ldbfaddl ldbfmax ldbfmaxa ldbfmaxal ldbfmaxl ldbfmaxnm ",
            "ldbfmaxnma ldbfmaxnmal ldbfmaxnml ldbfmin ldbfmina ldbfminal ldbfminl ldbfminnm ",
            "ldbfminnma ldbfminnmal ldbfminnml ldfadd ldfadda ldfaddal ldfaddl ldfmax ldfmaxa ",
            "ldfmaxal ldfmaxl ldfmaxnm ldfmaxnma ldfmaxnmal ldfmaxnml ldfmin ldfmina ldfminal ",
            "ldfminl ldfminnm ldfminnma ldfminnmal ldfminnml scvtf stbfadd stbfaddl stbfmax ",
            "stbfmaxl stbfmaxnm stbfmaxnml stbfmin stbfminl stbfminnm stbfminnml stfadd ",
            "stfaddl stfmax stfmaxl stfmaxnm stfmaxnml stfmin stfminl stfminnm stfminnml ",
            "ucvtf"
        ),
    ),
    (
        "load llvm",
        concat!(
            "bf1cvt bf1cvtl bf1cvtl2 bf1cvtlt bf2cvt bf2cvtl bf2cvtl2 bf2cvtlt bfcvt bfcvtn ",
            "clrex f1cvt f1cvtl f1cvtl2 f1cvtlt f2cvt f2cvtl f2cvtl2 f2cvtlt fcvt fcvtn ",
            "fcvtn2 fcvtnb fcvtnt fdot fmlalb fmlallbb fmlallbt fmlalltb fmlalltt fmlalt hint ",
            "mov movaz nop sev sevl stltxr stlxp stlxr stlxrb stlxrh stxp stxr stxrb stxrh ",
            "wfe wfi yield"
        ),
    ),
    (
        "nzcv-read llvm",
        "b bc ccmn ccmp csel csinc csinv csneg fccmp fccmpe fcsel rmif setf16 setf8",
    ),
    ("nzcv-read varcha", "ctermeq ctermne"),
    ("nzcv-write llvm", "mrs msr rmif smstart smstop"),
    ("nzcv-write varcha", "drps eret eretaa eretab"),
    (
        "store llvm",
        concat!(
            "clrex hint ldatxr ldaxp ldaxr ldaxrb ldaxrh ldxp ldxr ldxrb ldxrh nop sev sevl ",
            "wfe wfi yield"
        ),
    ),
];

/// Observed FPSR exception flags of SVE floating-point words on QEMU TCG
/// must lie within `sve::fp_controls`. Uses every ledger representative
/// and, with VARCHA_AARCHMRS set, every inventory word whose FP status
/// comes from that query.
#[test]
#[ignore = "requires qemu-system-aarch64, llvm-mc and ld.lld on PATH"]
fn qemu_sve_fp_status() {
    let mut words: Vec<u32> = ledger().values().map(|e| e.word).collect();
    words.extend(inventory_words());
    words.sort_unstable();
    words.dedup();
    let words: Vec<u32> = words
        .into_iter()
        .filter(|w| {
            let bytes = w.to_le_bytes();
            let (i, _) = decode(FULL, &bytes, 0, State::default(), true).unwrap();
            audit(&i).unwrap().fp_status == Coverage::Known(Source::SveFp)
        })
        .collect();
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/a64_inventory/qemu_scalable.py");
    let mut child = std::process::Command::new("python")
        .args(["-I", "-B"])
        .arg(script)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let input: String = words.iter().map(|w| format!("{w:08x}\n")).collect();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || {
        use std::io::Write;
        stdin.write_all(input.as_bytes())
    });
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut observed: HashMap<u32, u8> = HashMap::new();
    let (mut runs, mut undefined) = (0, std::collections::BTreeSet::new());
    for line in String::from_utf8(output.stdout).unwrap().lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let w = u32::from_str_radix(f[0], 16).unwrap();
        if f[2] == "undefined" {
            undefined.insert(w);
            continue;
        }
        let flags: u8 = f[2].parse().unwrap();
        let bytes = w.to_le_bytes();
        let (i, _) = decode(FULL, &bytes, 0, State::default(), true).unwrap();
        let predicted = sve::fp_controls(&i).unwrap().fpsr_may_set.unwrap();
        assert_eq!(
            flags & !predicted,
            0,
            "{line} {} predicted {predicted:02x}",
            i.mnemonic
        );
        *observed.entry(w).or_default() |= flags;
        runs += 1;
    }
    let mut exact = 0;
    let mut forms = std::collections::BTreeSet::new();
    for (&w, &flags) in &observed {
        let bytes = w.to_le_bytes();
        let (i, _) = decode(FULL, &bytes, 0, State::default(), true).unwrap();
        exact += usize::from(flags == sve::fp_controls(&i).unwrap().fpsr_may_set.unwrap());
        forms.insert(i.code);
    }
    println!(
        "{} words, {} executed in {} forms, {} undefined on QEMU, {runs} runs, {exact} reached every predicted flag",
        words.len(),
        observed.len(),
        forms.len(),
        undefined.len()
    );
    if std::env::var_os("VARCHA_AARCHMRS").is_some() {
        assert_eq!(
            (
                words.len(),
                observed.len(),
                forms.len(),
                undefined.len(),
                runs,
                exact
            ),
            (3137, 2289, 365, 848, 109872, 1208)
        );
    }
}
