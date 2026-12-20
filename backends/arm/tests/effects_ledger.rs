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
const GAPS: [Gap; 5] = [
    Gap::Exception,
    Gap::SystemOperation,
    Gap::Hint,
    Gap::Vendor,
    Gap::Unclassified,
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
            assert_ne!(a.get(c), Coverage::Unknown(Gap::Unclassified), "{line}");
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
    assert_eq!(complete, 7620);
    assert_eq!(
        totals,
        [
            [12, 7619, 17],
            [5695, 1950, 3],
            [7112, 536, 0],
            [5480, 2160, 8],
            [5645, 2003, 0],
            [1631, 6017, 0],
        ]
    );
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

/// Whether the corroborated inventory is available: from the pinned AARCHMRS
/// file and LLVM MC (`VARCHA_AARCHMRS`), or from a saved list that
/// reproduces its order digest (`VARCHA_A64_INVENTORY`), such as the
/// equality oracle's inventory.txt.
fn inventory_present() -> bool {
    std::env::var_os("VARCHA_AARCHMRS").is_some()
        || std::env::var_os("VARCHA_A64_INVENTORY").is_some()
}

fn inventory_words() -> Vec<u32> {
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/a64_inventory/inventory.py");
    let mut command = std::process::Command::new("python");
    command.args(["-I", "-B"]).arg(script);
    if let Some(saved) = std::env::var_os("VARCHA_A64_INVENTORY") {
        command.arg("--saved").arg(saved);
    } else if let Some(source) = std::env::var_os("VARCHA_AARCHMRS") {
        command.arg(source);
    } else {
        return Vec::new();
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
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
            Some(simd::Streaming::RequiresFa64OrFprcvt) => "fa64-fprcvt",
            None if simd::effects(&i).is_some() => "unresolved",
            None => "",
        };
        if !ours.is_empty() {
            *streaming.entry((ours, f[7].to_owned())).or_default() += 1;
            // LLVM's streaming predicates must agree except for the four
            // published Arm 2026-03 ASL cases where LLVM 21.1.0 differs:
            // FJCVTZS calls AArch64_CheckFPAdvSIMDEnabled(), SIMD&FP LDAPUR/
            // STLUR call AArch64_CheckFPAdvSIMDEnabled(), FEAT_FPRCVT/LSUI/
            // LSFE call AArch64_CheckFPEnabled(), and the 12 scalar AdvSIMD
            // integer/FP conversions are gated on FEAT_FPRCVT, not SME2p2.
            let asl_deviation = match (ours, f[7]) {
                ("fa64", "fp") => i.mnemonic == "fjcvtzs",
                ("fa64", "safe") => {
                    matches!(i.mnemonic, "ldapur" | "stlur") && ordered::Form::of(&i).is_some()
                }
                ("legal", "neon") => {
                    simd::scalar::status(&i).is_some_and(|s| s.options & FPRCVT != 0)
                        || lsui::Form::of(&i).is_some()
                        || fpatomic::Form::of(&i).is_some()
                }
                ("fa64-fprcvt", "safe" | "sme2p2") => {
                    matches!(i.code >> 24, 0x5e | 0x7e)
                        && matches!(
                            i.mnemonic,
                            "scvtf"
                                | "ucvtf"
                                | "fcvtzs"
                                | "fcvtzu"
                                | "fcvtas"
                                | "fcvtau"
                                | "fcvtms"
                                | "fcvtmu"
                                | "fcvtns"
                                | "fcvtnu"
                                | "fcvtps"
                                | "fcvtpu"
                        )
                }
                ("unresolved", _)
                | ("legal", "sme2p2")
                | ("fa64", "sme2p2")
                | ("fa64-fprcvt", _) => false,
                _ => true,
            };
            assert!(asl_deviation, "{line} {ours} {}", i.mnemonic);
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
    if inventory_present() {
        assert_eq!((words.len(), unnamed), (50567, 567));
        let counts: Vec<_> = streaming
            .iter()
            .map(|((a, b), n)| (*a, b.as_str(), *n))
            .collect();
        assert_eq!(
            counts,
            [
                ("fa64", "-", 845),
                ("fa64", "fp", 12),
                ("fa64", "neon", 7681),
                ("fa64-fprcvt", "safe", 200),
                ("fa64-fprcvt", "sme2p2", 100),
                ("legal", "-", 2322),
                ("legal", "fp", 2548),
                ("legal", "neon", 664),
                ("legal", "safe", 180),
            ]
        );
        assert_eq!(
            tally,
            [
                [49913, 26, 61],
                [49968, 4, 28],
                [43083, 6871, 20],
                [48418, 1333, 223],
                [49974, 0, 0],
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
            "bf1cvt bf1cvtl bf1cvtl2 bf1cvtlt bf2cvt bf2cvtl bf2cvtl2 bf2cvtlt bfclamp bfcvt ",
            "bfcvtn bfmax bfmaxnm bfmin bfminnm bfmul bfscale f1cvt f1cvtl f1cvtl2 f1cvtlt f2cvt ",
            "f2cvtl f2cvtl2 f2cvtlt famax famin fclamp fcvt fcvtl fcvtn fcvtn2 fcvtnb fcvtnt ",
            "fcvtzs fcvtzu fmax fmaxnm fmin fminnm fmul frinta frintm frintn frintp fscale ",
            "scvtf ucvtf",
        ),
    ),
    ("fpcr-read llvm", "sqdmulh sqrdmulh"),
    (
        "fpcr-read varcha",
        concat!(
            "bfadd bfclamp bfcvt bfcvtn bfcvtnt bfdot bfmax bfmaxnm bfmin bfminnm bfmla ",
            "bfmlal bfmlalb bfmlalt bfmls bfmlsl bfmlslb bfmlslt bfmmla bfmopa bfmops bfmul ",
            "bfscale bfsub bfvdot fabd fabs facge facgt fadd fadda faddp faddqv faddv famax famin ",
            "fcadd fccmp fccmpe fclamp fcmeq fcmge fcmgt fcmla fcmle fcmlt fcmne fcmuo fcvt ",
            "fcvtl fcvtlt fcvtn fcvtnt fcvtx fcvtxnt fcvtzs fcvtzu fdiv fdivr fdot flogb fmad ",
            "fmax fmaxnm fmaxnmp fmaxnmqv fmaxnmv fmaxp fmaxqv fmaxv fmin fminnm fminnmp ",
            "fminnmqv fminnmv fminp fminqv fminv fmla fmlal fmlalb fmlalt fmls fmlsl fmlslb ",
            "fmlslt fmmla fmopa fmops fmsb fmul fmulx fneg fnmad fnmla fnmls fnmsb frecpe ",
            "frecps frecpx frint32x frint32z frint64x frint64z frinta frinti frintm frintn ",
            "frintp frintx frintz frsqrte frsqrts fscale fsqrt fsub fsubr ftmad ftsmul ftssel ",
            "fvdot ldbfadd ldbfadda ldbfaddal ldbfaddl ldbfmax ldbfmaxa ldbfmaxal ldbfmaxl ",
            "ldbfmaxnm ldbfmaxnma ldbfmaxnmal ldbfmaxnml ldbfmin ldbfmina ldbfminal ldbfminl ",
            "ldbfminnm ldbfminnma ldbfminnmal ldbfminnml ldfadd ldfadda ldfaddal ldfaddl ",
            "ldfmax ldfmaxa ldfmaxal ldfmaxl ldfmaxnm ldfmaxnma ldfmaxnmal ldfmaxnml ldfmin ",
            "ldfmina ldfminal ldfminl ldfminnm ldfminnma ldfminnmal ldfminnml scvtf stbfadd ",
            "stbfaddl stbfmax stbfmaxl stbfmaxnm stbfmaxnml stbfmin stbfminl stbfminnm ",
            "stbfminnml stfadd stfaddl stfmax stfmaxl stfmaxnm stfmaxnml stfmin stfminl ",
            "stfminnm stfminnml ucvtf",
        ),
    ),
    (
        "load llvm",
        concat!(
            "bf1cvt bf1cvtl bf1cvtl2 bf1cvtlt bf2cvt bf2cvtl bf2cvtl2 bf2cvtlt bfcvt bfcvtn ",
            "clrex f1cvt f1cvtl f1cvtl2 f1cvtlt f2cvt f2cvtl f2cvtl2 f2cvtlt fcvt fcvtn ",
            "fcvtn2 fcvtnb fcvtnt fdot fmlalb fmlallbb fmlallbt fmlalltb fmlalltt fmlalt hint ",
            "mov movaz nop sev sevl stltxr stlxp stlxr stlxrb stlxrh stxp stxr stxrb stxrh ",
            "wfe wfi yield",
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
            "wfe wfi yield",
        ),
    ),
];

/// SVE forms classified on 15 December 2026, after the system-mode run.
/// The user-mode test below covers them.
const LATER_SVE: [&str; 11] = [
    "bfadd", "bfclamp", "bfmax", "bfmaxnm", "bfmin", "bfminnm", "bfmla", "bfmls", "bfmul", "bfsub",
    "flogb",
];

/// Observed FPSR exception flags of SVE floating-point words on QEMU TCG
/// must lie within `sve::fp_controls`. Uses every ledger representative
/// and, with the inventory, every inventory word whose FP status comes
/// from that query, except the [LATER_SVE] forms.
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
                && !LATER_SVE.contains(&i.mnemonic)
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
    if inventory_present() {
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

/// Run a probe script with the given stdin and return its output lines.
fn probe(script: &str, input: String) -> Vec<String> {
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/a64_inventory")
        .join(script);
    let mut child = std::process::Command::new("python")
        .args(["-I", "-B"])
        .arg(script)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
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

/// Ledger representatives and, with the inventory, inventory words, sorted
/// and without duplicates.
fn sample_words() -> Vec<u32> {
    let mut words: Vec<u32> = ledger().values().map(|e| e.word).collect();
    words.extend(inventory_words());
    words.sort_unstable();
    words.dedup();
    words
}

/// Streaming SVE mode legality of every fixed-width SIMD&FP word on QEMU
/// user mode with FEAT_SME_FA64 disabled. QEMU 10.2 implements SME2.1, not
/// SME2.2. A legal classification must run in streaming mode, and the other
/// classifications must trap there but run with FA64 enabled. QEMU's view of
/// the unresolved forms is tallied. Words QEMU does not implement trap
/// outside streaming mode too and are skipped.
#[test]
#[ignore = "requires qemu-aarch64 10.2 and aarch64-linux-gnu-gcc on PATH"]
fn qemu_streaming_legality() {
    let words: Vec<u32> = sample_words()
        .into_iter()
        .filter(|w| {
            let bytes = w.to_le_bytes();
            let (i, _) = decode(FULL, &bytes, 0, State::default(), true).unwrap();
            simd::effects(&i).is_some()
        })
        .collect();
    let input: String = words.iter().map(|w| format!("{w:08x}\n")).collect();
    let lines = probe("qemu_streaming.py", input);
    assert_eq!(lines.len(), words.len());
    let mut tally: std::collections::BTreeMap<(&str, &str), usize> = Default::default();
    let mut forms: std::collections::BTreeMap<(&str, &str), std::collections::BTreeSet<u32>> =
        Default::default();
    let mut unresolved: std::collections::BTreeMap<(&str, &str), usize> = Default::default();
    for (&w, line) in words.iter().zip(&lines) {
        let f: Vec<&str> = line.split(' ').collect();
        assert_eq!(u32::from_str_radix(f[0], 16).unwrap(), w);
        let bytes = w.to_le_bytes();
        let (i, _) = decode(FULL, &bytes, 0, State::default(), true).unwrap();
        let ours = match simd::streaming(&i) {
            Some(simd::Streaming::Legal) => "legal",
            Some(simd::Streaming::RequiresFa64) => "fa64",
            Some(simd::Streaming::RequiresFa64OrFprcvt) => "fa64-fprcvt",
            None => "unresolved",
        };
        let qemu = match (f[1], f[2], f[3]) {
            ("sigill", ..) => "unimplemented",
            (_, "sigill", "sigill") => panic!("{line}: traps with FA64 enabled"),
            (_, "sigill", _) => "illegal",
            _ => "legal",
        };
        *tally.entry((ours, qemu)).or_default() += 1;
        forms.entry((ours, qemu)).or_default().insert(i.code);
        if ours == "unresolved" {
            *unresolved.entry((i.mnemonic, qemu)).or_default() += 1;
        }
        let expected = match ours {
            "legal" => "legal",
            "fa64" | "fa64-fprcvt" => "illegal",
            _ => qemu,
        };
        assert!(qemu == "unimplemented" || qemu == expected, "{line} {ours}");
    }
    for (key, n) in &tally {
        println!("{key:?}: {n} words in {} forms", forms[key].len());
    }
    println!("unresolved: {unresolved:?}");
    assert!(
        unresolved.is_empty(),
        "unresolved forms remain: {unresolved:?}"
    );
    if inventory_present() {
        let counts: Vec<_> = tally
            .iter()
            .map(|(&(a, b), &n)| (a, b, n, forms[&(a, b)].len()))
            .collect();
        assert_eq!(counts, QEMU_STREAMING);
    }
}

/// Classification, QEMU outcome, words and forms of [qemu_streaming_legality].
const QEMU_STREAMING: [(&str, &str, usize, usize); 5] = [
    ("fa64", "illegal", 8011, 1974),
    ("fa64", "unimplemented", 577, 71),
    ("fa64-fprcvt", "illegal", 300, 36),
    ("legal", "legal", 3610, 391),
    ("legal", "unimplemented", 2104, 176),
];

/// Observed FPSR exception flags of every SVE and SME floating-point word
/// whose status `sve::fp_controls` or `sme::fp_controls` reports must lie
/// within the prediction, on QEMU user mode. SME forms run in Streaming SVE
/// mode with ZA enabled.
#[test]
#[ignore = "requires qemu-aarch64 10.2 and aarch64-linux-gnu-gcc on PATH"]
fn qemu_scalable_fp_status() {
    let mut items = Vec::new();
    for w in sample_words() {
        let bytes = w.to_le_bytes();
        let (i, _) = decode(FULL, &bytes, 0, State::default(), true).unwrap();
        match audit(&i).unwrap().fp_status {
            Coverage::Known(Source::SveFp) => items.push((w, "sve")),
            Coverage::Known(Source::SmeFp) => items.push((w, "sme")),
            _ => {}
        }
    }
    let input: String = items
        .iter()
        .map(|(w, m)| format!("{w:08x} {m}\n"))
        .collect();
    let lines = probe("qemu_fpsr.py", input);
    let mut observed: HashMap<u32, u8> = HashMap::new();
    let (mut runs, mut undefined) = (0, std::collections::BTreeSet::new());
    let mut outside: std::collections::BTreeMap<String, (usize, String)> = Default::default();
    let mut deviations: std::collections::BTreeMap<&str, usize> = Default::default();
    for line in &lines {
        let f: Vec<&str> = line.split(' ').collect();
        let w = u32::from_str_radix(f[0], 16).unwrap();
        if f[3] == "sigill" {
            undefined.insert(w);
            continue;
        }
        let flags: u8 = f[3].parse().unwrap();
        let bytes = w.to_le_bytes();
        let (i, _) = decode(FULL, &bytes, 0, State::default(), true).unwrap();
        let predicted = sve::fp_controls(&i)
            .or_else(|| sme::fp_controls(&i))
            .unwrap()
            .fpsr_may_set
            .unwrap();
        let extra = flags & !predicted;
        let fpcr: u64 = f[1].parse().unwrap();
        if QEMU_DEVIATIONS.iter().any(|&(name, bits, more)| {
            name == i.mnemonic && fpcr & bits == bits && extra & !more == 0
        }) {
            *deviations.entry(i.mnemonic).or_default() += usize::from(extra != 0);
        } else if extra != 0 {
            let key = format!("{} fpcr {} extra {extra:02x}", i.mnemonic, f[1]);
            let entry = outside.entry(key).or_insert((0, line.clone()));
            entry.0 += 1;
        }
        *observed.entry(w).or_default() |= flags;
        runs += 1;
    }
    for (key, (n, example)) in &outside {
        println!("outside {key} x{n} e.g. {example}");
    }
    assert!(outside.is_empty());
    println!("QEMU deviations: {deviations:?}");
    // A word either always runs or always traps.
    assert!(observed.keys().all(|w| !undefined.contains(w)));
    let mut exact = 0;
    let mut forms = std::collections::BTreeSet::new();
    let mut sme_forms = std::collections::BTreeSet::new();
    for (&w, &flags) in &observed {
        let bytes = w.to_le_bytes();
        let (i, _) = decode(FULL, &bytes, 0, State::default(), true).unwrap();
        let c = sve::fp_controls(&i)
            .or_else(|| sme::fp_controls(&i))
            .unwrap();
        exact += usize::from(flags == c.fpsr_may_set.unwrap());
        forms.insert(i.code);
        if sme::info(&i).is_some() {
            sme_forms.insert(i.code);
        }
    }
    let counts = (
        items.len(),
        observed.len(),
        forms.len(),
        sme_forms.len(),
        undefined.len(),
        runs,
        exact,
    );
    println!(
        "{} words, {} executed in {} forms ({} SME), {} undefined on QEMU, {} runs, {} reached every predicted flag",
        counts.0, counts.1, counts.2, counts.3, counts.4, counts.5, counts.6
    );
    if inventory_present() {
        assert_eq!(counts, QEMU_FP_STATUS);
        let deviations: Vec<_> = deviations.into_iter().collect();
        assert_eq!(deviations, [("fcvtlt", 184), ("fmaxp", 47), ("fminp", 62)]);
    }
}

/// QEMU 10.2 results outside Arm's pseudocode: the mnemonic, the FPCR bits
/// that must be set and the flags QEMU adds. FPProcessDenorm reports Input
/// Denormal only for single and double precision values, but QEMU also
/// reports a half-precision FCVTLT source when FPCR.AH is 1. With FPCR.AH
/// set, FPMax and FPMin never flush a denormal result, but QEMU's pairwise
/// SVE2 forms flush it under FPCR.FZ and report Underflow and Inexact.
const QEMU_DEVIATIONS: [(&str, u64, u8); 3] = [
    ("fcvtlt", 2, 0x80),
    ("fmaxp", 2 | 1 << 24, 0x18),
    ("fminp", 2 | 1 << 24, 0x18),
];

/// Words, executed words, forms, SME forms, undefined words, runs and
/// exact words of [qemu_scalable_fp_status].
const QEMU_FP_STATUS: (usize, usize, usize, usize, usize, usize, usize) =
    (6878, 4105, 566, 216, 2773, 197040, 3557);

#[test]
fn settled_b2_asl_rules() {
    use simd::{
        Streaming::{Legal, RequiresFa64},
        fpmr,
        scalar::{
            FpcrRead::Always,
            fpsr::{IDC, IOC, IXC, OFC, UFC},
        },
    };
    fn dec(bytes: &[u8; 4]) -> Instruction<'_> {
        decode(FULL, bytes, 0, State::default(), true).unwrap().0
    }
    // Streaming SVE legality from Arm 2026-03 ISA XML.
    for w in [0x3c20_0000u32, 0x7c20_0000, 0xbc20_0000] {
        // FEAT_LSFE floating-point atomics call AArch64_CheckFPEnabled().
        let bytes = w.to_le_bytes();
        let i = dec(&bytes);
        assert_eq!(simd::streaming(&i), Some(Legal), "{w:08x} {}", i.mnemonic);
        assert_eq!(audit(&i).unwrap().matrix, Coverage::None, "{w:08x}");
    }
    for w in [0x1e74_0000u32, 0x1e7c_0000, 0x9ef4_0000, 0x9efc_0000] {
        // FEAT_FPRCVT cross-width conversions call AArch64_CheckFPEnabled().
        let bytes = w.to_le_bytes();
        let i = dec(&bytes);
        assert_eq!(simd::streaming(&i), Some(Legal), "{w:08x} {}", i.mnemonic);
    }
    for w in [0xec80_0000u32, 0xecc0_0001, 0xed00_0000] {
        // FEAT_LSUI unprivileged SIMD&FP pairs call AArch64_CheckFPEnabled().
        let bytes = w.to_le_bytes();
        let i = dec(&bytes);
        assert_eq!(simd::streaming(&i), Some(Legal), "{w:08x} {}", i.mnemonic);
    }
    for w in [
        0x1d00_0800u32,
        0x1d40_0800,
        0x0d01_8400,
        0x0d41_8400,
        0x1e7e_0000,
    ] {
        // FEAT_LRCPC3 SIMD&FP ordered transfers and FJCVTZS call
        // AArch64_CheckFPAdvSIMDEnabled().
        let bytes = w.to_le_bytes();
        let i = dec(&bytes);
        assert_eq!(
            simd::streaming(&i),
            Some(RequiresFa64),
            "{w:08x} {}",
            i.mnemonic
        );
    }
    // All 36 single-width scalar AdvSIMD conversions are gated on FA64 || FEAT_FPRCVT.
    assert!(
        !LEDGER
            .lines()
            .skip(1)
            .any(|line| line.ends_with("|?streaming"))
    );
    let mut fprcvt_gated = std::collections::BTreeSet::new();
    let mut fprcvt_count = 0usize;
    for line in LEDGER.lines().skip(1) {
        let word = u32::from_str_radix(&line[9..17], 16).unwrap();
        let bytes = word.to_le_bytes();
        let i = dec(&bytes);
        if simd::streaming(&i) == Some(simd::Streaming::RequiresFa64OrFprcvt) {
            assert!(matches!(i.code >> 24, 0x5e | 0x7e), "{word:08x}");
            assert!(audit(&i).unwrap().complete(), "{word:08x}");
            fprcvt_gated.insert(i.mnemonic);
            fprcvt_count += 1;
        }
    }
    assert_eq!(fprcvt_count, 36);
    assert_eq!(
        fprcvt_gated.into_iter().collect::<Vec<_>>(),
        [
            "fcvtas", "fcvtau", "fcvtms", "fcvtmu", "fcvtns", "fcvtnu", "fcvtps", "fcvtpu",
            "fcvtzs", "fcvtzu", "scvtf", "ucvtf",
        ]
    );
    // CHKFEAT X16 reads and writes X16 in scalar64::info while HINT stays a Gap::Hint in audit().
    let chkfeat_bytes = 0xd503_251fu32.to_le_bytes();
    let chkfeat = dec(&chkfeat_bytes);
    let chkfeat_info = scalar64::info(&chkfeat).unwrap();
    assert_eq!(
        (chkfeat_info.x_read, chkfeat_info.x_written),
        (1 << 16, 1 << 16)
    );
    assert_eq!(
        audit(&chkfeat).unwrap().registers,
        Coverage::Unknown(Gap::Hint)
    );
    // Scalable FP status: BFSCALE, non-widening vs widening BFMMLA, and BF16->FP8.
    let bf16_all = IOC | IDC | OFC | UFC | IXC;
    for w in [0x6509_8000u32, 0x64e0_e000] {
        let bytes = w.to_le_bytes();
        let i = dec(&bytes);
        let c = sve::fp_controls(&i).unwrap();
        assert_eq!(
            (c.fpcr_read, c.fpsr_may_set, c.fpmr_read),
            (Always, Some(bf16_all), 0)
        );
    }
    // Widening BFMMLA (dst=32, src=16) consults FPCR.EBF and reports no exception.
    let wide_bytes = 0x6460_e400u32.to_le_bytes();
    let wide = sve::fp_controls(&dec(&wide_bytes)).unwrap();
    assert_eq!(
        (wide.fpcr_read, wide.fpsr_may_set, wide.fpmr_read),
        (Always, Some(0), 0)
    );
    for w in [0xc120_a180u32, 0xc120_a980, 0xc120_b180, 0xc120_b980] {
        let bytes = w.to_le_bytes();
        let i = dec(&bytes);
        let c = sme::fp_controls(&i).unwrap();
        assert_eq!(
            (c.fpcr_read, c.fpsr_may_set, c.fpmr_read),
            (Always, Some(bf16_all), 0)
        );
    }
    // BFConvertFP8 -> FPConvertFP8{8, 32}: no IDC, full 8-bit FPMR.NSCALE.
    let bf8_fpmr = fpmr::NSCALE | fpmr::OSC | fpmr::OSM | fpmr::F8D;
    let sve_bf8_bytes = 0x650a_3800u32.to_le_bytes();
    let sve_bf8 = sve::fp_controls(&dec(&sve_bf8_bytes)).unwrap();
    assert_eq!(
        (sve_bf8.fpcr_read, sve_bf8.fpsr_may_set, sve_bf8.fpmr_read),
        (Always, Some(IOC | OFC | UFC | IXC), bf8_fpmr)
    );
    let sme_bf8_bytes = 0xc164_e000u32.to_le_bytes();
    let sme_bf8 = sme::fp_controls(&dec(&sme_bf8_bytes)).unwrap();
    assert_eq!(
        (sme_bf8.fpcr_read, sme_bf8.fpsr_may_set, sme_bf8.fpmr_read),
        (Always, Some(IOC | OFC | UFC | IXC), bf8_fpmr)
    );
}
