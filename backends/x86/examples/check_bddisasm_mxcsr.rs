//! Compare the SIMD floating-point exceptions of `mxcsr` with the bddisasm
//! instruction tables, mnemonic by mnemonic.
//!
//! ```sh
//! cargo run --frozen --release -p varcha-x86 --all-features --example check_bddisasm_mxcsr -- \
//!     <bddisasm>/isagenerator/instructions [--list]
//! ```
//!
//! bddisasm (v3.1.2, 8d4420c, the bddisasm worker of the D1 fuzzer) lists
//! for each encoding the SIMD floating-point exceptions it may raise, its
//! `x:` field, which the isagenerator README describes as the exceptions
//! that may be generated and the MXCSR flags accessed, and its EVEX
//! exception class (`e:`). The `table_*.dat` files are read as text. Every
//! form of the default profile in the three modes and of the Knights Corner
//! profile is built as a register and a memory representative.
//! Representatives with EVEX embedded rounding or SAE are skipped, since
//! they raise nothing by construction. A mnemonic is compared when `mxcsr`
//! reports a use for it, `audit` reports the `mxcsr-class` gap or bddisasm
//! lists an exception. The union of `mxcsr`'s exception sets over its forms
//! is compared with the union of bddisasm's `x:` sets over its encodings.
//! bddisasm keeps the AVX10.2 names from before the renaming that LLVM 21,
//! XED and Varcha use. `RENAMED` maps them explicitly.
//!
//! Every difference must fall in a reviewed class of `VERDICTS`, and every
//! class must still occur. `--list` prints one line per compared mnemonic.
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::{env, fs};

/// bddisasm `x:` tokens in `mxcsr`'s bit order.
const TOKENS: [(&str, u8); 6] = [
    ("IE", 1),
    ("DE", 2),
    ("ZE", 4),
    ("OE", 8),
    ("UE", 16),
    ("PE", 32),
];

/// bddisasm names of AVX10.2 forms that LLVM 21, XED 65b44abb and Varcha
/// spell differently.
const RENAMED: [(&str, &str); 42] = [
    ("vaddnepbf16", "vaddbf16"),
    ("vsubnepbf16", "vsubbf16"),
    ("vmulnepbf16", "vmulbf16"),
    ("vdivnepbf16", "vdivbf16"),
    ("vsqrtnepbf16", "vsqrtbf16"),
    ("vmaxpbf16", "vmaxbf16"),
    ("vminpbf16", "vminbf16"),
    ("vminmaxnepbf16", "vminmaxbf16"),
    ("vcmppbf16", "vcmpbf16"),
    ("vcomsbf16", "vcomisbf16"),
    ("vfpclasspbf16", "vfpclassbf16"),
    ("vgetexppbf16", "vgetexpbf16"),
    ("vgetmantpbf16", "vgetmantbf16"),
    ("vrcppbf16", "vrcpbf16"),
    ("vrsqrtpbf16", "vrsqrtbf16"),
    ("vreducenepbf16", "vreducebf16"),
    ("vrndscalenepbf16", "vrndscalebf16"),
    ("vscalefpbf16", "vscalefbf16"),
    ("vfmadd132nepbf16", "vfmadd132bf16"),
    ("vfmadd213nepbf16", "vfmadd213bf16"),
    ("vfmadd231nepbf16", "vfmadd231bf16"),
    ("vfmsub132nepbf16", "vfmsub132bf16"),
    ("vfmsub213nepbf16", "vfmsub213bf16"),
    ("vfmsub231nepbf16", "vfmsub231bf16"),
    ("vfnmadd132nepbf16", "vfnmadd132bf16"),
    ("vfnmadd213nepbf16", "vfnmadd213bf16"),
    ("vfnmadd231nepbf16", "vfnmadd231bf16"),
    ("vfnmsub132nepbf16", "vfnmsub132bf16"),
    ("vfnmsub213nepbf16", "vfnmsub213bf16"),
    ("vfnmsub231nepbf16", "vfnmsub231bf16"),
    ("vcvtne2ph2bf8", "vcvt2ph2bf8"),
    ("vcvtne2ph2bf8s", "vcvt2ph2bf8s"),
    ("vcvtne2ph2hf8", "vcvt2ph2hf8"),
    ("vcvtne2ph2hf8s", "vcvt2ph2hf8s"),
    ("vcvtneph2bf8", "vcvtph2bf8"),
    ("vcvtneph2bf8s", "vcvtph2bf8s"),
    ("vcvtneph2hf8", "vcvtph2hf8"),
    ("vcvtneph2hf8s", "vcvtph2hf8s"),
    ("vcvtnebf162ibs", "vcvtbf162ibs"),
    ("vcvtnebf162iubs", "vcvtbf162iubs"),
    ("vcvttnebf162ibs", "vcvttbf162ibs"),
    ("vcvttnebf162iubs", "vcvttbf162iubs"),
];

/// AVX10.2 FP8 conversions with bddisasm's pre-renaming exception lists.
const FP8: [&str; 12] = [
    "vcvt2ph2bf8",
    "vcvt2ph2bf8s",
    "vcvt2ph2hf8",
    "vcvt2ph2hf8s",
    "vcvtbiasph2bf8s",
    "vcvtbiasph2hf8",
    "vcvtbiasph2hf8s",
    "vcvtph2bf8",
    "vcvtph2bf8s",
    "vcvtph2hf8",
    "vcvtph2hf8s",
    "vcvthf82ph",
];

/// Reviewed difference classes: (mnemonics, Varcha set, bddisasm set,
/// verdict). A set is spelled as in the output, `-` for none.
const VERDICTS: &[(&[&str], &str, &str, &str)] = &[
    (
        &FP8,
        "-",
        "IE|DE|OE|UE|PE",
        "References of different revisions: bddisasm keeps the AVX10.2 names from before the \
         renaming and lists the exceptions for which XED 2025.06.08 listed MXCSR. LLVM 21 and \
         XED 65b44abb give the renamed FP8 conversions no MXCSR use, and Varcha follows them. \
         bddisasm itself lists none for VCVTBIASPH2BF8.",
    ),
    (
        &FP8,
        "-",
        "DE",
        "As above for VCVTHF82PH, which XED 2025.06.08 placed in class E2 and 65b44abb in E4.",
    ),
    (
        &["vcvtne2ps2bf16", "vcvtneps2bf16"],
        "-",
        "IE|DE|OE|UE|PE",
        "Varcha right: bddisasm lists the arithmetic set for the EVEX AVX512_BF16 forms but \
         puts them in class E4 or E4NF, which raise no SIMD floating-point exception, and \
         lists none for the VEX AVX-NE-CONVERT form. LLVM 21 and XED 65b44abb give both no \
         MXCSR use. The VEX form sets no flag and depends on no MXCSR field on the Core Ultra \
         7 265 (tools/check_mxcsr.rs).",
    ),
    (
        &["vscatterdpd", "vscatterdps", "vscatterqpd", "vscatterqps"],
        "-",
        "IE|DE|OE|UE|PE",
        "Varcha right: a scatter stores elements without floating-point computation. LLVM 21 \
         gives no MXCSR use and XED (class E12) no MXCSR attribute.",
    ),
    (
        &["cvtpi2pd"],
        "-",
        "PE",
        "Varcha right: every 32-bit integer is exact in double precision. CVTPI2PD sets no \
         flag and depends on no MXCSR field on the Core Ultra 7 265 (tools/check_mxcsr.rs). \
         LLVM 21 gives no MXCSR use and XED's class MMX_NOFP raises no floating-point \
         exception.",
    ),
    (
        &["vcvtph2pd"],
        "IE|DE",
        "IE|PE",
        "Varcha right on PE: half to double precision is exact. bddisasm gives IE and DE to \
         the other half-precision widenings VCVTPH2PSX, VCVTSH2SS and VCVTSH2SD.",
    ),
    (
        &["vcvtusi2sh"],
        "OE|PE",
        "IE|PE",
        "Varcha right: an integer source has no invalid operand, and an unsigned source can \
         exceed 65504. bddisasm gives OE and PE to VCVTSI2SH and to the other conversions of \
         integers wider than a signed word to half precision.",
    ),
    (
        &["vfrczpd", "vfrczps", "vfrczsd", "vfrczss"],
        "IE|DE|UE|PE",
        "-",
        "Varcha right: AMD64 APM Vol. 4 (26568 rev. 3.18, pp. 659-666) specifies IE, DE, UE and \
         PE, with MXCSR.RC, DAZ and FZ. bddisasm's XOP table lists no exceptions on any XOP \
         floating-point form; XED 65b44abb marks MXCSR.",
    ),
];

fn set_text(bits: u8) -> String {
    let names: Vec<&str> = TOKENS
        .iter()
        .filter(|(_, b)| bits & b != 0)
        .map(|(n, _)| *n)
        .collect();
    if names.is_empty() {
        "-".into()
    } else {
        names.join("|")
    }
}

/// One bddisasm mnemonic: the union of its `x:` sets, the distinct sets of
/// its encodings and their exception classes.
#[derive(Default)]
struct Bdd {
    x: u8,
    sets: BTreeSet<u8>,
    classes: BTreeSet<String>,
}

fn load(dir: &Path) -> BTreeMap<String, Bdd> {
    let rename: BTreeMap<&str, &str> = RENAMED.iter().copied().collect();
    let mut out: BTreeMap<String, Bdd> = BTreeMap::new();
    let mut files: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("table_") && n.ends_with(".dat"))
        })
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no table_*.dat in {}", dir.display());
    for path in files {
        let text = fs::read_to_string(&path).unwrap();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split(';').map(str::trim).collect();
            if fields.len() < 5 {
                continue;
            }
            let name = fields[0].to_ascii_lowercase();
            let name = rename
                .get(name.as_str())
                .map_or(name.clone(), |n| (*n).into());
            let e = out.entry(name).or_default();
            let mut x = 0;
            for item in fields[4].split(',').map(str::trim) {
                if let Some(v) = item.strip_prefix("x:") {
                    for t in v.split('|') {
                        let (_, b) = TOKENS
                            .iter()
                            .find(|(n, _)| *n == t)
                            .unwrap_or_else(|| panic!("{}: x:{t}", path.display()));
                        x |= b;
                    }
                } else if let Some(v) = item.strip_prefix("e:") {
                    e.classes.insert(v.into());
                }
            }
            e.x |= x;
            e.sets.insert(x);
        }
    }
    out
}

#[cfg(feature = "encode")]
fn varcha() -> BTreeMap<&'static str, (u8, bool, bool)> {
    use varcha_x86::audit::{Coverage, Gap, audit};
    use varcha_x86::{DEFAULT, EVEX, KNIGHTS_CORNER, OperandShape, ROUNDING, forms, mxcsr};
    // Per mnemonic: union of exceptions, any use reported, gap reported.
    let mut out: BTreeMap<&'static str, (u8, bool, bool)> = BTreeMap::new();
    let mut profiles = Vec::new();
    for mode in [16, 32, 64] {
        let mut p = DEFAULT;
        p.mode = mode;
        profiles.push(p);
    }
    profiles.push(KNIGHTS_CORNER);
    for p in profiles {
        for code in forms(p) {
            for shape in [OperandShape::Register, OperandShape::Memory] {
                let Ok(i) = varcha_x86::representative(p, code, shape) else {
                    continue;
                };
                if i.modifiers & EVEX != 0 && i.modifiers & ROUNDING != 0 {
                    continue;
                }
                let m = mxcsr(&i);
                let gap = audit(&i).is_ok_and(|a| a.mxcsr == Coverage::Unknown(Gap::MxcsrClass));
                let e = out.entry(i.mnemonic).or_default();
                if let Some(m) = m
                    && m.image.is_none()
                {
                    e.0 |= m.exceptions;
                    e.1 = true;
                }
                e.2 |= gap;
            }
        }
    }
    out
}

#[cfg(not(feature = "encode"))]
fn varcha() -> BTreeMap<&'static str, (u8, bool, bool)> {
    eprintln!("check_bddisasm_mxcsr needs the encode feature");
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let list = args.iter().any(|a| a == "--list");
    let Some(dir) = args.iter().find(|a| !a.starts_with("--")) else {
        eprintln!("usage: check_bddisasm_mxcsr <bddisasm>/isagenerator/instructions [--list]");
        std::process::exit(2);
    };
    let bdd = load(Path::new(dir));
    let ours = varcha();
    let (mut compared, mut agree, mut gap_rows, mut absent) = (0, 0, 0, 0);
    let mut classes: BTreeMap<(String, String), Vec<&str>> = BTreeMap::new();
    for (&name, &(ex, uses, gap)) in &ours {
        let b = bdd.get(name);
        if !uses && !gap && b.is_none_or(|b| b.x == 0) {
            continue;
        }
        let Some(b) = b else {
            absent += 1;
            if list {
                println!(
                    "{name}\tVarcha {}\tbddisasm absent",
                    if gap { "gap".into() } else { set_text(ex) }
                );
            }
            continue;
        };
        let classes_text = b.classes.iter().cloned().collect::<Vec<_>>().join(",");
        let mixed = if b.sets.len() > 1 { " (mixed)" } else { "" };
        if gap {
            gap_rows += 1;
            if list {
                println!(
                    "{name}\tVarcha gap\tbddisasm {}{mixed} {classes_text}",
                    set_text(b.x)
                );
            }
            continue;
        }
        compared += 1;
        if ex == b.x {
            agree += 1;
        } else {
            classes
                .entry((set_text(ex), set_text(b.x)))
                .or_default()
                .push(name);
        }
        if list {
            println!(
                "{name}\tVarcha {}\tbddisasm {}{mixed} {classes_text}",
                set_text(ex),
                set_text(b.x)
            );
        }
    }
    println!(
        "{compared} mnemonics compared: {agree} agree, {} differ; {gap_rows} mxcsr-class \
         mnemonics with bddisasm rows; {absent} without a bddisasm row",
        compared - agree
    );
    let mut unreviewed = 0;
    let mut used = vec![false; VERDICTS.len()];
    for ((v, b), names) in &classes {
        println!(
            "Varcha {v} / bddisasm {b}: {} {}",
            names.len(),
            names.join(" ")
        );
        for name in names {
            let hit = VERDICTS
                .iter()
                .position(|(n, vs, bs, _)| n.contains(name) && vs == v && bs == b);
            match hit {
                Some(k) => used[k] = true,
                None => {
                    unreviewed += 1;
                    println!("  unreviewed: {name}");
                }
            }
        }
    }
    for (k, (_, v, b, verdict)) in VERDICTS.iter().enumerate() {
        if used[k] {
            println!("  verdict (Varcha {v} / bddisasm {b}): {verdict}");
        } else {
            unreviewed += 1;
            println!("  stale verdict (Varcha {v} / bddisasm {b})");
        }
    }
    if unreviewed > 0 {
        println!("{unreviewed} unreviewed differences or stale verdicts");
        std::process::exit(1);
    }
    println!(
        "every difference falls in one of {} reviewed classes",
        VERDICTS.len()
    );
}
