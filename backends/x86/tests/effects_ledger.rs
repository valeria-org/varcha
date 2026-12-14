//! Per-form x86 effects ledger for release gate A3.
//!
//! EFFECTS.psv lists every form ID of the dialect profiles in each mode
//! with the first dialect that has it and the coverage of each effect
//! category: `-` for no effect, the public query that reports it, or `?`
//! and the documented reason it stays unknown. The ordinary test rebuilds
//! the register and memory representatives of each row and requires the
//! union of their `audit` results to match. The ignored release-mode sweep
//! enumerates `forms` for every dialect and mode and requires the same set
//! of rows. Set VARCHA_BLESS to a path to write a regenerated ledger.
#![cfg(feature = "encode")]
use std::collections::BTreeMap;
use varcha_core::Profile;
use varcha_x86::audit::{Audit, Category, Coverage, Gap, Source, audit};
use varcha_x86::*;

const LEDGER: &str = include_str!("../EFFECTS.psv");
const HEADER: &str = "mode|form|dialect|mnemonic|registers|memory|stack|flags|x87|mxcsr";
const SOURCES: [Source; 4] = [Source::Usage, Source::Flags, Source::X87, Source::Mxcsr];

/// The dialect profiles of the opinfo round trip, in priority order.
fn dialects(mode: u32) -> Vec<(&'static str, Profile)> {
    let mut base = DEFAULT;
    base.mode = mode;
    let hi = |p: Profile, bits| p.with_extensions_hi(p.extensions_hi | bits);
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
        let gap = Gap::ALL.iter().find(|g| g.name() == reason);
        return Coverage::Unknown(*gap.unwrap_or_else(|| panic!("undocumented gap {text}")));
    }
    let source = SOURCES.iter().find(|s| s.name() == text);
    Coverage::Known(*source.unwrap_or_else(|| panic!("unknown source {text}")))
}

/// The union of the audits of a form's representatives and its mnemonic.
fn form_audit(p: Profile, code: u32) -> (Audit, &'static str) {
    let mut out: Option<(Audit, &'static str)> = None;
    for shape in [OperandShape::Register, OperandShape::Memory] {
        let Ok(i) = representative(p, code, shape) else {
            continue;
        };
        let a = audit(&i).unwrap_or_else(|e| panic!("{code:08x}: {e:?}"));
        out = Some(match out {
            Some((b, name)) => (b.union(a), name),
            None => (a, i.mnemonic),
        });
    }
    out.unwrap_or_else(|| panic!("{code:08x}: no representative"))
}

fn row(mode: u32, dialect: &str, code: u32, a: &Audit, name: &str) -> String {
    let cells: Vec<String> = Category::ALL.iter().map(|&c| cell(a.get(c))).collect();
    format!("{mode}|{code:08x}|{dialect}|{name}|{}", cells.join("|"))
}

#[test]
fn every_form_has_effects_or_an_explicit_unknown() {
    let mut lines = LEDGER.lines();
    assert_eq!(lines.next(), Some(HEADER));
    let mut totals = [[0usize; 3]; 6];
    let mut gaps: BTreeMap<&str, usize> = BTreeMap::new();
    let (mut forms, mut complete) = (0, 0);
    for line in lines {
        let f: Vec<&str> = line.split('|').collect();
        assert_eq!(f.len(), 10, "{line}");
        let mode: u32 = f[0].parse().unwrap();
        let code = u32::from_str_radix(f[1], 16).unwrap();
        let (_, p) = *dialects(mode)
            .iter()
            .find(|(n, _)| *n == f[2])
            .unwrap_or_else(|| panic!("unknown dialect {line}"));
        let (a, name) = form_audit(p, code);
        assert_eq!(row(mode, f[2], code, &a, name), line);
        for (k, c) in Category::ALL.iter().enumerate() {
            let expected = parse(f[4 + k]);
            assert_eq!(a.get(*c), expected, "{line}");
            assert_ne!(expected, Coverage::Unknown(Gap::Unclassified), "{line}");
            totals[k][match expected {
                Coverage::None => 0,
                Coverage::Known(_) => 1,
                Coverage::Unknown(g) => {
                    *gaps.entry(g.name()).or_default() += 1;
                    2
                }
            }] += 1;
        }
        forms += 1;
        complete += usize::from(a.complete());
    }
    eprintln!("{forms} forms, {complete} complete, [none, known, unknown] {totals:?}");
    eprintln!("gaps {gaps:?}");
    assert_eq!(forms, 17_417);
}

#[test]
#[ignore = "release-mode walk of every form of every dialect"]
fn ledger_lists_every_form() {
    let mut rows = Vec::new();
    for mode in [16, 32, 64] {
        let mut seen = std::collections::BTreeSet::new();
        for (dialect, p) in dialects(mode) {
            for code in forms(p) {
                if seen.insert(code) {
                    rows.push((mode, code, dialect, p));
                }
            }
        }
    }
    rows.sort_by_key(|&(mode, code, ..)| (mode, code));
    let mut text = String::from(HEADER);
    for &(mode, code, dialect, p) in &rows {
        let (a, name) = form_audit(p, code);
        text.push('\n');
        text.push_str(&row(mode, dialect, code, &a, name));
    }
    text.push('\n');
    if let Some(path) = std::env::var_os("VARCHA_BLESS") {
        std::fs::write(path, &text).unwrap();
        return;
    }
    assert!(text == LEDGER.replace("\r\n", "\n"), "EFFECTS.psv is stale");
}
