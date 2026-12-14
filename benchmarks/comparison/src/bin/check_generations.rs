//! Optional offline comparison of Varcha's processor generations with the
//! per-code `CpuidFeature` values of iced. See backends/x86/GENERATIONS.md.
//!
//! Every form ID of the 16- and 32-bit dialect profiles is built as a
//! register and a memory representative, encoded by Varcha and decoded by
//! both libraries. Varcha's `generation` of the decoded instruction must
//! equal the generation that iced's features name, or fall into a reviewed
//! category of backends/x86/GENERATIONS.psv with exactly the recorded count.
//! iced's INTEL8086 through INTEL486 values, its 8087 to 80387 values and
//! its CPUID value name generations. Every other iced feature is reported by
//! CPUID, so it maps to `Feature`. Neither library's tables enter the other.
//!
//! Run from the workspace root:
//!
//! ```text
//! cargo run --offline --release --manifest-path benchmarks/comparison/Cargo.toml --features generation-check --bin check_generations
//! ```
//!
//! Add `--details` to print every compared representative.
use iced::{Code, CpuidFeature as C, Decoder, DecoderOptions as D};
use std::collections::{BTreeMap, BTreeSet};
use varcha::{Operand, Profile, State, x86::*};

/// Dialect profiles whose union is every form of a mode, with the iced
/// decoder options that select the same interpretation.
fn dialects(mode: u32) -> Vec<(&'static str, Profile, u32)> {
    let mut base = DEFAULT;
    base.mode = mode;
    let hi = |p: Profile, bits| p.with_extensions_hi(p.extensions_hi | bits);
    let mut out = vec![
        ("default", base, D::NONE),
        ("mpx", hi(base, MPX), D::MPX),
        (
            "reserved-nop",
            hi(base, FORCE_RESERVED_NOP),
            D::FORCE_RESERVED_NOP,
        ),
        (
            "historical",
            hi(base, HISTORICAL | OLD_FPU | MOV_TR),
            D::OLD_FPU
                | D::MOV_TR
                | D::XBTS
                | D::UMOV
                | D::JMPE
                | D::LOADALL286
                | D::LOADALL386
                | D::UDBG
                | D::PCOMMIT
                | D::ALTINST
                | D::CL1INVMB,
        ),
        // XBTS takes priority over the early 486 CMPXCHG in both libraries.
        ("cmpxchg486a", hi(base, CMPXCHG486A), D::CMPXCHG486A),
        (
            "amd",
            hi(
                base.with_options(base.options | AMD_BRANCHES | AMD_PREFETCH)
                    .with_extensions(base.extensions | ALT_MOV_CR8 | SHORT_UD0),
                AMD_SEGMENT_LOAD,
            ),
            D::AMD,
        ),
        (
            "no-hints",
            hi(base, NO_PAUSE | NO_WBNOINVD),
            D::NO_PAUSE | D::NO_WBNOINVD,
        ),
        (
            "cyrix",
            hi(base, CYRIX | CYRIX_DMI | CYRIX_SMINT_0F7E),
            D::CYRIX | D::CYRIX_DMI | D::CYRIX_SMINT_0F7E,
        ),
        ("p5", hi(base, P5_REP), D::NONE),
    ];
    if mode == 16 {
        out.push((
            "early",
            base.with_extensions_2(base.extensions_2 | EARLY_16),
            D::NONE,
        ));
    }
    out
}

/// The generation named by iced's features: the latest of them.
fn iced_generation(features: &[C]) -> Generation {
    features
        .iter()
        .map(|f| match f {
            C::INTEL8086 | C::INTEL8086_ONLY | C::FPU => Generation::I8086,
            C::INTEL186 => Generation::I80186,
            C::INTEL286 | C::INTEL286_ONLY | C::FPU287 | C::FPU287XL_ONLY => Generation::I80286,
            // iced documents RSM as "some 386s, some 486s, Pentium and
            // later", UMOV as "80386 and Intel486" and MOV_TR as "80386,
            // Intel486, Cyrix, Geode".
            C::INTEL386
            | C::INTEL386_ONLY
            | C::INTEL386_A0_ONLY
            | C::FPU387
            | C::FPU387SL_ONLY
            | C::UMOV
            | C::MOV_TR
            | C::SMM => Generation::I80386,
            C::INTEL486 | C::INTEL486_A_ONLY => Generation::I80486,
            C::CPUID => Generation::Cpuid,
            _ => Generation::Feature,
        })
        .max()
        .unwrap_or(Generation::Feature)
}

/// A reviewed category for a difference, or None if unreviewed.
fn category(
    i: &varcha::Instruction<'_>,
    code: Option<Code>,
    ours: Generation,
) -> Option<&'static str> {
    let key = (i.code & 0x3ff) | ((i.code >> 20) & 0xc00);
    let group = (i.code >> 10) & 15;
    match code {
        // 66 90 in 16-bit code. iced keeps NOP at the 8086 whatever the
        // operand size. The 66h prefix is an 80386 addition.
        Some(Code::Nopd) if ours == Generation::I80386 => Some("operand-size-nop"),
        // SDM 25.18.7.5: FUCOM and FUCOMP, like FUCOMPP, do not exist on
        // the 16-bit coprocessors. iced gives FUCOMPP alone FPU387.
        Some(Code::Fucom_st0_sti | Code::Fucomp_st0_sti) if ours == Generation::I80386 => {
            Some("iced-fucom-8087")
        }
        // F0 0F 20/22 selects CR8 under the AMD alternative encoding.
        Some(Code::Mov_r32_cr | Code::Mov_cr_r32)
            if matches!(key, 0x120 | 0x122) && group == 1 && ours == Generation::Feature =>
        {
            Some("amd-alternate-cr8")
        }
        None if ours == Generation::Feature => Some("no-iced-code"),
        _ => None,
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// iced's decode of the same bytes with the same length: the dialect's
/// options first, then no option, then each single option. A fallback
/// decode must name the same mnemonic, since another option can select
/// a different operation, such as XBTS for the Zhaoxin SM2 bytes.
fn iced_decode(mode: u32, bytes: &[u8], options: u32, mnemonic: &str) -> Option<iced::Instruction> {
    const SINGLE: [u32; 20] = [
        D::AMD,
        D::MPX,
        D::CYRIX,
        D::CYRIX_DMI,
        D::CYRIX_SMINT_0F7E,
        D::OLD_FPU,
        D::MOV_TR,
        D::UMOV,
        D::XBTS,
        D::CMPXCHG486A,
        D::PCOMMIT,
        D::LOADALL286,
        D::LOADALL386,
        D::CL1INVMB,
        D::JMPE,
        D::UDBG,
        D::ALTINST,
        D::NO_PAUSE,
        D::NO_WBNOINVD,
        D::FORCE_RESERVED_NOP,
    ];
    let first = Decoder::with_ip(mode, bytes, 0, options).decode();
    if !first.is_invalid() && first.len() == bytes.len() {
        return Some(first);
    }
    [D::NONE]
        .into_iter()
        .chain(SINGLE)
        .map(|o| Decoder::with_ip(mode, bytes, 0, o).decode())
        .find(|r| {
            !r.is_invalid()
                && r.len() == bytes.len()
                && format!("{:?}", r.mnemonic()).eq_ignore_ascii_case(mnemonic)
        })
}

#[derive(Default)]
struct Totals {
    forms: usize,
    representatives: usize,
    agree: usize,
    reviewed: usize,
    form_level: usize,
}

fn ledger() -> BTreeMap<String, (usize, usize)> {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../backends/x86/GENERATIONS.psv");
    let text = std::fs::read_to_string(path).expect("read GENERATIONS.psv");
    let mut out = BTreeMap::new();
    for line in text.lines().skip(1) {
        let cells: Vec<_> = line.split('|').collect();
        if cells[1] != "iced-generation" {
            continue;
        }
        let (a, b) = cells[3].split_once('/').expect("counts 16/32");
        out.insert(
            cells[0].to_string(),
            (a.parse().expect("count"), b.parse().expect("count")),
        );
    }
    out
}

fn main() {
    let details = std::env::args().skip(1).any(|a| a == "--details");
    let mut counts: BTreeMap<&'static str, (usize, usize)> = BTreeMap::new();
    let mut unreviewed = Vec::new();
    let mut per_generation: BTreeMap<(u32, Generation), usize> = BTreeMap::new();
    let mut agreement: BTreeMap<(u32, Generation), usize> = BTreeMap::new();
    let mut totals = [Totals::default(), Totals::default()];
    for (slot, mode) in [16u32, 32].into_iter().enumerate() {
        let t = &mut totals[slot];
        let mut seen = BTreeSet::new();
        for (dialect, p, options) in dialects(mode) {
            for code in forms(p) {
                if !seen.insert(code) {
                    continue;
                }
                t.forms += 1;
                let form = form_generation(p, code).expect("form generation");
                *per_generation.entry((mode, form)).or_default() += 1;
                let mut last = Vec::new();
                for shape in [OperandShape::Register, OperandShape::Memory] {
                    let Ok(rep) = representative(p, code, shape) else {
                        continue;
                    };
                    let mut buf = [0u8; 16];
                    let n = encode(&rep, 0, &mut buf).expect("representative encodes");
                    let bytes = &buf[..n];
                    // A form without operands builds the same bytes twice.
                    if bytes == last.as_slice() {
                        continue;
                    }
                    last = bytes.to_vec();
                    let (i, _) = decode(p, bytes, 0, State::default(), true).expect("decodes back");
                    assert_eq!(i.code, code, "{mode} {}", hex(bytes));
                    t.representatives += 1;
                    let ours = generation(&i).expect("generation");
                    if ours == form {
                        t.form_level += 1;
                    }
                    let r = iced_decode(mode, bytes, options, i.mnemonic);
                    // iced encodes POP CS but never decodes it. Compare the
                    // metadata of its code for the early 8086 form.
                    let code_of = r.map(|r| r.code()).or_else(|| {
                        (i.mnemonic == "pop" && i.operands()[0] == Operand::Reg(Register::CS.id()))
                            .then_some(Code::Popw_CS)
                    });
                    let theirs = code_of.map(|c| iced_generation(c.cpuid_features()));
                    let line = format!(
                        "{mode}\t{dialect}\t{code:#010x}\t{}\t{}\t{:?}\t{:?}\t{:?}",
                        hex(bytes),
                        i.mnemonic,
                        ours,
                        code_of,
                        theirs
                    );
                    if details {
                        println!("{line}");
                    }
                    if theirs == Some(ours) {
                        t.agree += 1;
                        *agreement.entry((mode, ours)).or_default() += 1;
                        continue;
                    }
                    match category(&i, code_of, ours) {
                        Some(c) => {
                            t.reviewed += 1;
                            let e = counts.entry(c).or_default();
                            if mode == 16 {
                                e.0 += 1;
                            } else {
                                e.1 += 1;
                            }
                        }
                        None => unreviewed.push(line),
                    }
                }
            }
        }
    }
    for (mode, t) in [16, 32].iter().zip(&totals) {
        println!(
            "mode {mode}: {} forms, {} representatives, {} agree, {} reviewed, {} at form level",
            t.forms, t.representatives, t.agree, t.reviewed, t.form_level
        );
    }
    println!("forms by introducing generation (16-bit / 32-bit):");
    for g in Generation::ALL {
        println!(
            "  {:8} {:>5} / {:>5}",
            g.name(),
            per_generation.get(&(16, g)).copied().unwrap_or(0),
            per_generation.get(&(32, g)).copied().unwrap_or(0)
        );
    }
    println!("representatives agreeing with iced by generation (16-bit / 32-bit):");
    for g in Generation::ALL {
        println!(
            "  {:8} {:>5} / {:>5}",
            g.name(),
            agreement.get(&(16, g)).copied().unwrap_or(0),
            agreement.get(&(32, g)).copied().unwrap_or(0)
        );
    }
    println!("reviewed categories (16-bit / 32-bit):");
    for (c, (a, b)) in &counts {
        println!("  {c}: {a}/{b}");
    }
    for line in &unreviewed {
        println!("UNREVIEWED\t{line}");
    }
    let expected = ledger();
    let found: BTreeMap<String, (usize, usize)> =
        counts.iter().map(|(k, v)| (k.to_string(), *v)).collect();
    assert!(
        unreviewed.is_empty(),
        "{} unreviewed differences",
        unreviewed.len()
    );
    assert_eq!(
        found, expected,
        "reviewed counts differ from GENERATIONS.psv"
    );
    for t in &totals {
        assert_eq!(
            t.form_level, t.representatives,
            "form and instruction generations differ"
        );
    }
}
