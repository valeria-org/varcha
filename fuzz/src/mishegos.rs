//! Triage of a mishegos campaign (fuzz/mishegos/README.md). Reads the
//! divergent inputs written by `mishegos-filter`, runs the fuzzer's
//! single-input checks on each one at IP 0 and classifies every worker
//! that disagrees with Varcha's default worker. The fuzzer's categories
//! (fuzz/README.md) are the authority for iced, LLVM, XED and yaxpeax.
//! The other workers have the reviewed categories below. Anything else is
//! unexplained and listed with its evidence.
use crate::check::{self, Ctx, Family};
use crate::oracle::{self, Verdict};
use crate::sink::{Sink, hex, unhex};
use crate::{
    Config, Repro, Totals, cpu, flush_asm, guarded_case, guarded_stream, install_panic_hook, llvm,
    publish, xed,
};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc::{Receiver, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use varcha::{Instruction, State, x86};

const USAGE: &str = "\
varcha-fuzz mishegos --records FILE[.zst] [--records FILE ...] [--report DIR]
                     [--label NAME] [--limit N] [--samples N] [run options]
";

/// The fuzzer's oracles, which mishegos also runs as workers.
const ORACLES: [&str; 4] = ["xed", "iced", "llvm", "yaxpeax"];

/// A worker's verdict on one input. Two rejections agree.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum V {
    Len(usize),
    Reject,
    Crash,
    Other,
}

impl V {
    fn tag(self) -> String {
        match self {
            V::Len(n) => format!("len{n}"),
            V::Reject => "reject".into(),
            V::Crash => "crash".into(),
            V::Other => "other".into(),
        }
    }
}

fn from_oracle(v: Verdict) -> V {
    match v {
        Verdict::Len(n) => V::Len(n),
        Verdict::Reject | Verdict::Short => V::Reject,
    }
}

fn agree(a: V, b: V) -> bool {
    matches!((a, b), (V::Reject, V::Reject)) || matches!((a, b), (V::Len(x), V::Len(y)) if x == y)
}

/// What the fuzzer concluded about one oracle on this input.
#[derive(Clone, PartialEq, Eq, Debug)]
enum Outcome {
    Agree,
    Category(String),
    Fail,
}

struct Field {
    status: u8,
    ndecoded: usize,
    text: String,
}

impl Field {
    fn verdict(&self) -> V {
        match self.status {
            b'S' => V::Len(self.ndecoded),
            b'F' | b'P' => V::Reject,
            b'C' => V::Crash,
            _ => V::Other,
        }
    }
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some(o) => out.push(o),
            None => out.push('\\'),
        }
    }
    out
}

fn parse_field(s: &str) -> Field {
    let mut p = s.splitn(3, ' ');
    let status = p.next().and_then(|x| x.bytes().next()).unwrap_or(b'U');
    let ndecoded = p.next().and_then(|x| x.parse().ok()).unwrap_or(0);
    let text = unescape(p.next().unwrap_or(""));
    Field {
        status,
        ndecoded,
        text,
    }
}

/// Counts and samples of one thread, merged at the end.
#[derive(Default)]
struct Tally {
    records: u64,
    /// Occurrences of the records in the campaign (`--dups`).
    instances: u64,
    /// `WORKER.CATEGORY` for each classified disagreement: records and
    /// occurrences.
    categories: BTreeMap<String, (u64, u64)>,
    category_samples: BTreeMap<String, Vec<String>>,
    /// (worker, signature) -> records, occurrences and evidence samples.
    unexplained: BTreeMap<(String, String), (u64, u64, Vec<String>)>,
    cpu: f64,
    child_cpu: f64,
    asm_runs: u64,
}

impl Tally {
    fn merge(&mut self, o: Tally, samples: usize) {
        self.records += o.records;
        self.instances += o.instances;
        for (k, (a, b)) in o.categories {
            let e = self.categories.entry(k).or_default();
            e.0 += a;
            e.1 += b;
        }
        for (k, v) in o.category_samples {
            let e = self.category_samples.entry(k).or_default();
            for s in v {
                if e.len() < samples {
                    e.push(s);
                }
            }
        }
        for (k, (n, m, v)) in o.unexplained {
            let e = self.unexplained.entry(k).or_default();
            e.0 += n;
            e.1 += m;
            for s in v {
                if e.2.len() < samples {
                    e.2.push(s);
                }
            }
        }
        self.cpu += o.cpu;
        self.child_cpu += o.child_cpu;
        self.asm_runs += o.asm_runs;
    }
}

/// One divergent input with the fuzzer's view of it.
struct Facts<'a> {
    ctx: &'a Ctx,
    names: &'a [String],
    bytes: &'a [u8],
    fields: &'a [Field],
    varcha: &'a varcha::Result<(Instruction<'a>, State)>,
    v: V,
    strict: V,
    /// The fuzzer's verdicts, in ORACLES order.
    fuzz: [V; 4],
    outcomes: [Outcome; 4],
    /// iced with NO_INVALID_CHECK.
    iced_nic: V,
    xed_text: String,
}

impl Facts<'_> {
    fn oracle(&self, name: &str) -> usize {
        ORACLES.iter().position(|o| *o == name).unwrap()
    }
    fn record(&self) -> Option<&Instruction<'_>> {
        self.varcha.as_ref().ok().map(|(i, _)| i)
    }
    fn evidence(&self) -> String {
        let mut s = format!(
            "bytes {} len {}\n  varcha (fuzzer) {}\n",
            hex(self.bytes),
            self.bytes.len(),
            check::describe_bytes(self.ctx, self.bytes, 0)
        );
        for (k, o) in ORACLES.iter().enumerate() {
            let _ = writeln!(
                s,
                "  fuzzer {o:8} {:8} {:?}",
                self.fuzz[k].tag(),
                self.outcomes[k]
            );
        }
        let _ = writeln!(s, "  fuzzer xed text {}", self.xed_text);
        for (n, f) in self.names.iter().zip(self.fields) {
            let _ = writeln!(
                s,
                "  {n:14} {:8} {}",
                f.verdict().tag(),
                f.text.trim_end().replace('\n', " | ")
            );
        }
        s
    }
}

/// Legacy prefixes and REX (SDM Vol. 2A, 2.1 and 2.2.1).
fn is_prefix(b: u8) -> bool {
    crate::classify::is_legacy_prefix(b) || (0x40..=0x4f).contains(&b)
}

/// The opcode bytes after legacy prefixes and a REX prefix, in legacy
/// encoding (no VEX, EVEX, XOP or REX2 escape).
fn legacy_opcode(bytes: &[u8]) -> &[u8] {
    let mut at = 0;
    while at < bytes.len() && is_prefix(bytes[at]) {
        at += 1;
    }
    &bytes[at..]
}

/// 0F 1A or 0F 1B, in legacy encoding or with REX2 (map 1, or map 0 with
/// the 0F escape). MPX assigns BNDLDX, BNDSTX, BNDMOV, BNDCL, BNDCU and
/// BNDCN, BNDMK there. Without MPX these are reserved NOPs.
fn mpx_space(bytes: &[u8]) -> bool {
    match legacy_opcode(bytes) {
        [0x0f, 0x1a | 0x1b, ..] => true,
        [0xd5, p, 0x1a | 0x1b, ..] => p & 0x80 != 0,
        [0xd5, p, 0x0f, 0x1a | 0x1b, ..] => p & 0x80 == 0,
        _ => false,
    }
}

/// The first byte after legacy prefixes and REX is invalid in 64-bit
/// mode (SDM Vol. 2D, Table A-2). D5 is REX2 with APX, so it counts only
/// when the worker's listing names AAD.
fn i64_opcode(bytes: &[u8], text: &str) -> bool {
    if legacy_opcode(bytes).first() == Some(&0xd5) {
        return text.to_ascii_lowercase().contains("aad");
    }
    matches!(
        legacy_opcode(bytes).first(),
        Some(
            0x06 | 0x07
                | 0x0e
                | 0x16
                | 0x17
                | 0x1e
                | 0x1f
                | 0x27
                | 0x2f
                | 0x37
                | 0x3f
                | 0x60
                | 0x61
                | 0x82
                | 0x9a
                | 0xce
                | 0xd4
                | 0xd5
                | 0xd6
                | 0xea
        )
    )
}

/// The worker's listing names a 16-bit address register inside a memory
/// operand. 64-bit mode has 64- and 32-bit addressing only (SDM Vol. 1,
/// 3.3.7).
fn sixteen_bit_address(text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    let mut rest = t.as_str();
    while let Some(open) = rest.find('[') {
        let inner = &rest[open + 1..];
        let close = inner.find(']').unwrap_or(inner.len());
        let body = &inner[..close];
        if body
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|w| matches!(w, "bx" | "bp" | "si" | "di"))
        {
            return true;
        }
        rest = &inner[close..];
    }
    false
}

/// Near Jcc, JMP or CALL with a 32-bit displacement whose prefixes include
/// 66. AMD reads a 16-bit displacement, Intel ignores the prefix.
fn rel16_candidate(f: &Facts<'_>, i: &Instruction<'_>) -> bool {
    // The opcode offset names E8, E9 or the 0F escape of a near Jcc.
    let op = legacy_opcode(f.bytes);
    let at = f.bytes.len() - op.len();
    let near = matches!(op, [0xe8 | 0xe9, ..] | [0x0f, 0x80..=0x8f, ..]);
    near && at <= i.opcode_offset && f.bytes[..at].contains(&0x66)
}

/// The structural subcategory, as the fuzzer names it for XED or iced on
/// this input, or from the record's own markers.
fn structural_name(f: &Facts<'_>, i: &Instruction<'_>) -> String {
    for k in [f.oracle("iced"), f.oracle("xed"), f.oracle("llvm")] {
        if let Outcome::Category(c) = &f.outcomes[k]
            && c.starts_with("structural.")
        {
            return c.clone();
        }
    }
    if i.modifiers & x86::INVALID_LOCK != 0 {
        "structural.invalid-lock".into()
    } else if i.modifiers & x86::INVALID_ENCODING != 0 {
        "structural.reserved-encoding".into()
    } else {
        "structural.unavailable".into()
    }
}

/// Direction of a disagreement, for the category name.
fn direction(v: V, w: V) -> &'static str {
    match (v, w) {
        (_, V::Crash) => "worker-crashes",
        (V::Len(_), V::Reject) => "worker-rejects",
        (V::Reject, V::Len(_)) => "worker-accepts",
        (V::Len(_), V::Len(_)) => "worker-length",
        _ => "other",
    }
}

/// Classify Varcha's default worker against varcha-strict.
fn strict_category(f: &Facts<'_>) -> Option<String> {
    let i = f.record()?;
    if !(matches!(f.v, V::Len(_)) && f.strict == V::Reject) {
        return None;
    }
    if crate::classify::structural(i) {
        return Some("strict.structural".into());
    }
    // STRICT_ENCODING rejects reserved hints and invalid register forms
    // of the hint space (backends/x86/README.md, NOPs and prefetch).
    match x86::hint_status(i) {
        Some(x86::HintStatus::Reserved) => Some("strict.reserved-hint".into()),
        Some(x86::HintStatus::InvalidOperand) => Some("strict.invalid-hint-operand".into()),
        _ => None,
    }
}

/// The mishegos XED worker selects chip ALL, which keeps MPX and the
/// short UD0. The fuzzer removes both (fuzz/README.md, check 6).
fn xed_chip_category(f: &Facts<'_>, w: V) -> Option<&'static str> {
    let k = f.oracle("xed");
    if agree(w, f.fuzz[k]) {
        return None;
    }
    if mpx_space(f.bytes) {
        return Some("xed-chip-all-mpx");
    }
    // UD0 without a ModRM byte: 0F FF, or FF in REX2 map 1.
    let op = legacy_opcode(f.bytes);
    let short = match op {
        [0x0f, 0xff, ..] => 2,
        [0xd5, p, 0xff, ..] if p & 0x80 != 0 => 3,
        _ => return None,
    };
    (w == V::Len(f.bytes.len() - op.len() + short)).then_some("xed-chip-all-ud0-short")
}

/// bfd reports an undecodable byte as a `.byte` directive with success,
/// and a prefix before an undecodable instruction as its own instruction.
fn bfd_rejects(field: &Field) -> Option<&'static str> {
    if field.status != b'S' {
        return None;
    }
    let t = field.text.trim_start();
    if t.starts_with(".byte") {
        return Some("bfd-data-directive");
    }
    None
}

/// The worker's length covers only legacy and REX prefix bytes, which it
/// reports as an instruction of their own before an undecodable one.
fn prefix_token(f: &Facts<'_>, w: V) -> bool {
    let V::Len(n) = w else {
        return false;
    };
    if n == 0 || n > f.bytes.len() {
        return false;
    }
    // A REX2 escape without its payload ends the run (bfd prints `rex2`).
    let run = &f.bytes[..n];
    let run = run.strip_suffix(&[0xd5]).unwrap_or(run);
    run.iter().all(|&b| is_prefix(b))
}

/// Classify one worker that disagrees with Varcha. None is unexplained.
fn worker_category(f: &Facts<'_>, name: &str, field: &Field) -> Option<String> {
    let w = field.verdict();
    let dir = direction(f.v, w);
    if name == "varcha-strict" {
        return strict_category(f);
    }
    if let Some(k) = ORACLES.iter().position(|o| *o == name) {
        if agree(w, f.fuzz[k]) {
            return match &f.outcomes[k] {
                Outcome::Category(c) => Some(format!("fuzzer.{c}")),
                _ => None,
            };
        }
        if name == "xed" {
            return xed_chip_category(f, w).map(str::to_string);
        }
        return None;
    }
    // Workers that the fuzzer does not run.
    let mut w = w;
    let mut normalized = None;
    if name == "bfd"
        && let Some(n) = bfd_rejects(field)
    {
        w = V::Reject;
        normalized = Some(n);
    } else if prefix_token(f, w) && !agree(f.v, w) {
        w = V::Reject;
        normalized = Some("prefix-token");
    }
    if let Some(n) = normalized
        && agree(f.v, w)
    {
        return Some(n.to_string());
    }
    let dir = if normalized.is_some() {
        direction(f.v, w)
    } else {
        dir
    };
    let (xi, ii, li) = (f.oracle("xed"), f.oracle("iced"), f.oracle("llvm"));
    let classified = |k: usize| matches!(f.outcomes[k], Outcome::Category(_));
    // Varcha's default reads the MPX space as reserved NOPs, as the
    // fuzzer's XED (MPX removed) and iced do.
    if mpx_space(f.bytes) && agree(f.v, f.fuzz[xi]) {
        return Some("mpx-space".into());
    }
    if let V::Len(n) = w
        && n > f.bytes.len()
    {
        return Some("reads-past-input".into());
    }
    if agree(f.v, f.fuzz[xi]) && agree(f.v, f.fuzz[ii]) {
        return Some(format!("majority.xed-iced.{dir}"));
    }
    if agree(f.v, f.fuzz[xi]) && agree(f.v, f.fuzz[li]) && classified(ii) {
        return Some(format!("majority.xed-llvm.{dir}"));
    }
    if agree(f.v, f.fuzz[ii]) && agree(f.v, f.fuzz[li]) && classified(xi) {
        return Some(format!("majority.iced-llvm.{dir}"));
    }
    if matches!(w, V::Len(_))
        && i64_opcode(f.bytes, &field.text)
        && !agree(w, f.fuzz[xi])
        && !agree(w, f.fuzz[ii])
    {
        return Some("accepts-i64-opcode".into());
    }
    if matches!(w, V::Len(_)) && sixteen_bit_address(&field.text) {
        return Some("sixteen-bit-address-in-64-bit-mode".into());
    }
    if let (Some(i), V::Len(n), V::Len(vn)) = (f.record(), w, f.v)
        && n + 2 == vn
        && rel16_candidate(f, i)
        && (f.fuzz[ii] == f.v || f.iced_nic == f.v)
    {
        return Some("amd-rel16-branch".into());
    }
    if let Some(i) = f.record()
        && crate::classify::structural(i)
        && f.strict == V::Reject
    {
        if w == V::Reject {
            return Some(structural_name(f, i));
        }
        if matches!(w, V::Len(_)) && f.fuzz[xi] == V::Reject && f.fuzz[ii] == V::Reject {
            return Some("majority-strict.xed-iced.worker-accepts".into());
        }
    }
    for (k, o) in ORACLES.iter().enumerate() {
        if agree(w, f.fuzz[k])
            && let Outcome::Category(c) = &f.outcomes[k]
        {
            return Some(format!("same-as-{o}.{c}"));
        }
    }
    None
}

fn signature(f: &Facts<'_>, w: V) -> String {
    let what = match f.varcha {
        Ok((i, _)) => i.mnemonic.to_string(),
        Err(e) => format!("{e:?}"),
    };
    format!("{what}/{}/{}", f.v.tag(), w.tag())
}

fn outcome(counts: &BTreeMap<String, u64>, o: &str) -> Outcome {
    if counts.contains_key(&format!("agree.{o}")) {
        return Outcome::Agree;
    }
    let p = format!("diff.{o}.");
    for k in counts.keys() {
        if let Some(c) = k.strip_prefix(&p) {
            return Outcome::Category(c.to_string());
        }
    }
    Outcome::Fail
}

/// Reservoir sampling over the records of one thread. `seen` counts this
/// key's records so far, including this one.
fn sample(t: &mut Tally, key: &str, f: &Facts<'_>, samples: usize, seen: u64, index: u64) {
    let e = t.category_samples.entry(key.to_string()).or_default();
    if e.len() < samples {
        e.push(f.evidence());
        return;
    }
    let mut x = index.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ seen;
    x ^= x >> 31;
    let r = (x % seen) as usize;
    if r < samples {
        e[r] = f.evidence();
    }
}

/// The input of an evidence sample (its first line is `bytes HEX ...`).
fn sample_hex(e: &str) -> &str {
    e.split_whitespace().nth(1).unwrap_or("")
}

/// Numbered record lines handed to a triage thread.
type Batch = Vec<(u64, String)>;

/// Settings shared by the triage threads.
struct Run<'a> {
    c: &'a Config,
    label: &'static str,
    names: &'a [String],
    samples: usize,
    /// Occurrence counts of repeated records, by identity (`--dups`).
    dups: &'a HashMap<String, u64>,
}

/// The record's identity as `mishegos-filter --dups` writes it.
fn identity(hex: &str, fields: &[Field]) -> String {
    let mut s = String::with_capacity(hex.len() + 4 * fields.len());
    s.push_str(hex);
    for (k, f) in fields.iter().enumerate() {
        s.push(if k == 0 { '\t' } else { ',' });
        s.push(f.status as char);
        let _ = write!(s, "{}", f.ndecoded);
    }
    s
}

fn unexplained(t: &mut Tally, key: (String, String), weight: u64, f: &Facts<'_>, samples: usize) {
    let e = t.unexplained.entry(key).or_default();
    e.0 += 1;
    e.1 += weight;
    if e.2.len() < samples {
        e.2.push(f.evidence());
    }
}

/// Run the fuzzer on one record and classify its disagreements.
fn process(
    ctx: &Ctx,
    run: &Run<'_>,
    line: &str,
    index: u64,
    sink: &mut Sink,
    pending: &mut Vec<Repro>,
    t: &mut Tally,
) {
    let (c, label, names, samples) = (run.c, run.label, run.names, run.samples);
    let mut parts = line.split('\t');
    let Some(hex_text) = parts.next() else {
        return;
    };
    let Some(bytes) = unhex(hex_text) else {
        return;
    };
    let fields: Vec<Field> = parts.map(parse_field).collect();
    if fields.len() != names.len() || bytes.is_empty() {
        return;
    }
    let weight = if run.dups.is_empty() {
        1
    } else {
        run.dups
            .get(&identity(hex_text, &fields))
            .copied()
            .unwrap_or(1)
    };
    t.records += 1;
    t.instances += weight;
    let mut local = Sink::default();
    guarded_case(ctx, &bytes, 0, label, 0, &mut local);
    let mut kinds = vec!["case"; local.findings.len()];
    if c.stream_every > 0 && index.is_multiple_of(c.stream_every) {
        guarded_stream(ctx, &bytes, 0, &mut local);
        kinds.resize(local.findings.len(), "stream");
    }
    let outcomes = ORACLES.map(|o| outcome(&local.counts, o));
    let xed = ctx.xed.as_ref().map(|x| x.decode(&bytes, Some(0)));
    let fuzz = [
        xed.as_ref().map_or(V::Other, |x| from_oracle(x.verdict)),
        from_oracle(oracle::iced(64, &bytes, 0, oracle::ICED_DEFAULT)),
        ctx.llvm
            .decode(&bytes, 0)
            .map_or(V::Reject, |(n, _)| V::Len(n)),
        from_oracle(oracle::yaxpeax(64, &bytes).0),
    ];
    let r = varcha::step(ctx.profile, &bytes, 0, State::default(), true);
    let fv = match &r {
        Ok((i, _)) => V::Len(i.bytes.len()),
        Err(_) => V::Reject,
    };
    let vi = names.iter().position(|n| n == "varcha");
    let si = names.iter().position(|n| n == "varcha-strict");
    let (Some(vi), Some(si)) = (vi, si) else {
        return;
    };
    let f = Facts {
        ctx,
        names,
        bytes: &bytes,
        fields: &fields,
        varcha: &r,
        v: fields[vi].verdict(),
        strict: fields[si].verdict(),
        fuzz,
        outcomes,
        iced_nic: from_oracle(oracle::iced(64, &bytes, 0, oracle::ICED_NO_INVALID_CHECK)),
        xed_text: xed
            .as_ref()
            .map_or(String::new(), |x| x.text.clone().unwrap_or_default()),
    };
    // The worker and the fuzzer run the same Varcha code.
    if !agree(f.v, fv) {
        let key = (
            "varcha".to_string(),
            format!("worker-vs-fuzzer/{}", signature(&f, fv)),
        );
        unexplained(t, key, weight, &f, samples);
    }
    for (name, field) in names.iter().zip(&fields) {
        if name == "varcha" {
            continue;
        }
        let w = field.verdict();
        if agree(f.v, w) {
            continue;
        }
        match worker_category(&f, name, field) {
            Some(cat) => {
                let key = format!("{name}.{cat}");
                let e = t.categories.entry(key.clone()).or_default();
                e.0 += 1;
                e.1 += weight;
                let seen = e.0;
                sample(t, &key, &f, samples, seen, index);
            }
            None => unexplained(t, (name.clone(), signature(&f, w)), weight, &f, samples),
        }
    }
    // The fuzzer's own counts and findings, as in `run`.
    sink.merge_counts(&local.counts);
    sink.asm.extend(local.asm);
    for (finding, kind) in local.findings.into_iter().zip(kinds) {
        pending.push(Repro {
            kind,
            family: Family::X86,
            mode: 64,
            ip: 0,
            bytes: bytes.clone(),
            syntax: None,
            finding,
            generator: label.to_string(),
            case_seed: 0,
            campaign_seed: 0,
        });
    }
}

/// Lines from each records file, in order. `.zst` files are read through
/// `zstd -dc`. All files must name the same workers.
fn open(path: &str) -> Result<Box<dyn Read + Send>, String> {
    if path == "-" {
        return Ok(Box::new(std::io::stdin()));
    }
    if path.ends_with(".zst") {
        let child = Command::new("zstd")
            .args(["-dc", "--", path])
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("zstd: {e}"))?;
        return Ok(Box::new(child.stdout.unwrap()));
    }
    Ok(Box::new(
        std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))?,
    ))
}

pub fn main(args: &[String]) -> Result<bool, String> {
    let mut records = Vec::new();
    let mut report = None;
    let mut label = "mishegos".to_string();
    let mut limit = u64::MAX;
    let mut samples = 4usize;
    let mut dups_files = Vec::new();
    let mut stats_files = Vec::new();
    let mut rest = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{a} needs a value\n{USAGE}"))
        };
        match a.as_str() {
            "--records" => records.push(val()?),
            "--report" => report = Some(PathBuf::from(val()?)),
            "--label" => label = val()?,
            "--limit" => limit = crate::parse_u64(&val()?)?,
            "--samples" => samples = val()?.parse().map_err(|e| format!("samples: {e}"))?,
            "--dups" => dups_files.push(val()?),
            "--stats" => stats_files.push(val()?),
            _ => rest.push(a.clone()),
        }
    }
    if records.is_empty() {
        return Err(format!("--records required\n{USAGE}"));
    }
    let mut c = crate::parse_args(&rest)?;
    c.family = Family::X86;
    c.mode = 64;
    let report = report.unwrap_or_else(|| c.out.join("mishegos"));
    let label: &'static str = Box::leak(format!("mishegos-{label}").into_boxed_str());
    install_panic_hook();
    llvm::set_dll(c.dll.clone());
    xed::set_dll(c.xed_dll.clone());
    xed::check()?;
    if !xed::enabled() {
        return Err("the mishegos triage needs the XED oracle".into());
    }
    let tmp = c.out.join("tmp");
    std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    llvm::set_tmp(tmp.clone());
    let mc = llvm::find_llvm_mc(&c.dll);
    let mut dups: HashMap<String, u64> = HashMap::new();
    for path in &dups_files {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        for line in text.lines() {
            if let Some((id, n)) = line.rsplit_once('\t') {
                *dups.entry(id.to_string()).or_default() += n.parse::<u64>().unwrap_or(1);
            }
        }
    }
    let stats = read_stats(&stats_files)?;

    // Header of the first file names the workers.
    let mut readers = Vec::new();
    let mut names: Option<Vec<String>> = None;
    for path in &records {
        let mut r = BufReader::with_capacity(1 << 20, open(path)?);
        let mut header = String::new();
        r.read_line(&mut header).map_err(|e| e.to_string())?;
        let n: Vec<String> = header
            .trim_end()
            .split('\t')
            .skip(1)
            .map(str::to_string)
            .collect();
        match &names {
            Some(old) if *old != n => return Err(format!("{path}: different workers")),
            _ => names = Some(n),
        }
        readers.push(r);
    }
    let names = Arc::new(names.unwrap_or_default());
    let (tx, rx) = sync_channel::<Batch>(64);
    let rx: Arc<Mutex<Receiver<Batch>>> = Arc::new(Mutex::new(rx));
    let reader = std::thread::spawn(move || {
        let mut index = 0u64;
        for r in readers {
            let mut batch = Vec::with_capacity(1024);
            for line in r.lines() {
                let Ok(line) = line else { break };
                if index >= limit {
                    break;
                }
                batch.push((index, line));
                index += 1;
                if batch.len() == 1024 && tx.send(std::mem::take(&mut batch)).is_err() {
                    return index;
                }
            }
            if !batch.is_empty() && tx.send(batch).is_err() {
                return index;
            }
        }
        index
    });

    let started = Instant::now();
    let totals = Mutex::new(Totals::default());
    let tally = Mutex::new(Tally::default());
    let run = Run {
        c: &c,
        label,
        names: &names,
        samples,
        dups: &dups,
    };
    std::thread::scope(|scope| {
        for worker in 0..c.threads {
            let (c, rx, run, totals, tally) = (&c, rx.clone(), &run, &totals, &tally);
            let (tmp, mc) = (tmp.clone(), mc.clone());
            scope.spawn(move || {
                let cpu0 = cpu::thread_seconds();
                let ctx = match Ctx::new(Family::X86, 64, c.reassemble) {
                    Ok(x) => x,
                    Err(e) => {
                        eprintln!("worker {worker}: {e}");
                        return;
                    }
                };
                let mut assembler = llvm::Assembler::new(mc, tmp, format!("mishegos-w{worker}"));
                let mut sink = Sink::default();
                let mut pending = Vec::new();
                let mut dump = None;
                let mut t = Tally::default();
                loop {
                    let batch = rx.lock().unwrap().recv();
                    let Ok(batch) = batch else { break };
                    for (index, line) in batch {
                        process(&ctx, run, &line, index, &mut sink, &mut pending, &mut t);
                        if sink.asm.len() >= c.asm_batch {
                            flush_asm(&ctx, &mut assembler, &mut sink, &mut pending, c);
                        }
                        if !pending.is_empty() || index.is_multiple_of(4096) {
                            publish(&ctx, c, totals, &mut sink, &mut pending, &mut dump);
                        }
                    }
                }
                flush_asm(&ctx, &mut assembler, &mut sink, &mut pending, c);
                publish(&ctx, c, totals, &mut sink, &mut pending, &mut dump);
                t.cpu = cpu::thread_seconds() - cpu0;
                t.child_cpu = assembler.child_cpu;
                t.asm_runs = assembler.invocations;
                tally.lock().unwrap().merge(t, samples);
            });
        }
    });
    let read = reader.join().unwrap_or(0);
    let wall = started.elapsed().as_secs_f64();
    let totals = totals.into_inner().unwrap();
    let tally = tally.into_inner().unwrap();
    write_report(&report, &records, read, wall, &totals, &tally, &stats)
}

/// Per-worker rows of the filter's statistics files, summed over files.
type Stats = (
    BTreeMap<String, u64>,
    Vec<String>,
    BTreeMap<String, Vec<u64>>,
);

fn read_stats(files: &[String]) -> Result<Stats, String> {
    let mut totals = BTreeMap::new();
    let mut columns = Vec::new();
    let mut rows: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for path in files {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let mut header = false;
        for line in text.lines() {
            let p: Vec<&str> = line.split('\t').collect();
            if p.first() == Some(&"worker") {
                header = true;
                columns = p[1..].iter().map(|x| x.to_string()).collect();
            } else if header {
                let r = rows.entry(p[0].to_string()).or_default();
                r.resize(p.len() - 1, 0);
                for (k, v) in p[1..].iter().enumerate() {
                    r[k] += v.parse::<u64>().unwrap_or(0);
                }
            } else if p.len() == 2
                && let Ok(n) = p[1].parse::<u64>()
            {
                *totals.entry(p[0].to_string()).or_default() += n;
            }
        }
    }
    Ok((totals, columns, rows))
}

fn write_report(
    dir: &std::path::Path,
    records: &[String],
    read: u64,
    wall: f64,
    totals: &Totals,
    t: &Tally,
    stats: &Stats,
) -> Result<bool, String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let unexplained: u64 = t.unexplained.values().map(|v| v.1).sum();
    let mut s = String::new();
    let _ = writeln!(s, "# mishegos triage\n");
    let _ = writeln!(s, "| Field | Value |\n|---|---|");
    let _ = writeln!(s, "| records files | {} |", records.join(", "));
    let _ = writeln!(s, "| records read | {read} |");
    let _ = writeln!(s, "| records checked | {} |", t.records);
    let _ = writeln!(s, "| occurrences of the records | {} |", t.instances);
    for (k, v) in &stats.0 {
        let _ = writeln!(s, "| filter {k} | {v} |");
    }
    let _ = writeln!(s, "| wall seconds | {wall:.1} |");
    let _ = writeln!(s, "| worker CPU seconds | {:.1} |", t.cpu);
    let _ = writeln!(
        s,
        "| llvm-mc CPU seconds | {:.1} ({} runs) |",
        t.child_cpu, t.asm_runs
    );
    let _ = writeln!(
        s,
        "| total CPU hours | {:.4} |",
        (t.cpu + t.child_cpu) / 3600.0
    );
    let _ = writeln!(s, "| fuzzer findings (unexplained) | {} |", totals.findings);
    let _ = writeln!(s, "| mishegos disagreements unexplained | {unexplained} |");
    let _ = writeln!(s, "| xed | {} |", xed::describe());
    // Each worker's disagreements in the filter statistics must equal its
    // classified and unexplained occurrences here.
    let mut balanced = true;
    if !stats.2.is_empty() {
        let col = |name: &str| stats.1.iter().position(|c| c == name);
        let _ = writeln!(s, "\n## Workers against Varcha\n");
        let _ = writeln!(
            s,
            "| Worker | Agree, same length | Agree, both reject | Disagree | Varcha accepts, worker rejects | Varcha rejects, worker accepts | Different length | Crash or other | Classified | Unexplained |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"
        );
        for (w, r) in &stats.2 {
            if w == "varcha" {
                continue;
            }
            let get = |name: &str| col(name).and_then(|k| r.get(k)).copied().unwrap_or(0);
            let crash = get("crash-pair") + get("other");
            let differ = get("ref-accepts-worker-rejects")
                + get("ref-rejects-worker-accepts")
                + get("length-differs")
                + crash;
            let prefix = format!("{w}.");
            let classified: u64 = t
                .categories
                .iter()
                .filter(|(k, _)| k.starts_with(&prefix))
                .map(|(_, v)| v.1)
                .sum();
            let open: u64 = t
                .unexplained
                .iter()
                .filter(|(k, _)| k.0 == *w)
                .map(|(_, v)| v.1)
                .sum();
            balanced &= classified + open == differ;
            let _ = writeln!(
                s,
                "| {w} | {} | {} | {differ} | {} | {} | {} | {crash} | {classified} | {open} |",
                get("agree-len"),
                get("agree-reject"),
                get("ref-accepts-worker-rejects"),
                get("ref-rejects-worker-accepts"),
                get("length-differs"),
            );
        }
        let _ = writeln!(
            s,
            "\nClassified plus unexplained equals the filter's disagreements for every worker: {balanced}."
        );
    }
    let _ = writeln!(s, "\n## Worker categories\n");
    let _ = writeln!(
        s,
        "| Worker category | Occurrences | Records | Samples |\n|---|---:|---:|---|"
    );
    for (k, v) in &t.categories {
        let sm = t.category_samples.get(k).cloned().unwrap_or_default();
        let hexes: Vec<&str> = sm.iter().take(4).map(|e| sample_hex(e)).collect();
        let _ = writeln!(s, "| `{k}` | {} | {} | {} |", v.1, v.0, hexes.join(" "));
    }
    let _ = writeln!(s, "\n## Unexplained disagreements\n");
    let _ = writeln!(
        s,
        "| Worker | Signature | Occurrences | Records |\n|---|---|---:|---:|"
    );
    for ((w, sig), (n, m, _)) in &t.unexplained {
        let _ = writeln!(s, "| {w} | `{sig}` | {m} | {n} |");
    }
    let _ = writeln!(s, "\n## Fuzzer counts\n");
    let _ = writeln!(s, "| Key | Count |\n|---|---:|");
    for (k, v) in &totals.counts {
        let _ = writeln!(s, "| {k} | {v} |");
    }
    if !totals.repros.is_empty() {
        let _ = writeln!(s, "\n## Fuzzer reproducers\n");
        for r in &totals.repros {
            let _ = writeln!(
                s,
                "- `{}` [{}] bytes `{}`",
                r.finding.key,
                r.finding.signature,
                hex(&r.bytes)
            );
        }
    }
    std::fs::write(dir.join("summary.md"), s).map_err(|e| e.to_string())?;
    let mut u = String::new();
    for ((w, sig), (_, n, ev)) in &t.unexplained {
        let _ = writeln!(u, "== {w} {sig} ({n})");
        for e in ev {
            let _ = writeln!(u, "{e}");
        }
    }
    std::fs::write(dir.join("unexplained.txt"), u).map_err(|e| e.to_string())?;
    let mut tsv = String::new();
    let mut ev = String::new();
    for (k, v) in &t.categories {
        let sm = t.category_samples.get(k).cloned().unwrap_or_default();
        let hexes: Vec<&str> = sm.iter().map(|e| sample_hex(e)).collect();
        let _ = writeln!(tsv, "{k}\t{}\t{}\t{}", v.1, v.0, hexes.join(" "));
        let _ = writeln!(ev, "== {k} ({})", v.1);
        for e in &sm {
            let _ = writeln!(ev, "{e}");
        }
    }
    std::fs::write(dir.join("categories.tsv"), tsv).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("samples.txt"), ev).map_err(|e| e.to_string())?;
    eprintln!(
        "{} records ({} occurrences), {} fuzzer findings, {unexplained} unexplained disagreements, balanced {balanced} -> {}",
        t.records,
        t.instances,
        totals.findings,
        dir.display()
    );
    Ok(unexplained == 0 && totals.findings == 0 && balanced)
}
