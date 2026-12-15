//! Compare Varcha's x86 effects with the per-instruction declarations in
//! the Intel XED datafiles, over the XED witness inventory.
//!
//! ```sh
//! cargo run --offline --release -p varcha-x86 --all-features --example check_xed_effects -- \
//!     <xed>/datafiles target/xed-inventory [--details] [--explain <hex input>]...
//! ```
//!
//! The datafiles are read as text (see `check_xed_effects/xed.rs`). Every
//! witness in `witnesses.tsv` names a mode and XED table slot. Its ICLASS
//! and expanded pattern come from `slots.tsv`. The join takes the effective
//! record with the same ICLASS and whitespace-normalized pattern, then a
//! record with the same explicit IFORM (best pattern overlap), then a record
//! of the same ICLASS whose pattern shares at least 80% of its tokens and
//! whose IFORM is a prefix of the witness IFORM. Witnesses whose Varcha
//! identity differs from XED (inventory `result` other than exact or
//! canonical) are excluded. The bytes are decoded at IP 0 with the profile
//! adjustment in the inventory's `profile` column.
//!
//! Four aspects are compared. RFLAGS: the XED flag record selected as XED
//! does (IMM0/IMM1/IMMx by the masked immediate) against `analyze` and
//! `flags(..).may_preserve` on CF, PF, AF, ZF, SF, IF, DF, OF and AC. x87:
//! C0-C3 actions and X87PUSH/X87POP/X87POP2 against `x87_condition` and
//! `x87_stack`. Registers: XED operands are aligned in order with Varcha's
//! operands (fixed and implicit registers by architectural family, field
//! encoded ones by register class); aligned operands compare access, the
//! rest compare as sets of implicit locations with the `usage` events.
//! Memory: data, stack and address-only accesses. XED STACKPUSH/STACKPOP
//! expand to rSP, SS and a stack access, as XED's generator does.
//!
//! XED state Varcha cannot name (MXCSR, x87 control, status and tag words,
//! system registers, IP and RFLAGS bits outside the tracked mask) is listed
//! separately and does not count as a difference. Each class has a reviewed
//! verdict. `--details` prints one TSV line per difference and `--explain`
//! prints both sides of the witnesses with the given input bytes.
//!
//! Two added sections, outside the original totals, compare the state
//! queries: `mxcsr` (and `audit` for explicit unknowns) against XED's
//! MXCSR/MXCSR_RD attributes and XED_REG_MXCSR operands, and `x87_state`
//! against X87CONTROL, X87TAG, X87STATUS and the X87_MMX_STATE_* attributes.
#[path = "check_xed_effects/xed.rs"]
mod xed;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::{env, fs};
use varcha_core::{Instruction, Operand, Profile, State};
use varcha_x86::{
    AC, AF, Access, BMI1, CF, DEFAULT, DF, FORCE_RESERVED_NOP, IF, LZCNT, MASK, MPX, Mxcsr,
    NO_PAUSE, NO_WBNOINVD, OF, P5_REP, PF, Register, Repeat, SEGMENT_MASK, SEV_ES, SF, SHORT_UD0,
    UNKNOWN_MEMORY, UNKNOWN_REGISTERS, Usage, UseRole, X87StackEffect, ZEROING, ZF, analyze,
    audit::{Coverage, audit},
    decode, flags, mxcsr, string_info, usage, width, x87_condition, x87_stack, x87_state,
};
use xed::{Op, Record, Vis};

const MODES: [u32; 3] = [16, 32, 64];
const TRACKED: u32 = CF | PF | AF | ZF | SF | IF | DF | OF | AC;
const FLAG_BITS: [(&str, u32); 17] = [
    ("cf", 1),
    ("pf", 1 << 2),
    ("af", 1 << 4),
    ("zf", 1 << 6),
    ("sf", 1 << 7),
    ("tf", 1 << 8),
    ("if", 1 << 9),
    ("df", 1 << 10),
    ("of", 1 << 11),
    ("iopl", 3 << 12),
    ("nt", 1 << 14),
    ("rf", 1 << 16),
    ("vm", 1 << 17),
    ("ac", 1 << 18),
    ("vif", 1 << 19),
    ("vip", 1 << 20),
    ("id", 1 << 21),
];
/// x87 C0, C1, C2 and C3 at status-word positions, as in `X87Condition`.
const C_BITS: [(&str, u16); 4] = [
    ("fc0", 1 << 8),
    ("fc1", 1 << 9),
    ("fc2", 1 << 10),
    ("fc3", 1 << 14),
];

// ---------------------------------------------------------------------------
// Access directions

/// Read and write presence: 0 absent, 1 conditional, 2 always.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
struct Dir {
    r: u8,
    w: u8,
}

impl Dir {
    const READ: Self = Self { r: 2, w: 0 };
    const WRITE: Self = Self { r: 0, w: 2 };
    const RW: Self = Self { r: 2, w: 2 };

    fn xed(action: &str) -> Self {
        match action {
            "r" => Self::READ,
            "w" => Self::WRITE,
            "rw" => Self::RW,
            "cr" => Self { r: 1, w: 0 },
            "cw" => Self { r: 0, w: 1 },
            "rcw" => Self { r: 2, w: 1 },
            "crw" => Self { r: 1, w: 2 },
            other => panic!("unknown XED operand action {other}"),
        }
    }

    fn varcha(a: Access) -> Self {
        match a {
            Access::Read => Self::READ,
            Access::Write => Self::WRITE,
            Access::ReadWrite => Self::RW,
            Access::ConditionalRead => Self { r: 1, w: 0 },
            Access::ConditionalWrite => Self { r: 0, w: 1 },
            Access::ReadConditionalWrite => Self { r: 2, w: 1 },
            Access::ConditionalReadWrite => Self { r: 1, w: 1 },
            Access::Address => Self::default(),
        }
    }

    fn merge(self, o: Self) -> Self {
        Self {
            r: self.r.max(o.r),
            w: self.w.max(o.w),
        }
    }

    fn presence(self) -> (bool, bool) {
        (self.r > 0, self.w > 0)
    }

    fn text(self) -> String {
        let mut s = String::new();
        s.push_str(["", "r?", "r"][self.r as usize]);
        s.push_str(["", "w?", "w"][self.w as usize]);
        if s.is_empty() { "-".into() } else { s }
    }
}

// ---------------------------------------------------------------------------
// Architectural register families

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
enum Loc {
    Gpr(u8),
    Vec(u8),
    Mask(u8),
    St(u8),
    Mm(u8),
    Seg(u8),
    Tmm(u8),
    Cr(u8),
    Dr(u8),
    Tr(u8),
    Bnd(u8),
    Bsr,
    Other(u16),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Class {
    Gpr,
    Vec,
    Mask,
    St,
    Mm,
    Seg,
    Tmm,
    Cr,
    Dr,
    Tr,
    Bnd,
    Bsr,
    Other,
}

const SEGMENTS: [&str; 6] = ["ES", "CS", "SS", "DS", "FS", "GS"];
const GPRS: [&str; 8] = ["AX", "CX", "DX", "BX", "SP", "BP", "SI", "DI"];

impl Loc {
    fn of(r: Register) -> Self {
        let n = r.index();
        match r.id() {
            1..=132 => Self::Gpr(n),
            133..=228 => Self::Vec(n),
            229..=236 => Self::Mask(n),
            237..=244 => Self::St(n),
            245..=252 => Self::Mm(n),
            253..=260 => Self::Seg(n),
            261..=268 => Self::Tmm(n),
            389 => Self::Bsr,
            _ if r.is_cr() => Self::Cr(n),
            _ if r.is_dr() => Self::Dr(n),
            _ if r.is_tr() => Self::Tr(n),
            _ if r.is_bnd() => Self::Bnd(n),
            id => Self::Other(id),
        }
    }

    fn class(self) -> Class {
        match self {
            Self::Gpr(_) => Class::Gpr,
            Self::Vec(_) => Class::Vec,
            Self::Mask(_) => Class::Mask,
            Self::St(_) => Class::St,
            Self::Mm(_) => Class::Mm,
            Self::Seg(_) => Class::Seg,
            Self::Tmm(_) => Class::Tmm,
            Self::Cr(_) => Class::Cr,
            Self::Dr(_) => Class::Dr,
            Self::Tr(_) => Class::Tr,
            Self::Bnd(_) => Class::Bnd,
            Self::Bsr => Class::Bsr,
            Self::Other(_) => Class::Other,
        }
    }

    fn name(self) -> String {
        match self {
            Self::Gpr(n) if n < 8 => format!("r{}", GPRS[n as usize]),
            Self::Gpr(n) => format!("r{n}"),
            Self::Vec(n) => format!("vec{n}"),
            Self::Mask(n) => format!("k{n}"),
            Self::St(n) => format!("st{n}"),
            Self::Mm(n) => format!("mm{n}"),
            Self::Seg(n) => SEGMENTS
                .get(n as usize)
                .map_or_else(|| format!("seg{n}"), |s| s.to_string()),
            Self::Tmm(n) => format!("tmm{n}"),
            Self::Cr(n) => format!("cr{n}"),
            Self::Dr(n) => format!("dr{n}"),
            Self::Tr(n) => format!("tr{n}"),
            Self::Bnd(n) => format!("bnd{n}"),
            Self::Bsr => "bsr0".into(),
            Self::Other(id) => format!("reg#{id}"),
        }
    }
}

fn class_name(c: Class) -> &'static str {
    match c {
        Class::Gpr => "GPR",
        Class::Vec => "vector",
        Class::Mask => "mask",
        Class::St => "x87",
        Class::Mm => "MMX",
        Class::Seg => "segment",
        Class::Tmm => "tile",
        Class::Cr => "control",
        Class::Dr => "debug",
        Class::Tr => "test",
        Class::Bnd => "bounds",
        Class::Bsr => "BSR",
        Class::Other => "other",
    }
}

/// Family and width of a fixed XED general register name such as EAX or R9D.
fn gpr(name: &str) -> Option<(u8, u16)> {
    const LOW8: [&str; 8] = ["AL", "CL", "DL", "BL", "SPL", "BPL", "SIL", "DIL"];
    const HIGH8: [&str; 4] = ["AH", "CH", "DH", "BH"];
    if let Some(n) = LOW8.iter().position(|&s| s == name) {
        return Some((n as u8, 8));
    }
    if let Some(n) = HIGH8.iter().position(|&s| s == name) {
        return Some((n as u8, 8));
    }
    for (prefix, bits) in [("", 16), ("E", 32), ("R", 64)] {
        if let Some(rest) = name.strip_prefix(prefix)
            && let Some(n) = GPRS.iter().position(|&s| s == rest)
        {
            return Some((n as u8, bits));
        }
    }
    let rest = name.strip_prefix('R')?;
    let digits = rest.chars().take_while(char::is_ascii_digit).count();
    let n: u8 = rest[..digits].parse().ok()?;
    let bits = match &rest[digits..] {
        "" => 64,
        "D" => 32,
        "W" => 16,
        "B" => 8,
        _ => return None,
    };
    (8..32).contains(&n).then_some((n, bits))
}

fn numbered(name: &str, prefix: &str) -> Option<u8> {
    let rest = name.strip_prefix(prefix)?;
    (!rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit())).then(|| rest.parse().unwrap())
}

/// Meaning of an XED register operand value for one decoded instruction.
#[derive(Clone, Debug, Eq, PartialEq)]
enum XReg {
    /// Fixed or implicit register, with the fixed width when known.
    Loc(Loc, Option<u16>),
    /// Field-encoded register. Its identity comes from the aligned operand.
    Encoded(Class),
    /// EVEX writemask decoration (MASK1 or MASKNOT0).
    WriteMask,
    StackPush,
    StackPop,
    X87Push,
    X87Pop,
    X87Pop2,
    /// State Varcha has no register ID for.
    State(String),
    Invalid,
}

fn fixed(name: &str) -> XReg {
    let name = name.strip_prefix("XED_REG_").unwrap_or(name);
    if let Some((n, bits)) = gpr(name) {
        return XReg::Loc(Loc::Gpr(n), Some(bits));
    }
    for (prefix, bits) in [("XMM", 128), ("YMM", 256), ("ZMM", 512)] {
        if let Some(n) = numbered(name, prefix) {
            return XReg::Loc(Loc::Vec(n), Some(bits));
        }
    }
    type Make = fn(u8) -> Loc;
    let simple: [(&str, Make); 7] = [
        ("K", Loc::Mask),
        ("ST", Loc::St),
        ("MMX", Loc::Mm),
        ("TMM", Loc::Tmm),
        ("BND", Loc::Bnd),
        ("CR", Loc::Cr),
        ("DR", Loc::Dr),
    ];
    for (prefix, make) in simple {
        if let Some(n) = numbered(name, prefix) {
            return XReg::Loc(make(n), None);
        }
    }
    // The ACE block-scale register, Varcha's `Register::BSR0`.
    if name == "BSR0" {
        return XReg::Loc(Loc::Bsr, None);
    }
    if let Some(n) = SEGMENTS.iter().position(|&s| s == name) {
        return XReg::Loc(Loc::Seg(n as u8), Some(16));
    }
    match name {
        "STACKPUSH" => XReg::StackPush,
        "STACKPOP" => XReg::StackPop,
        "X87PUSH" => XReg::X87Push,
        "X87POP" => XReg::X87Pop,
        "X87POP2" => XReg::X87Pop2,
        "INVALID" => XReg::Invalid,
        "RIP" | "EIP" | "IP" => XReg::State("IP".into()),
        "RFLAGS" | "EFLAGS" | "FLAGS" => XReg::State("RFLAGS register".into()),
        "TR" => XReg::State("TR (task register)".into()),
        other => XReg::State(other.into()),
    }
}

fn nonterminal(name: &str, data_segment: u8) -> XReg {
    let b = name.as_bytes();
    if b.len() == 4
        && matches!(b[0], b'O' | b'A' | b'S')
        && matches!(b[1], b'r' | b'e')
        && let Some(n) = GPRS.iter().position(|&s| s == &name[2..])
    {
        return XReg::Loc(Loc::Gpr(n as u8), None);
    }
    match name {
        "rIP" => return XReg::State("IP".into()),
        "FINAL_DSEG" | "FINAL_DSEG1" => return XReg::Loc(Loc::Seg(data_segment), Some(16)),
        "FINAL_ESEG" | "FINAL_ESEG1" => return XReg::Loc(Loc::Seg(0), Some(16)),
        "FINAL_SSEG" | "FINAL_SSEG0" | "FINAL_SSEG1" => return XReg::Loc(Loc::Seg(2), Some(16)),
        "MASK1" | "MASKNOT0" => return XReg::WriteMask,
        _ => {}
    }
    let class = if name.starts_with("GPR") || name.starts_with("VGPR") || name.starts_with("A_GPR")
    {
        Class::Gpr
    } else if ["XMM", "YMM", "ZMM"].iter().any(|p| name.starts_with(p)) {
        Class::Vec
    } else if name.starts_with("MASK") {
        Class::Mask
    } else if name.starts_with("MMX") {
        Class::Mm
    } else if name == "X87" {
        Class::St
    } else if name.starts_with("TMM") {
        Class::Tmm
    } else if name.starts_with("BND") {
        Class::Bnd
    } else if name.starts_with("CR_") {
        Class::Cr
    } else if name.starts_with("DR_") {
        Class::Dr
    } else if name.starts_with("SEG") {
        Class::Seg
    } else {
        Class::Other
    };
    XReg::Encoded(class)
}

// ---------------------------------------------------------------------------
// Inventory input

struct Slot {
    iclass: String,
    pattern: String,
}

#[derive(Clone)]
struct Witness {
    mode: u32,
    slot: u32,
    iform: String,
    input: String,
    profile: String,
    result: String,
}

fn read_tsv(path: &Path) -> Vec<Vec<String>> {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut lines = text.lines();
    lines.next();
    lines
        .filter(|l| !l.is_empty())
        .map(|l| l.split('\t').map(str::to_string).collect())
        .collect()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The profile column of `witnesses.tsv`, as in `check_selection/rebuild.rs`.
fn profile(mode: u32, name: &str) -> Profile {
    let mut p = Profile { mode, ..DEFAULT };
    match name {
        "default" => {}
        "+force-reserved-nop" => p.extensions_1 |= FORCE_RESERVED_NOP,
        "+mpx" => p.extensions_1 |= MPX,
        "-bmi1" => p.options &= !BMI1,
        "-lzcnt" => p.options &= !LZCNT,
        "-sev-es" => p.extensions_1 &= !SEV_ES,
        "+no-wbnoinvd" => p.extensions_1 |= NO_WBNOINVD,
        "+p5-rep" => p.extensions_1 |= P5_REP,
        "+no-pause" => p.extensions_1 |= NO_PAUSE,
        "+short-ud0" => p.extensions |= SHORT_UD0,
        other => panic!("unrecognized XED profile: {other}"),
    }
    p
}

// ---------------------------------------------------------------------------
// Join

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Join {
    Exact(usize),
    Iform(usize),
    Similar(usize),
    Ambiguous,
    NoIclass,
    Dissimilar,
}

struct Index<'a> {
    records: &'a [Record],
    exact: HashMap<(&'a str, &'a str), Vec<usize>>,
    iform: HashMap<&'a str, Vec<usize>>,
    iclass: HashMap<&'a str, Vec<usize>>,
}

fn jaccard(a: &str, b: &str) -> f64 {
    let x: BTreeSet<&str> = a.split(' ').collect();
    let y: BTreeSet<&str> = b.split(' ').collect();
    x.intersection(&y).count() as f64 / x.union(&y).count() as f64
}

/// Declarations that matter here. Equal signatures make a tie harmless.
fn signature(r: &Record) -> String {
    let mut s = String::new();
    for op in &r.operands {
        let _ = write!(s, "{}={}:{}:{:?} ", op.name, op.value, op.action, op.vis);
    }
    for f in &r.flags {
        let _ = write!(s, "|{} {} {:?}", f.qualifier, f.semantics, f.actions);
    }
    let _ = write!(s, "|{:?}", r.attributes);
    s
}

impl<'a> Index<'a> {
    fn new(records: &'a [Record]) -> Self {
        let mut ix = Self {
            records,
            exact: HashMap::new(),
            iform: HashMap::new(),
            iclass: HashMap::new(),
        };
        for (n, r) in records.iter().enumerate() {
            ix.exact.entry((&r.iclass, &r.pattern)).or_default().push(n);
            if !r.iform.is_empty() {
                ix.iform.entry(&r.iform).or_default().push(n);
            }
            ix.iclass.entry(&r.iclass).or_default().push(n);
        }
        ix
    }

    fn best(&self, candidates: &[usize], pattern: &str) -> (usize, f64, bool) {
        let mut scored: Vec<(f64, usize)> = candidates
            .iter()
            .map(|&n| (jaccard(pattern, &self.records[n].pattern), n))
            .collect();
        scored.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
        let (score, n) = scored[0];
        let tie = scored[1..].iter().any(|&(s, m)| {
            s == score && signature(&self.records[m]) != signature(&self.records[n])
        });
        (n, score, tie)
    }

    fn join(&self, iform: &str, slot: &Slot) -> Join {
        if let Some(found) = self
            .exact
            .get(&(slot.iclass.as_str(), slot.pattern.as_str()))
        {
            return Join::Exact(found[0]);
        }
        if let Some(found) = self.iform.get(iform) {
            let (n, _, tie) = self.best(found, &slot.pattern);
            return if tie { Join::Ambiguous } else { Join::Iform(n) };
        }
        let Some(found) = self.iclass.get(slot.iclass.as_str()) else {
            return Join::NoIclass;
        };
        match self.best(found, &slot.pattern) {
            (_, score, _) if score < 0.8 => Join::Dissimilar,
            (_, _, true) => Join::Ambiguous,
            // A renamed IFORM keeps the old name as a prefix, as for the
            // `_N3` APX suffix. Other similar patterns can change operands.
            (n, _, false)
                if !self.records[n].iform.is_empty()
                    && iform.starts_with(&self.records[n].iform) =>
            {
                Join::Similar(n)
            }
            _ => Join::Dissimilar,
        }
    }
}

// ---------------------------------------------------------------------------
// Comparison of one witness

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Aspect {
    Flags,
    X87,
    Registers,
    Memory,
    State,
    /// `mxcsr` against XED MXCSR attributes and operands.
    Mxcsr,
    /// `x87_state` against XED X87CONTROL, X87TAG and X87STATUS.
    X87State,
}

const ASPECTS: [Aspect; 5] = [
    Aspect::Flags,
    Aspect::X87,
    Aspect::Registers,
    Aspect::Memory,
    Aspect::State,
];

impl Aspect {
    /// Class number prefix in the report.
    fn tag(self) -> &'static str {
        match self {
            Self::Flags => "F",
            Self::X87 => "X",
            Self::Registers => "R",
            Self::Memory => "M",
            Self::State => "S",
            Self::Mxcsr => "MX",
            Self::X87State => "XS",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Flags => "RFLAGS",
            Self::X87 => "x87",
            Self::Registers => "registers",
            Self::Memory => "memory",
            Self::State => "XED-only state",
            Self::Mxcsr => "MXCSR query",
            Self::X87State => "x87 state query",
        }
    }
}

fn flag_names(mask: u32) -> String {
    let names: Vec<String> = FLAG_BITS
        .iter()
        .filter(|(_, b)| mask & b == *b)
        .map(|(n, _)| n.to_ascii_uppercase())
        .collect();
    format!("{{{}}}", names.join(","))
}

fn c_names(mask: u16) -> String {
    let names: Vec<String> = C_BITS
        .iter()
        .filter(|(_, b)| mask & b != 0)
        .map(|(n, _)| format!("C{}", &n[2..]))
        .collect();
    format!("{{{}}}", names.join(","))
}

/// XED flag actions grouped by kind, at RFLAGS or status-word positions.
#[derive(Default)]
struct XedFlags {
    read: u32,
    modified: u32,
    zero: u32,
    one: u32,
    undefined: u32,
    pop: u32,
    may: bool,
    c_read: u16,
    c_modified: u16,
    c_undefined: u16,
}

/// The count XED uses to choose among IMM0, IMM1 and IMMx flag records.
/// XED masks the immediate to five bits, or six for 64-bit operands.
fn masked_count(rec: &Record, i: &Instruction<'_>) -> Option<u8> {
    if !rec.flags.iter().any(|f| f.qualifier.starts_with("imm")) {
        return None;
    }
    let mask = if width(i) == 64 { 63 } else { 31 };
    i.operands().iter().rev().find_map(|o| match *o {
        Operand::Imm(n) => Some(n as u8 & mask),
        Operand::Signed(n) => Some(n as u8 & mask),
        _ => None,
    })
}

fn xed_flags(rec: &Record, i: &Instruction<'_>) -> XedFlags {
    let mut x = XedFlags::default();
    let chosen = match rec.flags.as_slice() {
        [] => None,
        [only] if only.qualifier.is_empty() => Some(only),
        all if all.iter().any(|f| f.qualifier.starts_with("imm")) => {
            let case = match masked_count(rec, i) {
                Some(0) => "imm0",
                Some(1) => "imm1",
                _ => "immx",
            };
            all.iter().find(|f| f.qualifier == case)
        }
        all => {
            let rep = string_info(i).is_some_and(|s| s.repeat != Repeat::Once);
            all.iter()
                .find(|f| f.qualifier == if rep { "rep" } else { "norep" })
        }
    };
    let Some(f) = chosen else {
        return x;
    };
    x.may = f.semantics == "may";
    for (flag, action) in &f.actions {
        if let Some(&(_, bit)) = C_BITS.iter().find(|(n, _)| n == flag) {
            match action.as_str() {
                "tst" => x.c_read |= bit,
                "u" => x.c_undefined |= bit,
                _ => x.c_modified |= bit,
            }
            continue;
        }
        let Some(&(_, bit)) = FLAG_BITS.iter().find(|(n, _)| n == flag) else {
            panic!("unknown XED flag {flag} in {}", rec.iform);
        };
        match action.as_str() {
            "tst" => x.read |= bit,
            "mod" | "ah" => x.modified |= bit,
            "pop" => x.pop |= bit,
            "0" => x.zero |= bit,
            "1" => x.one |= bit,
            "u" => x.undefined |= bit,
            other => panic!("unknown XED flag action {other} in {}", rec.iform),
        }
    }
    x
}

/// Alignment item: one XED operand that can correspond to a Varcha operand.
#[derive(Clone, Copy)]
enum Item {
    Reg(Option<Loc>, Class),
    Mem(bool),
    Imm,
}

struct Compare<'a> {
    rec: &'a Record,
    i: &'a Instruction<'a>,
    mode: u32,
    events: Vec<Usage>,
    unknown_registers: bool,
    unknown_memory: bool,
    /// Masked immediate count of a count-qualified XED flags record.
    count: Option<u8>,
    /// Writemask register selected by EVEX.aaa, if any.
    mask: Option<u8>,
    data_segment: u8,
    /// Aspect, class key and variant detail of each difference.
    diffs: Vec<(Aspect, String, String)>,
    x87_applicable: bool,
    mx: MxOutcome,
    xs: XsOutcome,
}

/// Per-witness outcome of the `mxcsr` comparison.
#[derive(Clone, Copy, Default)]
struct MxOutcome {
    xed: bool,
    varcha: bool,
    /// `audit` reports the MXCSR category as an explicit unknown.
    unknown: bool,
    /// Whole-register transfer compared, and whether it agrees.
    image: Option<bool>,
}

/// Per-witness outcome of the `x87_state` comparison.
#[derive(Clone, Copy, Default)]
struct XsOutcome {
    applicable: bool,
    unknown: bool,
}

impl<'a> Compare<'a> {
    fn new(rec: &'a Record, i: &'a Instruction<'a>, mode: u32) -> Result<Self, String> {
        let mut events = Vec::new();
        let summary = usage(i, |u| events.push(u)).map_err(|e| format!("usage {e:?}"))?;
        let k = ((i.modifiers & MASK) >> 16) as u8;
        let data_segment = match (i.modifiers & SEGMENT_MASK) >> 8 {
            0x26 => 0,
            0x2e => 1,
            0x36 => 2,
            0x64 => 4,
            0x65 => 5,
            _ => 3,
        };
        Ok(Self {
            rec,
            i,
            mode,
            events,
            unknown_registers: summary.unknown & UNKNOWN_REGISTERS != 0,
            unknown_memory: summary.unknown & UNKNOWN_MEMORY != 0,
            count: masked_count(rec, i),
            mask: (k != 0).then_some(k),
            data_segment,
            diffs: Vec::new(),
            x87_applicable: false,
            mx: MxOutcome::default(),
            xs: XsOutcome::default(),
        })
    }

    fn diff(&mut self, aspect: Aspect, key: String, variant: String) {
        self.diffs.push((aspect, key, variant));
    }

    fn reg(&self, op: &Op) -> XReg {
        if op.nt {
            nonterminal(&op.value, self.data_segment)
        } else {
            fixed(&op.value)
        }
    }

    fn state(&mut self, what: &str, dir: &str) {
        let flag = if self.unknown_registers {
            " (Varcha UNKNOWN_REGISTERS)"
        } else {
            ""
        };
        self.diff(Aspect::State, what.into(), format!("{dir}{flag}"));
    }

    fn run(&mut self) {
        self.flags();
        self.x87();
        self.registers_and_memory();
        self.mxcsr_query();
        self.x87_state_query();
        let attributes: Vec<String> = self.rec.attributes.clone();
        for a in &attributes {
            let (name, dir) = match a.as_str() {
                "MXCSR" => ("MXCSR attribute", "r w?"),
                "MXCSR_RD" => ("MXCSR_RD attribute", "r"),
                "X87_CONTROL" => ("X87_CONTROL attribute", "x87 environment"),
                "X87_MMX_STATE_R" => ("x87/MMX state image", "r"),
                "X87_MMX_STATE_W" => ("x87/MMX state image", "w"),
                "X87_MMX_STATE_CW" => ("x87/MMX state image", "w?"),
                "XMM_STATE_R" => ("XMM state image", "r"),
                "XMM_STATE_W" => ("XMM state image", "w"),
                "XMM_STATE_CW" => ("XMM state image", "w?"),
                _ => continue,
            };
            self.state(name, dir);
        }
    }

    fn flags(&mut self) {
        let x = xed_flags(self.rec, self.i);
        let e = analyze(self.i, None);
        let info = flags(self.i, None);
        let xr = x.read & TRACKED;
        let vr = e.read & TRACKED;
        if xr & !vr != 0 {
            self.diff(Aspect::Flags, "read: XED only".into(), flag_names(xr & !vr));
        }
        if vr & !xr != 0 {
            self.diff(
                Aspect::Flags,
                "read: Varcha only".into(),
                flag_names(vr & !xr),
            );
        }
        let kind = |zero: u32, one: u32, modified: u32, undefined: u32, bit: u32| {
            if zero & bit != 0 {
                "0"
            } else if one & bit != 0 {
                "1"
            } else if modified & bit != 0 {
                "mod"
            } else if undefined & bit != 0 {
                "undefined"
            } else {
                "unchanged"
            }
        };
        let mut groups: BTreeMap<(&str, &str), u32> = BTreeMap::new();
        for &(_, bit) in &FLAG_BITS {
            if bit & TRACKED == 0 {
                continue;
            }
            let xk = kind(x.zero, x.one, x.modified | x.pop, x.undefined, bit);
            let vk = kind(e.cleared, e.set, e.written, e.undefined, bit);
            if xk != vk {
                *groups.entry((xk, vk)).or_default() |= bit;
            }
        }
        for ((xk, vk), mask) in groups {
            self.diff(
                Aspect::Flags,
                format!("write: XED {xk} / Varcha {vk}"),
                flag_names(mask),
            );
        }
        let xm = (x.modified | x.pop | x.zero | x.one | x.undefined) & TRACKED;
        let vm = (e.written | e.cleared | e.set | e.undefined) & TRACKED;
        let both = xm & vm;
        if x.may && both & !info.may_preserve != 0 {
            self.diff(
                Aspect::Flags,
                "condition: XED MAY / Varcha always".into(),
                flag_names(both & !info.may_preserve),
            );
        }
        if !x.may && both & info.may_preserve != 0 {
            self.diff(
                Aspect::Flags,
                "condition: XED MUST / Varcha may preserve".into(),
                flag_names(both & info.may_preserve),
            );
        }
        // Bits outside Varcha's tracked mask are XED-only state.
        for (what, mask) in [
            ("tst", x.read),
            ("mod", x.modified),
            ("pop", x.pop),
            ("0", x.zero),
            ("1", x.one),
            ("u", x.undefined),
        ] {
            let other = mask & !TRACKED;
            if other != 0 {
                self.diff(
                    Aspect::State,
                    "RFLAGS bits outside Varcha's mask".into(),
                    format!("{what} {}", flag_names(other)),
                );
            }
        }
    }

    fn x87(&mut self) {
        let x = xed_flags(self.rec, self.i);
        let condition = x87_condition(self.i);
        let stack = x87_stack(self.i);
        let mut xed_stack = "unchanged";
        let mut status = false;
        for op in &self.rec.operands {
            if op.name.starts_with("REG") && !op.nt {
                match fixed(&op.value) {
                    XReg::X87Push => xed_stack = "push",
                    XReg::X87Pop => xed_stack = "pop",
                    XReg::X87Pop2 => xed_stack = "pop twice",
                    XReg::State(s) if s == "X87STATUS" => status = true,
                    _ => {}
                }
            }
        }
        let xed_any = x.c_read | x.c_modified | x.c_undefined != 0;
        self.x87_applicable =
            xed_any || status || xed_stack != "unchanged" || condition.is_some() || stack.is_some();
        if status && condition.is_none() && !xed_any {
            self.diff(
                Aspect::X87,
                "X87STATUS: XED declares / Varcha x87_condition None".into(),
                String::new(),
            );
        }
        match condition {
            None if xed_any => {
                let all = x.c_read | x.c_modified | x.c_undefined;
                self.diff(
                    Aspect::X87,
                    "C0-C3: XED declares / Varcha x87_condition None".into(),
                    c_names(all),
                );
            }
            None => {}
            Some(c) => {
                let vm = c.written | c.cleared;
                let kind = |m: u16, u: u16, bit: u16| {
                    if m & bit != 0 {
                        "mod"
                    } else if u & bit != 0 {
                        "undefined"
                    } else {
                        "unchanged"
                    }
                };
                let mut groups: BTreeMap<(&str, &str), u16> = BTreeMap::new();
                for &(_, bit) in &C_BITS {
                    let xk = kind(x.c_modified, x.c_undefined, bit);
                    let vk = kind(vm, c.undefined, bit);
                    if xk != vk {
                        *groups.entry((xk, vk)).or_default() |= bit;
                    }
                }
                for ((xk, vk), mask) in groups {
                    self.diff(
                        Aspect::X87,
                        format!("C0-C3 write: XED {xk} / Varcha {vk}"),
                        c_names(mask),
                    );
                }
                if c.read & !x.c_read != 0 {
                    self.diff(
                        Aspect::X87,
                        "C0-C3 read: Varcha only".into(),
                        c_names(c.read & !x.c_read),
                    );
                }
                if x.c_read & !c.read != 0 {
                    self.diff(
                        Aspect::X87,
                        "C0-C3 read: XED only".into(),
                        c_names(x.c_read & !c.read),
                    );
                }
            }
        }
        let varcha = match stack {
            None => "None",
            Some(X87StackEffect::Unchanged) => "unchanged",
            Some(X87StackEffect::Push) => "push",
            Some(X87StackEffect::ConditionalPush) => "conditional push",
            Some(X87StackEffect::Pop) => "pop",
            Some(X87StackEffect::PopTwice) => "pop twice",
            Some(X87StackEffect::IncrementTop) => "increment TOP",
            Some(X87StackEffect::DecrementTop) => "decrement TOP",
            Some(X87StackEffect::Reset) => "reset",
            Some(X87StackEffect::Restore) => "restore",
        };
        let same = varcha == xed_stack || (varcha == "None" && xed_stack == "unchanged");
        if !same {
            self.diff(
                Aspect::X87,
                format!("TOP: XED {xed_stack} / Varcha {varcha}"),
                String::new(),
            );
        }
    }

    /// MXCSR use and whole-register transfer against `mxcsr` and `audit`.
    fn mxcsr_query(&mut self) {
        let rec = self.rec;
        let mut xed_image: Option<Dir> = None;
        for op in &rec.operands {
            if op.name.starts_with("REG") && !op.nt && op.value == "XED_REG_MXCSR" {
                xed_image = Some(xed_image.unwrap_or_default().merge(Dir::xed(&op.action)));
            }
        }
        let attr = |n: &str| rec.attributes.iter().any(|a| a == n);
        let mut basis = Vec::new();
        if attr("MXCSR") {
            basis.push("attribute MXCSR");
        }
        if attr("MXCSR_RD") {
            basis.push("attribute MXCSR_RD");
        }
        if xed_image.is_some() {
            basis.push("operand");
        }
        let state = rec
            .attributes
            .iter()
            .find(|a| a.starts_with("XMM_STATE"))
            .map_or(String::new(), |a| format!("XED {a}"));
        let v = mxcsr(self.i);
        let unknown = audit(self.i).is_ok_and(|a| matches!(a.mxcsr, Coverage::Unknown(_)));
        let xed = !basis.is_empty();
        self.mx = MxOutcome {
            xed,
            varcha: v.is_some(),
            unknown,
            image: None,
        };
        match (xed, v) {
            (true, None) => {
                let key = if unknown {
                    "uses: XED MXCSR / Varcha explicit unknown (audit)"
                } else {
                    "uses: XED MXCSR / Varcha none"
                };
                self.diff(Aspect::Mxcsr, key.into(), basis.join(" + "));
            }
            (false, Some(m)) => {
                let variant = format!("{} {state}", mxcsr_text(m));
                self.diff(
                    Aspect::Mxcsr,
                    "uses: XED none / Varcha MXCSR".into(),
                    variant.trim().into(),
                );
            }
            (false, None) if unknown => {
                self.diff(
                    Aspect::Mxcsr,
                    "uses: XED none / Varcha explicit unknown (audit)".into(),
                    state.clone(),
                );
            }
            (true, Some(m)) if m == Mxcsr::default() => {
                self.diff(
                    Aspect::Mxcsr,
                    "uses: both, Varcha reports no field".into(),
                    basis.join(" + "),
                );
            }
            _ => {}
        }
        let varcha_image = v.and_then(|m| m.image).map(Dir::varcha);
        if xed_image.is_some() || varcha_image.is_some() {
            let agree = xed_image == varcha_image;
            self.mx.image = Some(agree);
            if !agree {
                let x = xed_image.unwrap_or_default().text();
                let y = varcha_image.unwrap_or_default().text();
                self.diff(Aspect::Mxcsr, format!("image: XED {x} / Varcha {y}"), state);
            }
        }
    }

    /// x87 control, tag and status words against `x87_state` and `audit`.
    fn x87_state_query(&mut self) {
        let rec = self.rec;
        // Control, tags and status.
        let mut fields: [Option<Dir>; 3] = [None; 3];
        for op in &rec.operands {
            if !op.name.starts_with("REG") || op.nt {
                continue;
            }
            let k = match op.value.as_str() {
                "XED_REG_X87CONTROL" => 0,
                "XED_REG_X87TAG" => 1,
                "XED_REG_X87STATUS" => 2,
                _ => continue,
            };
            fields[k] = Some(fields[k].unwrap_or_default().merge(Dir::xed(&op.action)));
        }
        let attr = |n: &str| rec.attributes.iter().any(|a| a == n);
        // The save-image attributes stand for all three words where XED
        // names no operand.
        let mut image: Option<Dir> = None;
        for (a, d) in [
            ("X87_MMX_STATE_R", Dir::READ),
            ("X87_MMX_STATE_W", Dir::WRITE),
            ("X87_MMX_STATE_CW", Dir { r: 0, w: 1 }),
        ] {
            if attr(a) {
                image = Some(image.unwrap_or_default().merge(d));
            }
        }
        let mut via_attribute = false;
        if let Some(d) = image {
            for f in fields.iter_mut().filter(|f| f.is_none()) {
                *f = Some(d);
                via_attribute = true;
            }
        }
        let control_attribute = attr("X87_CONTROL");
        let x = x87_state(self.i);
        let unknown = audit(self.i).is_ok_and(|a| matches!(a.x87, Coverage::Unknown(_)));
        let xed_any = fields.iter().any(Option::is_some) || control_attribute;
        self.xs = XsOutcome {
            applicable: xed_any || x.is_some(),
            unknown,
        };
        const NAMES: [&str; 3] = ["control", "tags", "status"];
        let Some(v) = x else {
            if xed_any {
                let declared: Vec<String> = fields
                    .iter()
                    .zip(NAMES)
                    .filter_map(|(f, n)| f.map(|d| format!("{n} {}", d.text())))
                    .chain(control_attribute.then(|| "X87_CONTROL".to_string()))
                    .collect();
                let key = if unknown {
                    "XED declares / Varcha explicit unknown (audit)"
                } else {
                    "XED declares / Varcha x87_state None"
                };
                self.diff(Aspect::X87State, key.into(), declared.join(" + "));
            }
            return;
        };
        let context = if v.top_reset {
            "MMX form"
        } else if via_attribute {
            "XED from X87_MMX_STATE attribute"
        } else if control_attribute {
            "X87_CONTROL form"
        } else {
            ""
        };
        let ours = [v.control, v.tags, v.status].map(|a| a.map(Dir::varcha));
        for (k, name) in NAMES.iter().enumerate() {
            let xd = fields[k].unwrap_or_default();
            let vd = ours[k].unwrap_or_default();
            if xd == vd {
                continue;
            }
            // Requested classification: computational forms read the
            // masks, RC and PC, and can raise an exception.
            let computational =
                v.control == Some(Access::Read) && v.status == Some(Access::ConditionalWrite);
            let expected = match k {
                0 => xd == Dir::default() && vd == Dir::READ && computational,
                2 => computational && xd == Dir::WRITE && vd == Dir { r: 0, w: 1 },
                _ => false,
            };
            let prefix = if expected { "expected: " } else { "" };
            self.diff(
                Aspect::X87State,
                format!("{prefix}{name}: XED {} / Varcha {}", xd.text(), vd.text()),
                context.into(),
            );
        }
        if v.top_reset {
            self.diff(
                Aspect::X87State,
                "TOP reset: XED - / Varcha yes".into(),
                context.into(),
            );
        }
    }

    /// XED operands that can line up with Varcha's operand list.
    fn items(&self) -> Vec<(usize, Item)> {
        let mut out = Vec::new();
        for (k, op) in self.rec.operands.iter().enumerate() {
            let shown = op.vis != Vis::Supp;
            let item = if op.name.starts_with("REG") {
                match self.reg(op) {
                    XReg::Loc(l, _) => Item::Reg(Some(l), l.class()),
                    XReg::Encoded(c) => Item::Reg(None, c),
                    _ => continue,
                }
            } else if op.name.starts_with("MEM") || op.name == "AGEN" {
                Item::Mem(shown)
            } else if shown
                && (op.name.starts_with("IMM")
                    || matches!(op.name.as_str(), "RELBR" | "ABSBR" | "PTR"))
            {
                Item::Imm
            } else {
                continue;
            };
            out.push((k, item));
        }
        out
    }

    /// Order-preserving alignment of XED and Varcha operands. Returns
    /// the Varcha operand index for each XED operand index.
    fn align(&self) -> HashMap<usize, usize> {
        let x = self.items();
        let v = self.i.operands();
        let score = |item: &Item, o: &Operand<'_>| -> Option<i32> {
            match (*item, *o) {
                (Item::Reg(loc, class), Operand::Reg(id)) => {
                    let l = Loc::of(Register::from_id(id).ok()?);
                    match loc {
                        Some(want) => (want == l).then_some(4),
                        None => (class == l.class()).then_some(3),
                    }
                }
                (Item::Mem(_), Operand::Mem(_)) => Some(3),
                (Item::Imm, Operand::Imm(_) | Operand::Signed(_) | Operand::Target(_)) => Some(2),
                _ => None,
            }
        };
        let skip_x = |item: &Item| match item {
            Item::Reg(Some(_), _) | Item::Mem(false) => 0,
            Item::Reg(None, _) | Item::Mem(true) => -3,
            Item::Imm => -1,
        };
        let (n, m) = (x.len(), v.len());
        let mut best = vec![vec![0i32; m + 1]; n + 1];
        for a in (0..=n).rev() {
            for b in (0..=m).rev() {
                if a == n && b == m {
                    continue;
                }
                let mut s = i32::MIN;
                if a < n
                    && b < m
                    && let Some(gain) = score(&x[a].1, &v[b])
                {
                    s = s.max(gain + best[a + 1][b + 1]);
                }
                if a < n {
                    s = s.max(skip_x(&x[a].1) + best[a + 1][b]);
                }
                if b < m {
                    s = s.max(-1 + best[a][b + 1]);
                }
                best[a][b] = s;
            }
        }
        let mut map = HashMap::new();
        let (mut a, mut b) = (0, 0);
        while a < n || b < m {
            if a < n
                && b < m
                && let Some(gain) = score(&x[a].1, &v[b])
                && best[a][b] == gain + best[a + 1][b + 1]
            {
                map.insert(x[a].0, b);
                a += 1;
                b += 1;
            } else if a < n && best[a][b] == skip_x(&x[a].1) + best[a + 1][b] {
                a += 1;
            } else {
                b += 1;
            }
        }
        // XED lists some implicit memory operands after the registers that
        // Varcha displays first, as for MASKMOVQ. Pair the leftovers in order.
        let used: Vec<usize> = map.values().copied().collect();
        let free_v = (0..m).filter(|b| !used.contains(b) && matches!(v[*b], Operand::Mem(_)));
        let free_x: Vec<usize> = x
            .iter()
            .filter(|(k, item)| matches!(item, Item::Mem(_)) && !map.contains_key(k))
            .map(|(k, _)| *k)
            .collect();
        for (k, b) in free_x.into_iter().zip(free_v) {
            map.insert(k, b);
        }
        map
    }

    fn registers_and_memory(&mut self) {
        let aligned = self.align();
        let ops = self.i.operands();
        let vreg = |n: usize| match ops.get(n) {
            Some(Operand::Reg(id)) => Register::from_id(*id).ok(),
            _ => None,
        };
        let rec = self.rec;
        let mut xed: BTreeMap<Loc, Dir> = BTreeMap::new();
        let mut xmem: BTreeMap<&str, Dir> = BTreeMap::new();
        // Address registers of a memory operand stay in the comparison
        // only where the XED record names them (BASEn, INDEX, SEGn).
        let mut keep: Vec<(usize, UseRole)> = Vec::new();
        for (k, op) in rec.operands.iter().enumerate() {
            let dir = Dir::xed(&op.action);
            let name = op.name.as_str();
            if name.starts_with("MEM") || name == "AGEN" {
                let index = if name == "AGEN" { "0" } else { &name[3..] };
                let seg = rec
                    .operands
                    .iter()
                    .find(|o| o.name == format!("SEG{index}"));
                let base = rec
                    .operands
                    .iter()
                    .find(|o| o.name == format!("BASE{index}"));
                let stack = seg.is_some_and(|s| s.value.starts_with("FINAL_SSEG"))
                    || base.is_some_and(|b| b.value == "SrSP");
                let category = if name == "AGEN" {
                    "address"
                } else if stack {
                    "stack"
                } else {
                    "data"
                };
                let d = if name == "AGEN" { Dir::READ } else { dir };
                let e = xmem.entry(category).or_default();
                *e = e.merge(d);
                if let Some(&n) = aligned.get(&k) {
                    if base.is_some() {
                        keep.push((n, UseRole::AddressBase));
                    }
                    if seg.is_some() {
                        keep.push((n, UseRole::Segment));
                    }
                    if index == "0" && rec.operands.iter().any(|o| o.name == "INDEX") {
                        keep.push((n, UseRole::AddressIndex));
                    }
                }
                continue;
            }
            if !(name.starts_with("REG")
                || name.starts_with("BASE")
                || name.starts_with("SEG")
                || name == "INDEX")
            {
                continue;
            }
            let what = self.reg(op);
            match what {
                XReg::Loc(l, bits) => {
                    if let Some(&n) = aligned.get(&k) {
                        let v = vreg(n).unwrap();
                        let label = format!("{} (fixed)", l.name());
                        self.explicit(n, v, dir, &label);
                        if let Some(bits) = bits
                            && l.class() == Class::Gpr
                            && v.bits() != bits
                        {
                            self.diff(
                                Aspect::Registers,
                                "operand width: fixed XED register / Varcha width".into(),
                                format!(
                                    "{} / {}-bit",
                                    op.value.trim_start_matches("XED_REG_"),
                                    v.bits()
                                ),
                            );
                        }
                    } else {
                        let e = xed.entry(l).or_default();
                        *e = e.merge(dir);
                    }
                }
                XReg::Encoded(class) => {
                    if let Some(&n) = aligned.get(&k) {
                        let v = vreg(n).unwrap();
                        self.explicit(n, v, dir, class_name(class));
                    } else if let Some(index) = name.strip_prefix("BASE") {
                        // An address held in a register field, as for
                        // MOVDIR64B and ENQCMD. Take it from the memory operand.
                        let mem = format!("MEM{index}");
                        let base = rec
                            .operands
                            .iter()
                            .position(|o| o.name == mem)
                            .and_then(|m| aligned.get(&m))
                            .and_then(|&n| match ops[n] {
                                Operand::Mem(m) => Register::from_id(m.base).ok(),
                                _ => None,
                            });
                        // Varcha can instead show the address register as a
                        // register operand, like XED REG0. That read is compared there.
                        let shown = rec.operands.iter().enumerate().any(|(r, o)| {
                            o.name.starts_with("REG")
                                && o.nt
                                && o.value == op.value
                                && aligned.contains_key(&r)
                        });
                        match base {
                            Some(r) => {
                                let e = xed.entry(Loc::of(r)).or_default();
                                *e = e.merge(dir);
                            }
                            None if shown => {}
                            None => self.diff(
                                Aspect::Registers,
                                "unaligned: XED address register has no Varcha memory operand"
                                    .into(),
                                format!("{}()", op.value),
                            ),
                        }
                    } else {
                        self.diff(
                            Aspect::Registers,
                            format!(
                                "unaligned: XED {} operand has no Varcha operand",
                                class_name(class)
                            ),
                            format!("{}()", op.value),
                        );
                    }
                }
                XReg::WriteMask => {
                    if let Some(k) = self.mask {
                        let e = xed.entry(Loc::Mask(k)).or_default();
                        *e = e.merge(dir);
                    }
                }
                XReg::StackPush | XReg::StackPop => {
                    let e = xed.entry(Loc::Gpr(4)).or_default();
                    *e = e.merge(Dir::RW);
                    let e = xed.entry(Loc::Seg(2)).or_default();
                    *e = e.merge(Dir::READ);
                    let d = if what == XReg::StackPush {
                        Dir::WRITE
                    } else {
                        Dir::READ
                    };
                    let e = xmem.entry("stack").or_default();
                    *e = e.merge(d);
                }
                XReg::X87Push | XReg::X87Pop | XReg::X87Pop2 | XReg::Invalid => {}
                XReg::State(s) => self.state(&format!("{s} operand"), &dir.text()),
            }
        }
        // Varcha register locations outside the aligned explicit operands.
        let mut varcha: BTreeMap<Loc, Dir> = BTreeMap::new();
        let mut vmem: BTreeMap<&str, Dir> = BTreeMap::new();
        let matched: Vec<usize> = aligned.values().copied().collect();
        for u in &self.events {
            match u {
                Usage::Register(r) => {
                    let l = Loc::of(r.register);
                    if let Some(n) = r.operand.map(usize::from) {
                        let consumed = matched.contains(&n)
                            && vreg(n).is_some_and(|v| Loc::of(v) == l)
                            && matches!(r.role, UseRole::Operand | UseRole::String);
                        let address = matches!(ops.get(n), Some(Operand::Mem(_)))
                            && matches!(
                                r.role,
                                UseRole::AddressBase | UseRole::AddressIndex | UseRole::Segment
                            )
                            && !keep.contains(&(n, r.role));
                        if consumed || address {
                            continue;
                        }
                    }
                    let e = varcha.entry(l).or_default();
                    *e = e.merge(Dir::varcha(r.access));
                }
                Usage::Memory(m) => {
                    let category = if m.access == Access::Address {
                        "address"
                    } else if m.role == UseRole::Stack {
                        "stack"
                    } else {
                        "data"
                    };
                    let d = if m.access == Access::Address {
                        Dir::READ
                    } else {
                        Dir::varcha(m.access)
                    };
                    let e = vmem.entry(category).or_default();
                    *e = e.merge(d);
                }
            }
        }
        // One class per register kind and direction pair, listing the
        // registers, so that save/restore forms give one class.
        let locs: BTreeSet<Loc> = xed.keys().chain(varcha.keys()).copied().collect();
        let mut groups: BTreeMap<(&str, &str, String, String), Vec<Loc>> = BTreeMap::new();
        for l in locs {
            let x = xed.get(&l).copied().unwrap_or_default();
            let v = varcha.get(&l).copied().unwrap_or_default();
            if x == v {
                continue;
            }
            let kind = if matches!(l, Loc::Seg(0..=3)) && self.mode == 64 {
                "flat segment (64-bit)"
            } else {
                class_name(l.class())
            };
            let prefix = if x.presence() == v.presence() {
                "implicit conditional"
            } else {
                "implicit"
            };
            groups
                .entry((prefix, kind, x.text(), v.text()))
                .or_default()
                .push(l);
        }
        for ((prefix, kind, x, v), list) in groups {
            // Say whether Varcha signals possible further registers where
            // XED names one that Varcha omits.
            let unknown = if self.unknown_registers && v == "-" {
                " (Varcha UNKNOWN_REGISTERS)"
            } else {
                ""
            };
            let (key, variant) = if x == "-" {
                (
                    format!("implicit {kind}: Varcha only"),
                    format!("{v} {}", ranges(&list)),
                )
            } else if v == "-" {
                (
                    format!("implicit {kind}: XED only"),
                    format!("{x} {}{unknown}", ranges(&list)),
                )
            } else {
                (
                    format!("{prefix} {kind}: XED {x} / Varcha {v}"),
                    ranges(&list),
                )
            };
            self.diff(Aspect::Registers, key, variant);
        }
        let tag = self.tag();
        let mut parts = Vec::new();
        for category in ["data", "stack", "address"] {
            let x = xmem.get(category).copied().unwrap_or_default();
            let v = vmem.get(category).copied().unwrap_or_default();
            if x != v {
                let text = |d: Dir| {
                    if category == "address" {
                        if d.r > 0 { "a".into() } else { "-".into() }
                    } else {
                        d.text()
                    }
                };
                parts.push(format!("{category} XED {} / Varcha {}", text(x), text(v)));
            }
        }
        if !parts.is_empty() {
            let unknown = if self.unknown_memory {
                " Varcha UNKNOWN_MEMORY"
            } else {
                ""
            };
            self.diff(
                Aspect::Memory,
                parts.join("; "),
                format!("{tag}{unknown}").trim().to_string(),
            );
        }
    }

    /// Context that explains most conditional accesses: the EVEX
    /// writemask, or a zero shift count selected by XED's IMM0 record.
    fn tag(&self) -> &'static str {
        match (self.mask, self.i.modifiers & ZEROING != 0, self.count) {
            (_, _, Some(0)) => " count 0",
            (None, _, _) => "",
            (Some(_), false, _) => " EVEX merge-masked",
            (Some(_), true, _) => " EVEX zero-masked",
        }
    }

    /// Compare an aligned explicit register operand.
    fn explicit(&mut self, n: usize, v: Register, x: Dir, label: &str) {
        let l = Loc::of(v);
        let mut d = Dir::default();
        for u in &self.events {
            if let Usage::Register(r) = u
                && r.operand == Some(n as u8)
                && Loc::of(r.register) == l
                && matches!(r.role, UseRole::Operand | UseRole::String)
            {
                d = d.merge(Dir::varcha(r.access));
            }
        }
        if d != x {
            let prefix = if d.presence() == x.presence() {
                "operand conditional"
            } else {
                "operand"
            };
            let tag = self.tag();
            self.diff(
                Aspect::Registers,
                format!("{prefix} {label}: XED {} / Varcha {}", x.text(), d.text()),
                tag.trim().to_string(),
            );
        }
    }
}

impl Compare<'_> {
    /// Print both sides of one witness to standard error.
    fn explain(&self, w: &Witness) {
        let r = self.rec;
        let i = self.i;
        eprintln!(
            "EXPLAIN {} slot {} {} {} profile {} result {}",
            w.mode, w.slot, w.iform, w.input, w.profile, w.result
        );
        eprintln!("  XED {} {} [{}] {}", r.iclass, r.iform, r.file, r.pattern);
        for (k, op) in r.operands.iter().enumerate() {
            let register = ["REG", "BASE", "SEG", "INDEX"]
                .iter()
                .any(|p| op.name.starts_with(p));
            if register {
                eprintln!("    op{k} {op:?} -> {:?}", self.reg(op));
            } else {
                eprintln!("    op{k} {op:?}");
            }
        }
        eprintln!("    flags {:?}", r.flags);
        eprintln!("    attributes {:?}", r.attributes);
        eprintln!(
            "  Varcha {} {:?} modifiers {:#x}",
            i.mnemonic,
            i.operands(),
            i.modifiers
        );
        let f = flags(i, None);
        eprintln!(
            "    effects {:?} may_preserve {:#x}",
            f.effects, f.may_preserve
        );
        eprintln!(
            "    x87_condition {:?} x87_stack {:?}",
            x87_condition(i),
            x87_stack(i)
        );
        for u in &self.events {
            eprintln!("    {u:?}");
        }
        let mut aligned: Vec<(usize, usize)> = self.align().into_iter().collect();
        aligned.sort();
        eprintln!("  aligned XED op -> Varcha operand {aligned:?}");
        for (a, key, variant) in &self.diffs {
            eprintln!("  DIFF {}: {key} {variant}", a.name());
        }
    }
}

/// Short description of a `Mxcsr` result.
fn mxcsr_text(m: Mxcsr) -> String {
    if let Some(a) = m.image {
        return format!("image {}", Dir::varcha(a).text());
    }
    let names = ["IE", "DE", "ZE", "OE", "UE", "PE"];
    let flags: Vec<&str> = names
        .iter()
        .enumerate()
        .filter(|(n, _)| m.exceptions & (1 << n) != 0)
        .map(|(_, f)| *f)
        .collect();
    let mut parts = Vec::new();
    if m.rounding {
        parts.push("RC".to_string());
    }
    if m.daz {
        parts.push("DAZ".to_string());
    }
    if !flags.is_empty() {
        parts.push(format!("{{{}}}", flags.join(",")));
    }
    if parts.is_empty() {
        "no field".into()
    } else {
        parts.join(" ")
    }
}

/// Compact register list, such as `{vec0-31,k0-7}`.
fn ranges(list: &[Loc]) -> String {
    let index = |l: Loc| -> Option<(u8, u8)> {
        let (kind, n) = match l {
            Loc::Gpr(n) => (0, n),
            Loc::Vec(n) => (1, n),
            Loc::Mask(n) => (2, n),
            Loc::St(n) => (3, n),
            Loc::Mm(n) => (4, n),
            Loc::Tmm(n) => (5, n),
            Loc::Cr(n) => (6, n),
            Loc::Dr(n) => (7, n),
            Loc::Bnd(n) => (8, n),
            _ => return None,
        };
        Some((kind, n))
    };
    let mut parts: Vec<String> = Vec::new();
    let mut k = 0;
    while k < list.len() {
        let mut end = k;
        while let (Some((a, x)), Some((b, y))) =
            (index(list[end]), list.get(end + 1).and_then(|&l| index(l)))
        {
            if a != b || y != x + 1 {
                break;
            }
            end += 1;
        }
        if end >= k + 2 {
            parts.push(format!("{}-{}", list[k].name(), list[end].name()));
        } else {
            parts.extend(list[k..=end].iter().map(|l| l.name()));
        }
        k = end + 1;
    }
    format!("{{{}}}", parts.join(","))
}

// ---------------------------------------------------------------------------
// Report

#[derive(Default)]
struct ClassStat {
    witnesses: usize,
    by_iclass: BTreeMap<String, usize>,
    variants: BTreeMap<String, usize>,
    /// Up to three examples, the first of each variant in input order.
    examples: Vec<(String, String)>,
}

#[derive(Default, Clone, Copy)]
struct Totals {
    witnesses: usize,
    exact: usize,
    iform: usize,
    similar: usize,
    unmatched: usize,
    excluded: usize,
    failed: usize,
    compared: usize,
    flags: usize,
    x87: usize,
    x87_applicable: usize,
    registers: usize,
    memory: usize,
    all: usize,
    state: usize,
}

impl std::ops::AddAssign for Totals {
    fn add_assign(&mut self, o: Self) {
        self.witnesses += o.witnesses;
        self.exact += o.exact;
        self.iform += o.iform;
        self.similar += o.similar;
        self.unmatched += o.unmatched;
        self.excluded += o.excluded;
        self.failed += o.failed;
        self.compared += o.compared;
        self.flags += o.flags;
        self.x87 += o.x87;
        self.x87_applicable += o.x87_applicable;
        self.registers += o.registers;
        self.memory += o.memory;
        self.all += o.all;
        self.state += o.state;
    }
}

/// Reviewed judgement for each class seen with XED v2025.06.08, the pinned
/// v2026.11.29 (65b44abb) and the inventory witnesses. "Varcha" or "XED"
/// names the side that matches the cited rule. "Design" marks a deliberate
/// modelling difference.
const VERDICTS: &[(Aspect, &str, &str)] = &[
    (
        Aspect::Flags,
        "read: Varcha only",
        "Varcha right. CCMPcc/CTESTcc test their source condition (APX spec, CCMP/CTEST); \
      64-bit SYSCALL copies RFLAGS to R11 (SDM SYSCALL), VMRUN saves host RFLAGS (AMD APM) and \
      INT n/INT3/INTO/INT1 push the flags image (SDM INT n: Push(EFLAGS)). SAVEPREVSSP {CF}: \
      uncertain.",
    ),
    (
        Aspect::Flags,
        "write: XED undefined / Varcha mod",
        "{AF} SBB: Varcha right, SDM SBB sets AF from the result (XED af-u is a datafile error). \
      {OF} shifts, rotates and SHLD/SHRD by CL: OF is defined only for a masked count of 1 \
      (SDM SAL/SHL, RCL/ROL, SHLD); XED reports the count>1 case, Varcha the count=1 case. \
      Both partial.",
    ),
    (
        Aspect::Flags,
        "write: XED 0 / Varcha mod",
        "BLSI {CF}: Varcha right (SDM BLSI: CF set if the source is nonzero). CTEST* {OF}: Varcha \
      right, the false path loads OF from EVEX.DFV (APX). VCOMX*/VUCOMX* {SF,OF}: Varcha follows \
      AVX10.2 chapter 8 (OF/SF written); uncertain against XED's older table.",
    ),
    (
        Aspect::Flags,
        "write: XED mod / Varcha 0",
        "Varcha right (operand- or encoding-specific constants): SAR by 1 clears OF (SDM SAR); \
      VMsucceed/VMfail clear PF/AF/SF/OF and VMPTRST always succeeds (SDM VMX conventions); \
      CLI clears IF; legacy SYSCALL clears IF (AMD APM); CCMPF/CTESTF use DFV; SUB/XOR r,r; \
      INT n/INT3/INTO delivery through an interrupt gate clears IF, and in real-address mode \
      AC (SDM INT n; Varcha marks both may-preserve). SEAMOPS {CF}, SEAMCALL {ZF}: uncertain.",
    ),
    (
        Aspect::Flags,
        "write: XED unchanged / Varcha undefined",
        "Varcha right: MOV to or from CRn/DRn leaves OF, SF, ZF, AF, PF and CF undefined \
      (SDM MOV-Move to/from Control and Debug Registers); XED declares no FLAGS.",
    ),
    (
        Aspect::Flags,
        "read: XED only",
        "Varcha right as a dependency. REPE/REPNE CMPS/SCAS {ZF}: the termination test reads the ZF \
      produced by the iteration, not the incoming ZF (SDM REP). RCL/RCR full carry ring {CF}: the \
      rotate loop runs zero times. 16-bit PUSHF {AC}: AC is outside the 16-bit image.",
    ),
    (
        Aspect::Flags,
        "write: XED unchanged / Varcha 0",
        "Varcha right: PTEST/VTESTPS/VTESTPD clear OF, AF, PF and SF (SDM PTEST); TESTUI, CLRSSBSY, \
      RSTORSSP, RDPRU and MCOMMIT clear the other status flags; SKINIT resets RFLAGS (AMD APM); \
      INT1 is delivered like INT n (SDM INT n/INTO/INT3/INT1), XED declares no FLAGS for it. \
      PBNDKB: likely, not checked against Intel text.",
    ),
    (
        Aspect::Flags,
        "write: XED mod / Varcha 1",
        "Varcha right as a refinement: SUB/XOR r,r set ZF and PF, STI and legacy SYSRET set IF, \
      CCMPF/CTESTF constants come from DFV.",
    ),
    (
        Aspect::Flags,
        "write: XED undefined / Varcha 0",
        "BEXTR {CF,OF}: Varcha right (SDM BEXTR clears all flags except ZF; AF, SF, PF undefined). \
      CTESTF {AF}: Varcha right (false path clears AF). SAR by CL {OF}: SDM leaves OF undefined \
      for counts above 1, so XED matches the text; Varcha's zero matches the measured models in \
      FLAGS.md but is stronger than the SDM.",
    ),
    (
        Aspect::Flags,
        "write: XED mod / Varcha undefined",
        "Varcha right: SHL/SHR with an immediate count >= the operand width leave CF undefined \
      (SDM SAL/SHL), SHLD/SHRD counts above the operand size leave result and flags undefined \
      (SDM SHLD/SHRD).",
    ),
    (
        Aspect::Flags,
        "write: XED mod / Varcha unchanged",
        "Mixed. Varcha right for RCL/RCR full rings {CF}, 16-bit POPF/IRET {AC}, legacy \
      SYSCALL_AMD/SYSRET_AMD (AMD APM: only IF, RF, VM change) and INT/INT3/INTO {AC} in 32- \
      and 64-bit code (SDM INT n clears AC only in real-address mode). VMCALL {IF,DF,AC}: a VM \
      exit and the later entry replace RFLAGS; Varcha keeps the documented vm-transfer flags \
      gap for it.",
    ),
    (
        Aspect::Flags,
        "write: XED unchanged / Varcha mod",
        "Varcha right: ENCLS/ENCLU/ENCLV leaves report errors in ZF/CF, RDPRU/CLRSSBSY/RSTORSSP set \
      CF, UIRET restores RFLAGS from its frame, PBNDKB sets ZF, VMRUN loads the guest RFLAGS \
      from the VMCB (AMD APM Vol. 2 15.5.1); XED declares no FLAGS. VMFUNC: uncertain (SDM \
      VMFUNC leaf 0 lists no flag change).",
    ),
    (
        Aspect::Flags,
        "write: XED 0 / Varcha 1",
        "Varcha right: CTESTF takes OF from EVEX.DFV (APX).",
    ),
    (
        Aspect::Flags,
        "condition: XED MUST / Varcha may preserve",
        "Varcha right: CLI/STI/POPF/IRET can leave IF unchanged depending on CPL, IOPL, VME and PVI \
      (SDM CLI/STI decision tables); 64-bit SYSCALL clears only IA32_FMASK bits (SDM SYSCALL); \
      INT n/INT3/INTO keep IF through a trap gate and AC outside real-address mode, and INTO \
      traps only with OF set (SDM INT n).",
    ),
    (
        Aspect::Flags,
        "write: XED undefined / Varcha unchanged",
        "RCL/RCR full carry ring {OF}: the SDM text defines OF only for a masked count of 1, so \
      XED matches it; Varcha preserves the flags (documented choice). Uncertain.",
    ),
    (
        Aspect::Flags,
        "condition: XED MAY / Varcha always",
        "VMCALL/VMLAUNCH/VMRESUME: every outcome overwrites the status flags (VMfail/VMsucceed or \
      the RFLAGS load of a VM entry or exit), so Varcha's definite write is defensible. Uncertain.",
    ),
    (
        Aspect::X87,
        "C0-C3 read: Varcha only",
        "Varcha right: FNSTSW, FNSTENV and FNSAVE copy C0-C3 to the destination; XED never \
      declares fc reads.",
    ),
    (
        Aspect::X87,
        "TOP: XED unchanged / Varcha restore",
        "Varcha right: FLDENV/FRSTOR load TOP from memory; XED has no TOP pseudo-register for it.",
    ),
    (
        Aspect::X87,
        "TOP: XED unchanged / Varcha reset",
        "Varcha right: FNINIT and FNSAVE reinitialize the FPU, TOP = 0 (SDM FINIT, FSAVE).",
    ),
    (
        Aspect::X87,
        "TOP: XED push / Varcha conditional push",
        "Varcha right: an out-of-range operand sets C2 and pushes nothing (SDM FPTAN, FSINCOS).",
    ),
    (
        Aspect::X87,
        "C0-C3 write: XED unchanged / Varcha undefined",
        "Varcha follows SDM FNOP (C0-C3 undefined); XED declares no fc action. Minor.",
    ),
    (
        Aspect::X87,
        "TOP: XED unchanged / Varcha decrement TOP",
        "Varcha right: FDECSTP decrements TOP; XED expresses it only as X87STATUS rw.",
    ),
    (
        Aspect::X87,
        "TOP: XED unchanged / Varcha increment TOP",
        "Varcha right: FINCSTP increments TOP; XED expresses it only as X87STATUS rw.",
    ),
    (
        Aspect::Registers,
        "operand vector: XED w / Varcha rw",
        "Varcha right: merge-masking keeps inactive destination elements (SDM Vol. 1 15.6.1), so \
      the old destination is an input; legacy MOVSS/MOVSD reg-reg and EXTRQ/INSERTQ keep \
      destination bits. XED declares only the write.",
    ),
    (
        Aspect::Registers,
        "operand vector: XED w / Varcha rw?",
        "Varcha right, as above; for a full-width ZMM destination the write itself depends on \
      the active lanes.",
    ),
    (
        Aspect::Registers,
        "operand conditional vector: XED rw / Varcha rw?",
        "Refinement: merge-masked read-modify-write writes only active lanes. Both consistent.",
    ),
    (
        Aspect::Registers,
        "operand conditional GPR: XED r / Varcha r?",
        "Varcha refinement: PDEP/PEXT need no source for a zero mask, CCMP/CTEST/CFCMOV/APX CMOV \
      use the source only on a true condition, LWPVAL. XED nominal. Both defensible.",
    ),
    (
        Aspect::Registers,
        "implicit flat segment (64-bit): XED only",
        "Design: in 64-bit mode Varcha reports only FS/GS as segment inputs because CS, DS, ES and \
      SS bases are treated as zero (SDM Vol. 1 3.4.2.1); XED names the default or override \
      segment. Not an error.",
    ),
    (
        Aspect::Registers,
        "operand GPR: XED r / Varcha -",
        "Varcha right: reserved NOP and UD0/UD1 ModRM registers are not inputs, CCMPF/CTESTF never \
      compare. SUB/XOR r,r: documented zero idiom (result independent of the input).",
    ),
    (
        Aspect::Registers,
        "implicit conditional GPR: XED rw? / Varcha r?w?",
        "Refinement: with REP and a possibly zero count no index register is read (SDM REP).",
    ),
    (
        Aspect::Registers,
        "operand vector: XED r / Varcha -",
        "Design: documented zero idiom for identical sources (VXORP*, VPXOR*, VPSUB*).",
    ),
    (
        Aspect::Registers,
        "implicit conditional segment: XED r / Varcha r?",
        "Refinement: REP with a zero count accesses no memory, so the segment read is conditional.",
    ),
    (
        Aspect::Registers,
        "implicit vector: Varcha only",
        "Varcha more complete: V4FMADD*/V4FNMADD*/VP4DPWSSD* read a block of four registers (SDM), \
      TOP1PD reads the odd register of its even-aligned source pair (ACE v2; XED marks \
      MULTISOURCE2 and lists only the base), VZEROALL/VZEROUPPER write all vector registers, \
      FXSAVE/XSAVE/XRSTOR list the vector image that XED leaves to attributes.",
    ),
    (
        Aspect::Registers,
        "operand conditional GPR: XED rw? / Varcha rw",
        "SHLD/SHRD r, imm: Varcha uses the known nonzero count, XED is count-generic.",
    ),
    (
        Aspect::Registers,
        "operand GPR: XED rw? / Varcha r",
        "OPEN PRODUCT BUG, not a reviewed verdict: Varcha drops the destination write of SHLD/SHRD \
      r, imm with a masked count of 0 (SDM: no operation). On the Core Ultra 7 265 (E-cores, \
      15 December 2026) such a SHLD or SHRD clears bits 63:32 of a 32-bit destination in \
      64-bit mode, so the write happens, as XED's rw says (INSTRUCTION-INFO.md).",
    ),
    (
        Aspect::Registers,
        "implicit segment: Varcha only",
        "Varcha more complete: far CALL/JMP/RET, SYSCALL/SYSENTER/SYSEXIT, RSM, VMLAUNCH/VMRESUME, \
      VMLOAD/VMSAVE and LKGS load or save segment registers; MONITOR(X), UMONITOR, CLZERO and \
      LLWPCB address memory through DS. XED omits these.",
    ),
    (
        Aspect::Registers,
        "implicit mask: XED rw / Varcha r",
        "AVX512PF gather/scatter prefetches: XED marks the mask written, the SDM operation shows \
      no mask update. Uncertain, leaning Varcha.",
    ),
    (
        Aspect::Registers,
        "implicit mask: Varcha only",
        "Varcha right: VP2INTERSECTD/Q write an even/odd mask pair (SDM); XED names one. XSAVE \
      family mask state: representation.",
    ),
    (
        Aspect::Registers,
        "unaligned: XED GPR operand has no Varcha operand",
        "Representation: reserved 0F 1A/1B NOPs without MPX; XED keeps a ModRM.rm GPR that Varcha \
      does not display (inventory 'reserved-nop' class).",
    ),
    (
        Aspect::Registers,
        "operand conditional vector: XED r?w / Varcha rw",
        "None expected: VEX gathers keep masked-off destination elements, and Varcha reports the \
      destination as a conditional read and a write, as XED does (USAGE.md).",
    ),
    (
        Aspect::Registers,
        "implicit conditional GPR: XED r / Varcha r?",
        "Refinement: CMPXCHG8B/16B use rCX:rBX only on equality (SDM); PadLock inputs under REP \
      with a zero count.",
    ),
    (
        Aspect::Registers,
        "operand conditional GPR: XED w / Varcha w?",
        "CFCMOVcc writes the destination only on a true condition (APX spec). Varcha likely right; \
      uncertain for zero-extension on the false path.",
    ),
    (
        Aspect::Registers,
        "operand GPR: XED w / Varcha r",
        "Varcha right, XED datafile error: LLWPCB reads the LWPCB address from its register and \
      LWPINS/LWPVAL take VEX.vvvv as a data source (AMD APM Vol. 3).",
    ),
    (
        Aspect::Registers,
        "implicit GPR: XED only",
        "F2 non-comparison strings {rCX}: design, Varcha leaves the count unspecified and sets \
      UNKNOWN_REGISTERS (F2 there is not a defined REP). GETSEC {rBX}: XED right (leaf input). \
      XSTORE {rCX}, TDCALL {rCX}: uncertain.",
    ),
    (
        Aspect::Registers,
        "operand conditional rAX (fixed): XED r / Varcha r?",
        "Refinement: REP STOS/SCAS with a zero count do not read the accumulator.",
    ),
    (
        Aspect::Registers,
        "implicit conditional GPR: XED rw / Varcha r?w?",
        "Refinement: PadLock REP pointers move only with progress (VIA); Varcha conditional.",
    ),
    (
        Aspect::Registers,
        "implicit GPR: Varcha only",
        "Varcha more complete: XSAVE/XRSTOR APX EGPR state, VMSAVE/VMRUN rAX, VMRUN/VMLAUNCH \
      stack pointer, MWAITX EBX timeout, RSM/SKINIT register reload, SYSRET R11, legacy SYSCALL \
      ECX, VMFUNC ECX, SEAMOPS inputs.",
    ),
    (
        Aspect::Registers,
        "implicit x87: XED only",
        "XED right that a stack register is written: FLD/FILD/FBLD/constant loads and \
      FPTAN/FSINCOS/FXTRACT push. Varcha numbers ST(i) relative to TOP on entry and reports \
      only x87_stack = Push, with no register event for the pushed slot. Varcha gap.",
    ),
    (
        Aspect::Registers,
        "operand conditional rDX (fixed): XED r / Varcha r?",
        "Refinement: REP INS/OUTS with a zero count do not use the port.",
    ),
    (
        Aspect::Registers,
        "implicit conditional GPR: XED rw / Varcha rw?",
        "Refinement: REP/PadLock count and pointer updates depend on progress (USAGE.md).",
    ),
    (
        Aspect::Registers,
        "operand GPR: XED w? / Varcha rw",
        "Varcha right: in 64-bit mode CMOVcc r32 zero-extends the destination even when the \
      condition is false (SDM CMOVcc), so the write is unconditional.",
    ),
    (
        Aspect::Registers,
        "operand conditional x87: XED r / Varcha r?",
        "Refinement: FCMOVcc reads ST(i) only when the condition holds.",
    ),
    (
        Aspect::Registers,
        "implicit MMX: Varcha only",
        "Representation: FNSAVE/FRSTOR/FXSAVE/XSAVE family list the MMX image; XED uses \
      attributes.",
    ),
    (
        Aspect::Registers,
        "implicit x87: Varcha only",
        "Representation: FNSAVE/FRSTOR/FXSAVE/XSAVE family list ST0-ST7; XED uses attributes.",
    ),
    (
        Aspect::Registers,
        "operand MMX: XED rw / Varcha w",
        "Varcha right: 3DNow! PI2FW/PI2FD/PF2ID/PF2IW/PFRCP/PFRSQRT/PSWAPD only write the \
      destination (AMD 3DNow! manual). PSUB*/PXOR mm,mm: zero idiom.",
    ),
    (
        Aspect::Registers,
        "implicit tile: Varcha only",
        "Varcha right: LDTILECFG/TILERELEASE zero all tiles (SDM); XSAVE family: representation.",
    ),
    (
        Aspect::Registers,
        "implicit flat segment (64-bit): Varcha only",
        "Varcha right: far transfers, SYSCALL/SYSRET, SYSENTER/SYSEXIT, IRET, ERETS, RSM, SKINIT \
      and VMRUN/VMLAUNCH load CS/SS (or all four) in 64-bit mode as well.",
    ),
    (
        Aspect::Registers,
        "implicit segment: XED only",
        "REP XCRYPT* in legacy modes: XED names DS for the key/control pointers, Varcha does not. \
      Uncertain.",
    ),
    (
        Aspect::Registers,
        "operand GPR: XED rw / Varcha w",
        "Design: zero idiom SUB/XOR r,r (documented dependency rule).",
    ),
    (
        Aspect::Registers,
        "operand GPR: XED rw / Varcha w?",
        "Varcha right: LSL writes its destination only on success and does not read it (SDM LSL).",
    ),
    (
        Aspect::Registers,
        "operand vector: XED rw / Varcha w",
        "Design: zero idiom on identical XMM registers. VPMLDSABFLYDQ: Varcha right as an \
      immediate refinement. With imm8[3:2] = 2 or 3 both butterfly inputs come from the second \
      source and the old destination is not read (Intel 319433-063 pp. 85-87, AVX10-MATRIX.md). \
      Every witness has the GNU fixture's imm8 0x7B (pair selection 2); XED's rw is per form.",
    ),
    (
        Aspect::Registers,
        "implicit BSR: Varcha only",
        "Varcha right: BSRINIT initializes the ACE block-scale register BSR0 (ACE v1, bsr_access \
      Initialize). XED's BSRINIT record declares no operands. The other BSR0 reads and writes \
      (BSRMOVF/H/L, TOP4MX*, TOP8FMX*) agree.",
    ),
    (
        Aspect::Registers,
        "implicit GPR: XED r / Varcha rw?",
        "Varcha more complete: ENCLS/ENCLU/ENCLV return status in EAX for some leaves; VMRUN can \
      load guest RAX.",
    ),
    (
        Aspect::Registers,
        "implicit conditional GPR: XED r?w / Varcha r?w?",
        "Conditionality of leaf-dependent rBX/rCX/rDX in ENCL*/PCONFIG. Equivalent in practice.",
    ),
    (
        Aspect::Registers,
        "implicit GPR: XED r / Varcha r?w?",
        "Varcha right: REP XCRYPTCBC/CFB advance the IV pointer in rAX (VIA PadLock).",
    ),
    (
        Aspect::Registers,
        "operand MMX: XED r / Varcha -",
        "Design: zero idiom PSUB*/PXOR mm,mm.",
    ),
    (
        Aspect::Registers,
        "implicit control: XED w / Varcha rw",
        "Varcha right: LMSW changes only CR0 bits 0-3 (SDM LMSW), a read-modify-write.",
    ),
    (
        Aspect::Registers,
        "operand x87: XED r / Varcha -",
        "Varcha right: FFREE/FFREEP only tag ST(i) empty; the value is not read (SDM FFREE).",
    ),
    (
        Aspect::Registers,
        "implicit conditional GPR: XED w / Varcha w?",
        "Refinement: REP XSTORE/REP MONTMUL outputs depend on progress (VIA).",
    ),
    (
        Aspect::Registers,
        "implicit conditional x87: XED rw / Varcha rw?",
        "Varcha right: FSIN/FCOS/FPTAN/FSINCOS leave ST0 unchanged for out-of-range input (C2=1).",
    ),
    (
        Aspect::Registers,
        "operand conditional GPR: XED rw / Varcha rw?",
        "Varcha right: ARPL writes only when it raises the RPL (SDM ARPL).",
    ),
    (
        Aspect::Registers,
        "implicit GPR: XED rw / Varcha w",
        "Varcha right: LEAVE copies rBP to rSP; the old rSP is not read (SDM LEAVE).",
    ),
    (
        Aspect::Registers,
        "implicit control: Varcha only",
        "Varcha right: CLTS read-modify-writes CR0.TS (SDM CLTS); SKINIT reloads CR0 and CR2-CR4.",
    ),
    (
        Aspect::Registers,
        "implicit x87: XED rw / Varcha r",
        "Varcha right: FTST and FXAM only examine ST0 (SDM).",
    ),
    (
        Aspect::Registers,
        "implicit GPR: XED rw? / Varcha w?",
        "Varcha right: XABORT does not read EAX (SDM XABORT).",
    ),
    (
        Aspect::Registers,
        "implicit GPR: XED rw / Varcha r",
        "SEAMCALL returns status in RAX (XED right); MWAITX does not write EAX (Varcha right).",
    ),
    (
        Aspect::Registers,
        "implicit GPR: XED rw? / Varcha r",
        "XED right: GETSEC[CAPABILITIES] and [PARAMETERS] return values in EAX (SDM GETSEC).",
    ),
    (
        Aspect::Registers,
        "implicit flat segment (64-bit): XED r / Varcha w",
        "Both partial: 64-bit IRET pops SS:RSP. XED marks the stack-segment read, Varcha the SS \
      load (and omits the flat read by design).",
    ),
    (
        Aspect::Registers,
        "implicit GPR: XED r / Varcha rw",
        "SKINIT: Varcha lists EAX among the reinitialized registers (AMD APM table 14-1). \
      Uncertain.",
    ),
    (
        Aspect::Registers,
        "implicit debug: Varcha only",
        "Varcha right: SKINIT reinitializes DR0-DR3, DR6 and DR7 (AMD APM table 14-1).",
    ),
    (
        Aspect::Registers,
        "implicit flat segment (64-bit): XED rw / Varcha w",
        "Both partial: ERETU loads SS from the FRED frame (Varcha) and XED also marks the \
      stack-segment read.",
    ),
    (
        Aspect::Memory,
        "data XED r / Varcha r?",
        "Varcha right: masked loads with fault suppression (EVEX writemasks, VEX gathers, \
      VMASKMOV/VPMASKMOV) and CFCMOV loads only on a true condition. LWPVAL: uncertain.",
    ),
    (
        Aspect::Memory,
        "data XED w / Varcha w?",
        "Varcha right: masked stores and scatters write only active elements, MASKMOVQ/MASKMOVDQU \
      use byte masks, XSTORE can store no bytes (VIA).",
    ),
    (
        Aspect::Memory,
        "data XED r / Varcha -; address XED - / Varcha a",
        "NOP/UD0/UD1/INVLPG/CLDEMOTE: no data access, Varcha right. PREFETCH* and AVX512PF \
      prefetches: hints without an architectural load; XED 'r' is a convention. BNDLDX: reads \
      a bound-table entry elsewhere, XED right that memory is read (Varcha sets UNKNOWN_MEMORY).",
    ),
    (
        Aspect::Memory,
        "data XED rw? / Varcha rw",
        "SHLD/SHRD m, imm: Varcha uses the known nonzero count, XED is count-generic.",
    ),
    (
        Aspect::Memory,
        "data XED rw? / Varcha r",
        "OPEN PRODUCT BUG, not a reviewed verdict: Varcha reports only a read for SHLD/SHRD m, \
      imm with a masked count of 0 (SDM: no operation). On the Core Ultra 7 265 (E-cores, \
      15 December 2026) such a SHLD or SHRD faults on a read-only page like a count of 1, so \
      it accesses the destination for writing, as XED's rw says (INSTRUCTION-INFO.md).",
    ),
    (
        Aspect::Memory,
        "data XED r?w / Varcha r?w?",
        "Refinement: REP XCRYPT* with a zero count reads nothing; Varcha sets UNKNOWN_MEMORY.",
    ),
    (
        Aspect::Memory,
        "data XED - / Varcha r",
        "Varcha right: LLWPCB loads the LWPCB, RMPUPDATE reads the new entry. UMONITOR: Varcha's \
      byte-load dependency for permission checks is a modelling choice; uncertain.",
    ),
    (
        Aspect::Memory,
        "data XED rw / Varcha r?w?",
        "Refinement: REP XSHA1/XSHA256 with zero length (VIA); Varcha sets UNKNOWN_MEMORY.",
    ),
    (
        Aspect::Memory,
        "data XED r / Varcha rw",
        "Varcha right: ENQCMD/ENQCMDS store a 64-byte command to ES:[reg] (SDM ENQCMD); XED \
      omits the store.",
    ),
    (
        Aspect::Memory,
        "stack XED w / Varcha rw",
        "Varcha right: ENTER with nesting level > 1 reads enclosing frame pointers from the stack \
      (SDM ENTER).",
    ),
    (
        Aspect::Memory,
        "data XED w / Varcha -; address XED - / Varcha a",
        "XED right that memory is written: BNDSTX stores a bound-table entry; Varcha keeps the MIB \
      address and sets UNKNOWN_MEMORY.",
    ),
    (
        Aspect::Memory,
        "data XED rw / Varcha rw?",
        "Varcha right for ARPL m16 (write only when RPL is raised); REP MONTMUL depends on count.",
    ),
    (
        Aspect::Memory,
        "data XED - / Varcha rw",
        "PBNDKB reads and writes memory structures (Intel TSE). Varcha likely right; uncertain.",
    ),
    (
        Aspect::Memory,
        "data XED - / Varcha r?",
        "Varcha right: WRMSRLIST reads the address and data tables at [RSI]/[RDI] (SDM).",
    ),
    (
        Aspect::Memory,
        "data XED - / Varcha r?w?",
        "Varcha right: RDMSRLIST reads [RSI] and writes [RDI] (SDM).",
    ),
    (
        Aspect::State,
        "MXCSR attribute",
        "Not comparable: XED marks SSE/AVX floating point as MXCSR users (rounding, DAZ/FTZ, \
      exception masks read; status flags may be set). Varcha has no MXCSR ID and usage() sets \
      no UNKNOWN_REGISTERS bit for them.",
    ),
    (
        Aspect::State,
        "MXCSR operand",
        "Not comparable: (V)LDMXCSR write and (V)STMXCSR read MXCSR; Varcha reports only the \
      memory operand.",
    ),
    (
        Aspect::State,
        "X87STATUS operand",
        "Partly covered: Varcha models C0-C3 through x87_condition and TOP through x87_stack \
      (compared in the x87 aspect). Exception, stack-fault and busy bits have no Varcha ID.",
    ),
    (
        Aspect::State,
        "X87CONTROL operand",
        "Not comparable: control word loads and stores (FLDCW, FNSTCW, FNINIT, FNSAVE, FRSTOR, \
      FXSAVE, FXRSTOR). XED omits it for FLDENV/FNSTENV, which carry only the X87_CONTROL \
      attribute.",
    ),
    (
        Aspect::State,
        "X87TAG operand",
        "Not comparable: tag word (FFREE, FFREEP, FNINIT, FNSAVE). XED declares no tag use for \
      pushes, pops, FRSTOR, FLDENV or MMX/EMMS.",
    ),
    (
        Aspect::Mxcsr,
        "uses: XED MXCSR / Varcha explicit unknown (audit)",
        "Known gap, not a mismatch: VFRCZ*, VEXP2*, VRCP28*/VRSQRT28* are unclassified \
      (EFFECTS.md mxcsr-class) and audit() says so. LLVM 21's XOP records and bddisasm's XOP \
      table annotate no floating-point form, so only XED gives VFRCZ an MXCSR use. LLVM 21 and \
      XED agree that AVX-512ER raises exceptions; only bddisasm gives the set and no reference \
      gives RC or DAZ. The IBS conversions VCVT[T]{PS,PH}2I[U]BS left this class: XED and \
      bddisasm agree on IE and PE. XED 2025.06.08 also listed the AVX10.2 FP8 conversions \
      here; 65b44abb drops their MXCSR attribute.",
    ),
    (
        Aspect::Mxcsr,
        "uses: XED none / Varcha explicit unknown (audit)",
        "Known gap, not a mismatch: XED 65b44abb gives the AVX10.3 and AVX10_V2_AUX FP8, FP6 \
      and FP4 conversions no MXCSR attribute, but LLVM 21 and bddisasm 3.1.2 lack them, so they \
      stay unclassified (EFFECTS.md mxcsr-class) and audit() says so. XED's exception classes are not uniform \
      either: E2 for VCVT{BF8,HF8}2BF16, E7NM for the FP6 forms, E4 or E4NF for the rest. The \
      AVX10.2 FP8 conversions, where 65b44abb and LLVM 21 agree, report no MXCSR use.",
    ),
    (
        Aspect::Mxcsr,
        "uses: both, Varcha reports no field",
        "Consistent: integer-source conversions with EVEX embedded rounding take RC from the \
      instruction and suppress exceptions (SAE), so this instance consults no MXCSR field; XED's \
      attribute is per form.",
    ),
    (
        Aspect::Mxcsr,
        "uses: XED MXCSR / Varcha none",
        "Varcha right: (V)CVTSI2SD from a 32-bit integer and CVTPI2PD are exact (SDM CVTPI2PD: no \
      SIMD floating-point exceptions) and need no RC. Both set no flag and depend on no MXCSR \
      field on the Core Ultra 7 265 (tools/check_mxcsr.rs); integer-source conversions with EVEX \
      embedded rounding take RC from the instruction and suppress exceptions (SDM EVEX.RC). \
      The EVEX VCVTPH2PS with SAE raises nothing and, like the F16C form measured on the Core \
      Ultra 7 265, ignores DAZ (bddisasm: IE only), so it consults no MXCSR field. VFPCLASS*: \
      the SDM and bddisasm list no SIMD floating-point exceptions, but LLVM 21 lists MXCSR as a \
      use (DAZ) like XED; uncertain. With the 2025.06.08 datafiles the AVX10.2 FP8 conversions \
      fall here too: that release lists MXCSR, which LLVM 21 and the pinned 65b44abb do not.",
    ),
    (
        Aspect::Mxcsr,
        "uses: XED none / Varcha MXCSR",
        "Varcha right: FXSAVE/FXRSTOR transfer MXCSR, the XSAVE family does when RFBM[1] or \
      RFBM[2] is set (SDM FXSAVE, Vol. 1 13.7-13.8). XED has only the XMM_STATE_* attributes.",
    ),
    (
        Aspect::Mxcsr,
        "image: XED - / Varcha r?",
        "Varcha right: XSAVE* save MXCSR only for an SSE or AVX component in RFBM (SDM Vol. 1 13.7).",
    ),
    (
        Aspect::Mxcsr,
        "image: XED - / Varcha w?",
        "Varcha right: XRSTOR/XRSTORS load MXCSR only for an SSE or AVX component in RFBM \
      (SDM Vol. 1 13.8).",
    ),
    (
        Aspect::Mxcsr,
        "image: XED - / Varcha r",
        "Varcha right: FXSAVE stores MXCSR (SDM FXSAVE).",
    ),
    (
        Aspect::Mxcsr,
        "image: XED - / Varcha w",
        "Varcha right: FXRSTOR loads MXCSR (SDM FXRSTOR).",
    ),
    (
        Aspect::X87State,
        "expected: control: XED - / Varcha r",
        "Expected: computational x87 forms use the FCW exception masks and RC/PC (SDM Vol. 1 \
      8.1.5); XED declares X87CONTROL only on control-word transfers.",
    ),
    (
        Aspect::X87State,
        "expected: status: XED w / Varcha w?",
        "Expected: exception flags change only when an exception is detected (SDM Vol. 1 8.1.3); \
      XED's w also covers C0-C3 and TOP, which Varcha reports through x87_condition and \
      x87_stack.",
    ),
    (
        Aspect::X87State,
        "tags: XED - / Varcha w",
        "Varcha right: MMX forms set every tag valid (SDM Vol. 1 9.5.1) and FLDENV loads the tag \
      word (SDM FLDENV).",
    ),
    (
        Aspect::X87State,
        "TOP reset: XED - / Varcha yes",
        "Varcha right: an MMX instruction sets TOP to 0 (SDM Vol. 1 9.5.1).",
    ),
    (
        Aspect::X87State,
        "control: XED r / Varcha r?",
        "Varcha more precise: XSAVE* store the x87 component only when RFBM[0] is set (SDM Vol. 1 \
      13.7); XED's X87_MMX_STATE_R attribute is unconditional.",
    ),
    (
        Aspect::X87State,
        "status: XED r / Varcha r?",
        "Varcha more precise: XSAVE* x87 component depends on RFBM[0] (SDM Vol. 1 13.7).",
    ),
    (
        Aspect::X87State,
        "tags: XED r / Varcha r?",
        "Varcha more precise: XSAVE* x87 component depends on RFBM[0] (SDM Vol. 1 13.7).",
    ),
    (
        Aspect::X87State,
        "status: XED w / Varcha -",
        "Representation: for FLDCW, FNSTCW and FXAM XED's X87STATUS write is C0-C3, reported by \
      x87_condition (no exception flags change). EMMS/FEMMS: XED's X87_MMX_STATE_W attribute \
      over-approximates; EMMS only empties the tags (SDM EMMS). Varcha right.",
    ),
    (
        Aspect::X87State,
        "status: XED rw / Varcha w?",
        "Representation: XED's status read on FUCOMP/FCOMPP/FUCOMPP stands for TOP (pops), \
      inconsistently with FSTP/FCOMP; Varcha reports TOP via x87_stack. Consistent.",
    ),
    (
        Aspect::X87State,
        "status: XED rw / Varcha r",
        "Consistent: FNSTSW reads FSW; XED's write is C0-C3 becoming undefined, which \
      x87_condition reports.",
    ),
    (
        Aspect::X87State,
        "control: XED w / Varcha w?",
        "Varcha more precise: XRSTORS loads the x87 component only when RFBM[0] is set (SDM \
      XRSTORS); XED marks XRSTORS X87_MMX_STATE_W but XRSTOR _CW.",
    ),
    (
        Aspect::X87State,
        "status: XED w / Varcha w?",
        "Varcha more precise: XRSTORS x87 component depends on RFBM[0] (SDM XRSTORS).",
    ),
    (
        Aspect::X87State,
        "tags: XED w / Varcha w?",
        "Varcha more precise: XRSTORS x87 component depends on RFBM[0] (SDM XRSTORS).",
    ),
    (
        Aspect::X87State,
        "control: XED - / Varcha rw",
        "Varcha right: FNSTENV stores FCW and then masks all exceptions (SDM FNSTENV).",
    ),
    (
        Aspect::X87State,
        "control: XED - / Varcha w",
        "Varcha right: FLDENV loads FCW (SDM FLDENV); XED has only the X87_CONTROL attribute.",
    ),
    (
        Aspect::X87State,
        "status: XED w / Varcha r",
        "Varcha right: FNSTENV stores FSW; XED's write is C0-C3 becoming undefined.",
    ),
    (
        Aspect::X87State,
        "tags: XED - / Varcha r",
        "Varcha right: FNSTENV stores the tag word (SDM FNSTENV).",
    ),
    (
        Aspect::X87State,
        "control: XED w / Varcha -",
        "Varcha right: EMMS/FEMMS do not touch FCW; XED's X87_MMX_STATE_W attribute \
      over-approximates.",
    ),
    (
        Aspect::X87State,
        "status: XED - / Varcha r",
        "Varcha right: WAIT/FWAIT checks for pending unmasked exceptions in FSW (SDM WAIT).",
    ),
    (
        Aspect::X87State,
        "status: XED rw / Varcha -",
        "Representation: FDECSTP/FINCSTP change TOP in FSW (Varcha: x87_stack) and raise no \
      exception.",
    ),
];

/// Print the difference classes of one aspect, most witnesses first.
fn print_classes(
    aspect: Aspect,
    classes: &BTreeMap<(Aspect, String), ClassStat>,
    out: &mut String,
) {
    let mut list: Vec<(&String, &ClassStat)> = classes
        .iter()
        .filter(|((a, _), _)| *a == aspect)
        .map(|((_, k), s)| (k, s))
        .collect();
    list.sort_by(|a, b| b.1.witnesses.cmp(&a.1.witnesses).then(a.0.cmp(b.0)));
    let total: usize = list.iter().map(|(_, s)| s.witnesses).sum();
    let _ = writeln!(
        out,
        "\n== {} difference classes: {} classes, {total} witness hits ==",
        aspect.name(),
        list.len()
    );
    for (n, (key, s)) in list.iter().enumerate() {
        let _ = writeln!(
            out,
            "[{}{}] {key} -- {} witnesses, {} iclasses",
            aspect.tag(),
            n + 1,
            s.witnesses,
            s.by_iclass.len()
        );
        let v = verdict(aspect, key);
        if !v.is_empty() {
            let _ = writeln!(out, "    verdict: {v}");
        }
        wrap(&counted(&s.by_iclass), "    ", out);
        if s.variants.len() > 1 || s.variants.keys().any(|v| !v.is_empty()) {
            let mut v: Vec<String> = Vec::new();
            for (k, n) in &s.variants {
                let k = if k.is_empty() { "(none)" } else { k };
                v.push(format!("{k}:{n}"));
            }
            let _ = writeln!(out, "    variants: {}", v.join(" | "));
        }
        let examples: Vec<String> = s
            .examples
            .iter()
            .map(|(e, v)| {
                if v.is_empty() {
                    e.clone()
                } else {
                    format!("{e} ({v})")
                }
            })
            .collect();
        let _ = writeln!(out, "    e.g. {}", examples.join(" | "));
    }
}

/// Totals of the two state-query comparisons, per mode.
#[derive(Clone, Copy, Default)]
struct QueryTotals {
    compared: usize,
    mx_xed: usize,
    mx_varcha: usize,
    mx_both: usize,
    mx_neither: usize,
    mx_unknown: usize,
    mx_unknown_none: usize,
    mx_xed_only: usize,
    mx_varcha_only: usize,
    image: usize,
    image_agree: usize,
    xs_applicable: usize,
    xs_same: usize,
    xs_expected: usize,
    xs_other: usize,
    xs_unknown: usize,
}

impl std::ops::AddAssign for QueryTotals {
    fn add_assign(&mut self, o: Self) {
        self.compared += o.compared;
        self.mx_xed += o.mx_xed;
        self.mx_varcha += o.mx_varcha;
        self.mx_both += o.mx_both;
        self.mx_neither += o.mx_neither;
        self.mx_unknown += o.mx_unknown;
        self.mx_unknown_none += o.mx_unknown_none;
        self.mx_xed_only += o.mx_xed_only;
        self.mx_varcha_only += o.mx_varcha_only;
        self.image += o.image;
        self.image_agree += o.image_agree;
        self.xs_applicable += o.xs_applicable;
        self.xs_same += o.xs_same;
        self.xs_expected += o.xs_expected;
        self.xs_other += o.xs_other;
        self.xs_unknown += o.xs_unknown;
    }
}

/// Added sections for `mxcsr` and `x87_state`. The original totals above
/// do not include them.
fn query_report(
    totals: &BTreeMap<u32, QueryTotals>,
    classes: &BTreeMap<(Aspect, String), ClassStat>,
    out: &mut String,
) {
    let _ = writeln!(
        out,
        "\n== MXCSR query (mxcsr) against XED MXCSR/MXCSR_RD attributes and XED_REG_MXCSR =="
    );
    let _ = writeln!(
        out,
        "| mode | compared | XED uses | Varcha uses | both | neither | XED only, Varcha unknown \
         (audit) | XED none, Varcha unknown (audit) | XED only, Varcha none | Varcha only | image \
         compared | image agree |"
    );
    let _ = writeln!(out, "|{}", "---|".repeat(12));
    let mut sum = QueryTotals::default();
    let rows: Vec<(String, QueryTotals)> = MODES
        .iter()
        .map(|m| (m.to_string(), totals.get(m).copied().unwrap_or_default()))
        .collect();
    for (_, t) in &rows {
        sum += *t;
    }
    for (mode, t) in rows.iter().chain([("all".to_string(), sum)].iter()) {
        let _ = writeln!(
            out,
            "| {mode} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            t.compared,
            t.mx_xed,
            t.mx_varcha,
            t.mx_both,
            t.mx_neither,
            t.mx_unknown,
            t.mx_unknown_none,
            t.mx_xed_only,
            t.mx_varcha_only,
            t.image,
            t.image_agree
        );
    }
    print_classes(Aspect::Mxcsr, classes, out);
    let _ = writeln!(
        out,
        "\n== x87 state query (x87_state) against XED X87CONTROL, X87TAG, X87STATUS and \
         X87_MMX_STATE_* =="
    );
    let _ = writeln!(
        out,
        "Classes prefixed 'expected:' are the requested modelling differences: a control-word \
         read by every computational form, and a conditional status write where XED declares w."
    );
    let _ = writeln!(
        out,
        "| mode | applicable | identical | expected differences only | other differences | \
         Varcha unknown (audit) |"
    );
    let _ = writeln!(out, "|{}", "---|".repeat(6));
    for (mode, t) in rows.iter().chain([("all".to_string(), sum)].iter()) {
        let _ = writeln!(
            out,
            "| {mode} | {} | {} | {} | {} | {} |",
            t.xs_applicable, t.xs_same, t.xs_expected, t.xs_other, t.xs_unknown
        );
    }
    print_classes(Aspect::X87State, classes, out);
}

/// Shared verdict for XED state Varcha cannot name.
const STATE_VERDICT: &str = "Not comparable: Varcha has no register ID for this state. \
    Variants say whether usage() sets UNKNOWN_REGISTERS.";

fn verdict(aspect: Aspect, key: &str) -> &'static str {
    match VERDICTS.iter().find(|(a, k, _)| *a == aspect && *k == key) {
        Some((_, _, v)) => v,
        None if aspect == Aspect::State && key == "IP operand" => {
            "Representation: Varcha reports control transfers through Instruction::flow, not \
             as register events."
        }
        None if aspect == Aspect::State && key == "RFLAGS bits outside Varcha's mask" => {
            "Not comparable: TF, IOPL, NT, RF, VM, VIF, VIP and ID are outside Varcha's tracked \
             RFLAGS mask."
        }
        None if aspect == Aspect::State && key == "RFLAGS register operand" => {
            "Representation: PUSHF/POPF move RFLAGS; Varcha reports the tracked bits through \
             Effects and the stack slot through memory."
        }
        None if aspect == Aspect::State => STATE_VERDICT,
        None => "not reviewed",
    }
}

fn wrap(items: &[String], indent: &str, out: &mut String) {
    let mut line = String::new();
    for item in items {
        if !line.is_empty() && line.len() + item.len() + 1 > 100 {
            let _ = writeln!(out, "{indent}{line}");
            line.clear();
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(item);
    }
    if !line.is_empty() {
        let _ = writeln!(out, "{indent}{line}");
    }
}

fn counted(map: &BTreeMap<String, usize>) -> Vec<String> {
    let mut v: Vec<(&String, &usize)> = map.iter().collect();
    v.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    v.into_iter().map(|(k, n)| format!("{k}:{n}")).collect()
}

/// Database-wide lists of MXCSR and x87 state declarations by ICLASS.
fn state_lists(records: &[Record], out: &mut String) {
    let mut lists: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    let mut add = |what: String, iclass: &str| {
        *lists
            .entry(what)
            .or_default()
            .entry(iclass.to_string())
            .or_default() += 1;
    };
    for r in records {
        for op in &r.operands {
            if op.nt || !op.name.starts_with("REG") {
                continue;
            }
            let name = op.value.trim_start_matches("XED_REG_");
            if name == "MXCSR" || name.starts_with("X87") {
                add(format!("{name} operand {}", op.action), &r.iclass);
            }
        }
        for a in &r.attributes {
            if matches!(
                a.as_str(),
                "MXCSR"
                    | "MXCSR_RD"
                    | "X87_CONTROL"
                    | "X87_NOWAIT"
                    | "X87_MMX_STATE_R"
                    | "X87_MMX_STATE_W"
                    | "X87_MMX_STATE_CW"
                    | "XMM_STATE_R"
                    | "XMM_STATE_W"
                    | "XMM_STATE_CW"
            ) {
                add(format!("attribute {a}"), &r.iclass);
            }
        }
        let mut c: BTreeMap<&str, u16> = BTreeMap::new();
        for f in &r.flags {
            for (flag, action) in &f.actions {
                if let Some(&(_, bit)) = C_BITS.iter().find(|(n, _)| n == flag) {
                    *c.entry(action.as_str()).or_default() |= bit;
                }
            }
        }
        for (action, mask) in c {
            add(format!("FLAGS C0-C3 {action} {}", c_names(mask)), &r.iclass);
        }
    }
    let _ = writeln!(
        out,
        "\n== MXCSR and x87 state declarations in the datafiles (ICLASS:records) =="
    );
    for (what, map) in &lists {
        let records: usize = map.values().sum();
        let _ = writeln!(out, "{what}: {} iclasses, {records} records", map.len());
        let names: Vec<String> = map.iter().map(|(k, n)| format!("{k}:{n}")).collect();
        wrap(&names, "    ", out);
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut details = false;
    let mut explain: Vec<String> = Vec::new();
    let mut paths: Vec<&String> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--details" => details = true,
            "--explain" => explain.extend(it.next().map(|h| h.to_ascii_lowercase())),
            _ => paths.push(a),
        }
    }
    let [datafiles, inventory] = paths.as_slice() else {
        eprintln!(
            "usage: check_xed_effects <xed datafiles dir> <xed-inventory dir> [--details] \
             [--explain <hex input>]..."
        );
        std::process::exit(2);
    };
    let datafiles = PathBuf::from(datafiles);
    let inventory = PathBuf::from(inventory);
    let db = xed::load(&datafiles);
    let index = Index::new(&db.records);
    let mut slots: HashMap<(u32, u32), Slot> = HashMap::new();
    for row in read_tsv(&inventory.join("slots.tsv")) {
        let key = (row[0].parse().unwrap(), row[1].parse().unwrap());
        let pattern = row[12].split_whitespace().collect::<Vec<_>>().join(" ");
        slots.insert(
            key,
            Slot {
                iclass: row[3].clone(),
                pattern,
            },
        );
    }
    let witnesses: Vec<Witness> = read_tsv(&inventory.join("witnesses.tsv"))
        .into_iter()
        .map(|row| Witness {
            mode: row[0].parse().unwrap(),
            slot: row[1].parse().unwrap(),
            iform: row[2].clone(),
            input: row[3].clone(),
            profile: row[7].clone(),
            result: row[8].clone(),
        })
        .collect();

    let mut totals: BTreeMap<u32, Totals> = BTreeMap::new();
    let mut query_totals: BTreeMap<u32, QueryTotals> = BTreeMap::new();
    let mut joins: HashMap<(u32, u32), Join> = HashMap::new();
    let mut unmatched: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    let mut excluded: BTreeMap<String, usize> = BTreeMap::new();
    let mut failures: Vec<String> = Vec::new();
    let mut classes: BTreeMap<(Aspect, String), ClassStat> = BTreeMap::new();
    let mut detail_lines = String::new();
    for w in &witnesses {
        let t = totals.entry(w.mode).or_default();
        t.witnesses += 1;
        let slot = &slots[&(w.mode, w.slot)];
        let join = *joins
            .entry((w.mode, w.slot))
            .or_insert_with(|| index.join(&w.iform, slot));
        let n = match join {
            Join::Exact(n) => {
                t.exact += 1;
                n
            }
            Join::Iform(n) => {
                t.iform += 1;
                n
            }
            Join::Similar(n) => {
                t.similar += 1;
                n
            }
            other => {
                t.unmatched += 1;
                let reason = match other {
                    Join::Ambiguous => "ambiguous",
                    Join::NoIclass => "ICLASS absent",
                    _ => "pattern and IFORM differ",
                };
                *unmatched
                    .entry(reason.into())
                    .or_default()
                    .entry(slot.iclass.clone())
                    .or_default() += 1;
                continue;
            }
        };
        if !matches!(w.result.as_str(), "exact" | "canonical") {
            t.excluded += 1;
            *excluded.entry(w.result.clone()).or_default() += 1;
            continue;
        }
        let rec = &db.records[n];
        let bytes = hex(&w.input);
        let p = profile(w.mode, &w.profile);
        let decoded = decode(p, &bytes, 0, State::default(), true);
        let i = match decoded {
            Ok((i, _)) if i.bytes.len() == bytes.len() && i.available => i,
            other => {
                t.failed += 1;
                failures.push(format!(
                    "{} {} {} {:?}",
                    w.mode,
                    w.iform,
                    w.input,
                    other.err()
                ));
                continue;
            }
        };
        let mut c = match Compare::new(rec, &i, w.mode) {
            Ok(c) => c,
            Err(e) => {
                t.failed += 1;
                failures.push(format!("{} {} {} {e}", w.mode, w.iform, w.input));
                continue;
            }
        };
        c.run();
        if explain.contains(&w.input) {
            c.explain(w);
        }
        t.compared += 1;
        // One entry per class and witness. Join distinct variants.
        let mut merged: BTreeMap<(Aspect, String), BTreeSet<String>> = BTreeMap::new();
        for (aspect, key, variant) in &c.diffs {
            merged
                .entry((*aspect, key.clone()))
                .or_default()
                .insert(variant.clone());
        }
        let diffs: Vec<(Aspect, String, String)> = merged
            .into_iter()
            .map(|((a, k), v)| {
                let v: Vec<String> = v.into_iter().filter(|s| !s.is_empty()).collect();
                (a, k, v.join(" + "))
            })
            .collect();
        let has = |a: Aspect| diffs.iter().any(|(x, _, _)| *x == a);
        t.flags += usize::from(!has(Aspect::Flags));
        t.x87_applicable += usize::from(c.x87_applicable);
        t.x87 += usize::from(c.x87_applicable && !has(Aspect::X87));
        t.registers += usize::from(!has(Aspect::Registers));
        t.memory += usize::from(!has(Aspect::Memory));
        t.state += usize::from(has(Aspect::State));
        t.all += usize::from(
            !(has(Aspect::Flags)
                || has(Aspect::X87)
                || has(Aspect::Registers)
                || has(Aspect::Memory)),
        );
        let q = query_totals.entry(w.mode).or_default();
        q.compared += 1;
        let mx = c.mx;
        q.mx_xed += usize::from(mx.xed);
        q.mx_varcha += usize::from(mx.varcha);
        q.mx_both += usize::from(mx.xed && mx.varcha);
        q.mx_neither += usize::from(!mx.xed && !mx.varcha && !mx.unknown);
        q.mx_unknown += usize::from(mx.xed && !mx.varcha && mx.unknown);
        q.mx_unknown_none += usize::from(!mx.xed && !mx.varcha && mx.unknown);
        q.mx_xed_only += usize::from(mx.xed && !mx.varcha && !mx.unknown);
        q.mx_varcha_only += usize::from(!mx.xed && mx.varcha);
        q.image += usize::from(mx.image.is_some());
        q.image_agree += usize::from(mx.image == Some(true));
        if c.xs.applicable {
            let keys: Vec<&String> = diffs
                .iter()
                .filter(|(a, _, _)| *a == Aspect::X87State)
                .map(|(_, k, _)| k)
                .collect();
            q.xs_applicable += 1;
            q.xs_unknown += usize::from(c.xs.unknown);
            if keys.is_empty() {
                q.xs_same += 1;
            } else if keys.iter().all(|k| k.starts_with("expected: ")) {
                q.xs_expected += 1;
            } else {
                q.xs_other += 1;
            }
        }
        for (aspect, key, variant) in diffs {
            if details {
                let _ = writeln!(
                    detail_lines,
                    "DIFF\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    w.mode,
                    w.slot,
                    w.iform,
                    rec.iclass,
                    w.input,
                    aspect.name(),
                    key,
                    variant
                );
            }
            let s = classes.entry((aspect, key)).or_default();
            s.witnesses += 1;
            *s.by_iclass.entry(rec.iclass.clone()).or_default() += 1;
            // Prefer the first witness of each variant, then of each mode.
            let new_variant = !s.variants.contains_key(&variant);
            *s.variants.entry(variant.clone()).or_default() += 1;
            let mode = format!("{} ", w.mode);
            let new_mode = !s.examples.iter().any(|(e, _)| e.starts_with(&mode));
            if s.examples.len() < 3 && (new_variant || new_mode) {
                let example = format!("{mode}{} {}", w.iform, w.input);
                s.examples.push((example, variant));
            }
        }
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "XED effects comparison\ndatafiles: {}\ninventory: {}",
        datafiles.display(),
        inventory.display()
    );
    let _ = writeln!(
        out,
        "datafiles: {} cfg, {} instruction files, {} state files ({} macros), {} blocks, \
         {} records, {} without PATTERN, {} UDELETE, {} superseded VERSION, {} DELETE ICLASS, \
         {} effective, ignored operand tokens {:?}",
        db.cfgs,
        db.instruction_files,
        db.state_files,
        db.macros,
        db.blocks,
        db.expanded,
        db.no_pattern,
        db.udeleted,
        db.superseded,
        db.iclass_deleted,
        db.records.len(),
        db.ignored
    );
    let _ = writeln!(
        out,
        "\n| mode | witnesses | joined exact | by IFORM | similar | unmatched | excluded | \
         failed | compared | RFLAGS same | x87 same/applicable | registers same | memory same | \
         all four same | with XED-only state |"
    );
    let _ = writeln!(out, "|{}", "---|".repeat(15));
    let mut sum = Totals::default();
    for mode in MODES {
        let t = totals.get(&mode).copied().unwrap_or_default();
        sum += t;
        let _ = writeln!(
            out,
            "| {mode} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {}/{} | {} | {} | {} | {} |",
            t.witnesses,
            t.exact,
            t.iform,
            t.similar,
            t.unmatched,
            t.excluded,
            t.failed,
            t.compared,
            t.flags,
            t.x87,
            t.x87_applicable,
            t.registers,
            t.memory,
            t.all,
            t.state
        );
    }
    let t = sum;
    let _ = writeln!(
        out,
        "| all | {} | {} | {} | {} | {} | {} | {} | {} | {} | {}/{} | {} | {} | {} | {} |",
        t.witnesses,
        t.exact,
        t.iform,
        t.similar,
        t.unmatched,
        t.excluded,
        t.failed,
        t.compared,
        t.flags,
        t.x87,
        t.x87_applicable,
        t.registers,
        t.memory,
        t.all,
        t.state
    );
    let _ = writeln!(
        out,
        "\nNotation: r read, w write, ? conditional, - none, a address only. Join tiers: same \
         ICLASS and pattern, same explicit IFORM, or same ICLASS with >= 80% shared pattern \
         tokens and an IFORM prefix. 'compared' excludes inventory identity differences."
    );
    let _ = writeln!(out, "Excluded identity differences: {excluded:?}");
    for (reason, map) in &unmatched {
        let n: usize = map.values().sum();
        let _ = writeln!(
            out,
            "Unmatched ({reason}): {n} witnesses, {} iclasses",
            map.len()
        );
        wrap(&counted(map), "    ", &mut out);
    }
    if !failures.is_empty() {
        let _ = writeln!(out, "Decode or usage failures: {}", failures.len());
        for f in failures.iter().take(10) {
            let _ = writeln!(out, "    {f}");
        }
    }
    for aspect in ASPECTS {
        print_classes(aspect, &classes, &mut out);
    }
    query_report(&query_totals, &classes, &mut out);
    state_lists(&db.records, &mut out);
    print!("{out}");
    if details {
        println!("\nDIFF\tmode\tslot\tiform\ticlass\tinput\taspect\tclass\tvariant");
        print!("{detail_lines}");
    }
}
