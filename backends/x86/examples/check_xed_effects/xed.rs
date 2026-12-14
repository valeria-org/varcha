//! Reads the Intel XED datafiles as text. Nothing here enters the product.
//!
//! The reader follows XED's `read_xed_db.py`: every `dec-instructions` and
//! `state` file named by a `*.cfg` below the datafiles directory, comment
//! removal, `\` continuations, `x/N` slash expansion, state-macro expansion
//! with word boundaries in definition order, compound PATTERN/OPERANDS/IFORM
//! records, UDELETE by UNAME and per-ICLASS VERSION replacement. The default
//! XED build enables every directory that has a configuration file, so no
//! build knob is consulted. `DELETE: ICLASS` lines are applied as well,
//! although the generator rather than `read_xed_db.py` honours them.
//!
//! Skipped: encoder-only files and `enc-*` keys, nonterminal definitions,
//! ECOND operands, operand-field constraints such as `BCAST=1` or `X!=Y`,
//! and every record field except ICLASS, IFORM, PATTERN, OPERANDS, FLAGS,
//! ATTRIBUTES, UNAME and VERSION. The ignored operand tokens are counted.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Vis {
    Expl,
    Impl,
    Supp,
}

/// One XED operand such as `REG0=GPRv_R():rw` or `MEM0:r:SUPP:b`.
#[derive(Clone, Debug)]
pub struct Op {
    /// REG0, MEM1, BASE0, INDEX, SEG0, AGEN, IMM0, RELBR, ABSBR or PTR.
    pub name: String,
    /// A fixed register such as `XED_REG_EAX`, a nonterminal name without
    /// parentheses, or empty.
    pub value: String,
    pub nt: bool,
    pub action: String,
    pub vis: Vis,
}

/// One `[MUST|MAY|READONLY] [ ... ]` record, optionally qualified.
#[derive(Clone, Debug)]
pub struct FlagRec {
    /// Empty, `imm0`, `imm1`, `immx`, `rep` or `norep`.
    pub qualifier: String,
    /// `must`, `may` or `readonly`.
    pub semantics: String,
    /// Lowercase (flag, action) pairs such as ("cf", "mod").
    pub actions: Vec<(String, String)>,
}

#[derive(Clone, Debug, Default)]
pub struct Record {
    pub iclass: String,
    /// Explicit IFORM or empty. XED computes the missing names.
    pub iform: String,
    /// Whitespace-normalized pattern after macro expansion.
    pub pattern: String,
    pub operands: Vec<Op>,
    pub flags: Vec<FlagRec>,
    /// Uppercase attribute names.
    pub attributes: Vec<String>,
    pub file: String,
}

#[derive(Default)]
pub struct Database {
    pub records: Vec<Record>,
    pub cfgs: usize,
    pub instruction_files: usize,
    pub state_files: usize,
    pub macros: usize,
    pub blocks: usize,
    pub expanded: usize,
    pub no_pattern: usize,
    pub udeleted: usize,
    pub superseded: usize,
    pub iclass_deleted: usize,
    /// Ignored operand tokens by name before any `=`, `!=` or `:`.
    pub ignored: BTreeMap<String, usize>,
}

fn strip(line: &str) -> &str {
    line.split('#').next().unwrap_or("").trim()
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            walk(&path, out);
        } else if path.extension().is_some_and(|e| e == "cfg") {
            out.push(path);
        }
    }
}

/// Expand XED's `x/N` shorthand for N repetitions of a lowercase letter.
fn slashes(line: &str) -> String {
    let b = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_lowercase() && b.get(i + 1) == Some(&b'/') {
            let digits = b[i + 2..].iter().take_while(|c| c.is_ascii_digit()).count();
            if digits > 0 {
                let n: usize = line[i + 2..i + 2 + digits].parse().unwrap();
                out.extend(std::iter::repeat_n(b[i] as char, n));
                i += 2 + digits;
                continue;
            }
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

fn word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Replace `\bkey\b` by `value`, as Python's `re.sub` does for an identifier.
fn replace_word(line: &str, key: &str, value: &str) -> Option<String> {
    if !line.contains(key) {
        return None;
    }
    let (b, k) = (line.as_bytes(), key.as_bytes());
    let mut out = String::with_capacity(line.len() + value.len());
    let (mut i, mut last, mut changed) = (0, 0, false);
    while let Some(pos) = line[i..].find(key) {
        let start = i + pos;
        let end = start + k.len();
        let before = start == 0 || !word(b[start - 1]) || !word(k[0]);
        let after = end == b.len() || !word(b[end]) || !word(k[k.len() - 1]);
        if before && after {
            out.push_str(&line[last..start]);
            out.push_str(value);
            last = end;
            changed = true;
        }
        i = start + 1;
        while !line.is_char_boundary(i) {
            i += 1;
        }
    }
    changed.then(|| {
        out.push_str(&line[last..]);
        out
    })
}

fn parse_operand(token: &str) -> Option<Op> {
    let chunks: Vec<&str> = token.split(':').collect();
    let head = chunks[0];
    if head.contains("!=") {
        return None;
    }
    let (name, value) = head.split_once('=').unwrap_or((head, ""));
    let digits = |prefix: &str| {
        name.strip_prefix(prefix)
            .is_some_and(|n| n.chars().all(|c| c.is_ascii_digit()))
    };
    let known = digits("REG")
        || digits("MEM")
        || digits("BASE")
        || digits("SEG")
        || digits("IMM")
        || matches!(name, "INDEX" | "AGEN" | "RELBR" | "ABSBR" | "PTR");
    if !known {
        return None;
    }
    let mut vis = Vis::Expl;
    for c in chunks.iter().skip(2).take(2) {
        match *c {
            "IMPL" => vis = Vis::Impl,
            "SUPP" => vis = Vis::Supp,
            "EXPL" => vis = Vis::Expl,
            "ECOND" => return None,
            _ => {}
        }
    }
    let (value, nt) = match value.strip_suffix("()") {
        Some(v) => (v, true),
        None => (value, false),
    };
    Some(Op {
        name: name.to_string(),
        value: value.to_string(),
        nt,
        action: chunks.get(1).copied().unwrap_or("r").to_string(),
        vis,
    })
}

fn parse_flags(text: &str) -> Vec<FlagRec> {
    let lower = text.to_ascii_lowercase();
    let mut out = Vec::new();
    for chunk in lower.split(',') {
        let Some((pre, rest)) = chunk.split_once('[') else {
            continue;
        };
        let body = rest.split(']').next().unwrap_or("");
        let mut words: Vec<&str> = pre.split_whitespace().collect();
        let qualifier = match words.first() {
            Some(&q @ ("imm0" | "imm1" | "immx" | "rep" | "norep")) => {
                words.remove(0);
                q.to_string()
            }
            _ => String::new(),
        };
        let semantics = words.first().copied().unwrap_or("").to_string();
        let actions = body
            .split_whitespace()
            .filter_map(|a| a.split_once('-'))
            .map(|(f, a)| (f.to_string(), a.to_string()))
            .collect();
        out.push(FlagRec {
            qualifier,
            semantics,
            actions,
        });
    }
    out
}

/// Logical lines of an instruction file after comments and continuations.
fn logical_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut pending = String::new();
    for raw in text.lines() {
        let line = strip(raw);
        if let Some(head) = line.strip_suffix('\\') {
            pending.push_str(head);
            continue;
        }
        pending.push_str(line);
        let joined = std::mem::take(&mut pending);
        if !joined.trim().is_empty() {
            out.push(joined.trim().to_string());
        }
    }
    if !pending.trim().is_empty() {
        out.push(pending.trim().to_string());
    }
    out
}

type Block = HashMap<String, Vec<String>>;

struct Raw {
    block: Block,
    file: String,
}

pub fn load(root: &Path) -> Database {
    let mut db = Database::default();
    let mut cfgs = Vec::new();
    walk(root, &mut cfgs);
    db.cfgs = cfgs.len();
    let (mut dec, mut state) = (Vec::<PathBuf>::new(), Vec::<PathBuf>::new());
    for cfg in &cfgs {
        let text = fs::read_to_string(cfg).unwrap();
        for line in text.lines().map(strip) {
            let Some((key, rest)) = line.split_once(':') else {
                continue;
            };
            let list = match key.trim() {
                "dec-instructions" => &mut dec,
                "state" => &mut state,
                _ => continue,
            };
            let file = rest.split(':').next().unwrap().trim();
            let path = cfg.parent().unwrap().join(file);
            if !list.contains(&path) {
                list.push(path);
            }
        }
    }
    db.instruction_files = dec.len();
    db.state_files = state.len();
    let mut macros: Vec<(String, String)> = Vec::new();
    for f in &state {
        let text = fs::read_to_string(f).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        for line in text.lines().map(strip).filter(|l| !l.is_empty()) {
            let line = slashes(line);
            let mut parts = line.splitn(2, char::is_whitespace);
            let key = parts.next().unwrap().to_string();
            let value = parts.next().unwrap_or("").trim().to_string();
            macros.push((key, value));
        }
    }
    db.macros = macros.len();
    let mut raws = Vec::new();
    let (mut udelete, mut deleted) = (HashSet::new(), HashSet::new());
    for f in &dec {
        let text = fs::read_to_string(f).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        let name = f
            .strip_prefix(root)
            .unwrap_or(f)
            .to_string_lossy()
            .replace('\\', "/");
        let mut current: Option<Block> = None;
        for line in logical_lines(&text) {
            let mut line = slashes(&line);
            if let Some(rest) = line.strip_prefix("UDELETE") {
                udelete.insert(rest.trim_start_matches([' ', ':']).trim().to_string());
                continue;
            }
            if let Some(rest) = line.strip_prefix("DELETE") {
                deleted.insert(rest.trim_start_matches([' ', ':']).trim().to_string());
                continue;
            }
            for (key, value) in &macros {
                if let Some(next) = replace_word(&line, key, value) {
                    line = next;
                }
            }
            if line == "{" {
                current = Some(Block::new());
                continue;
            }
            if line == "}" {
                if let Some(block) = current.take() {
                    raws.push(Raw {
                        block,
                        file: name.clone(),
                    });
                }
                continue;
            }
            let Some(block) = current.as_mut() else {
                // Nonterminal headers such as INSTRUCTIONS()::
                continue;
            };
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let (key, value) = (key.trim().to_string(), value.trim().to_string());
            if key == "PATTERN" {
                block.entry("IFORM".into()).or_default().push(String::new());
            }
            if key == "IFORM" {
                if let Some(last) = block.entry(key).or_default().last_mut() {
                    *last = value;
                }
            } else {
                block.entry(key).or_default().push(value);
            }
        }
    }
    db.blocks = raws.len();
    let mut expanded = Vec::new();
    for raw in &raws {
        let n = raw.block.get("PATTERN").map_or(0, Vec::len);
        if n == 0 {
            db.no_pattern += 1;
            continue;
        }
        for k in 0..n {
            let get = |key: &str| -> String {
                match raw.block.get(key) {
                    Some(v) if v.len() == 1 => v[0].clone(),
                    Some(v) => v.get(k).cloned().unwrap_or_default(),
                    None => String::new(),
                }
            };
            let mut operands = Vec::new();
            for token in get("OPERANDS").split_whitespace() {
                match parse_operand(token) {
                    Some(op) => operands.push(op),
                    None => {
                        let head = token.split([':', '=', '!']).next().unwrap_or(token);
                        *db.ignored.entry(head.to_string()).or_default() += 1;
                    }
                }
            }
            let version: u32 = get("VERSION").trim().parse().unwrap_or(0);
            let uname = get("UNAME");
            expanded.push((
                Record {
                    iclass: get("ICLASS"),
                    iform: get("IFORM"),
                    pattern: get("PATTERN")
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" "),
                    operands,
                    flags: parse_flags(&get("FLAGS")),
                    attributes: get("ATTRIBUTES")
                        .split_whitespace()
                        .map(str::to_ascii_uppercase)
                        .collect(),
                    file: raw.file.clone(),
                },
                version,
                uname,
            ));
        }
    }
    db.expanded = expanded.len();
    let mut latest: HashMap<String, u32> = HashMap::new();
    for (r, version, uname) in &expanded {
        if !udelete.contains(uname) {
            let v = latest.entry(r.iclass.clone()).or_default();
            *v = (*v).max(*version);
        }
    }
    for (r, version, uname) in expanded {
        if !uname.is_empty() && udelete.contains(&uname) {
            db.udeleted += 1;
        } else if latest[&r.iclass] != version {
            db.superseded += 1;
        } else if deleted.contains(&r.iclass) {
            db.iclass_deleted += 1;
        } else {
            db.records.push(r);
        }
    }
    db
}
