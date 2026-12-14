//! Semantic x86 operand comparison shared by the XED and LLVM clients.
//! Reference listings are parsed as data into registers, memory
//! (segment, base, index, scale, displacement, size, broadcast),
//! numbers, far pointers and EVEX decorators. Varcha's side is built
//! from the decoded record, not from its formatter.
#![allow(dead_code)]
use varcha::{Instruction, Operand, x86::*};

pub mod ledger;
pub mod xed;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mem {
    /// Effective segment after applying the default rules. `None` is flat.
    pub seg: Option<String>,
    /// Segment exactly as printed, if any.
    pub printed_seg: Option<String>,
    pub base: Option<String>,
    pub index: Option<String>,
    pub scale: u8,
    pub disp: i64,
    /// Width from the size keyword. `None` when the listing prints no size.
    pub bits: Option<u32>,
    /// Broadcast element count.
    pub bcst: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    Reg(String),
    Mem(Mem),
    /// An immediate or a branch target as printed.
    Num(u64),
    /// Direct far pointer as selector and offset.
    Far(u64, u64),
}

#[derive(Clone, Debug, Default)]
pub struct Text {
    pub words: Vec<String>,
    pub mnemonic: String,
    pub ops: Vec<Op>,
    pub mask: u8,
    pub zeroing: bool,
    pub rounding: Option<String>,
    /// APX default flag values as CF=1, ZF=2, SF=4, OF=8.
    pub dfv: Option<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    Xed,
    Llvm,
}

const PREFIXES: &[&str] = &[
    "lock",
    "rep",
    "repe",
    "repz",
    "repne",
    "repnz",
    "data16",
    "data32",
    "addr16",
    "addr32",
    "addr64",
    "bnd",
    "notrack",
    "xacquire",
    "xrelease",
    "hint-taken",
    "hint-not-taken",
    "rex",
    "rex.w",
    "rex64",
    "{evex}",
    "{vex}",
    "{vex2}",
    "{vex3}",
    "{rex2}",
    "{nf}",
    "{load}",
    "{store}",
    "{disp8}",
    "{disp32}",
    "cs",
    "ds",
    "es",
    "ss",
    "fs",
    "gs",
];

fn size_bits(word: &str) -> Option<Option<u32>> {
    Some(Some(match word {
        "byte" => 8,
        "word" => 16,
        "dword" => 32,
        "qword" => 64,
        "mmword" => 64,
        "xmmword" => 128,
        "ymmword" => 256,
        "zmmword" => 512,
        "tbyte" => 80,
        "fword" => 48,
        "ptr" => return Some(None),
        _ => return None,
    }))
}

/// Canonical register spelling. x87 stack registers become st0..st7.
pub fn canonical_register(name: &str) -> Option<String> {
    let n = name.trim().to_ascii_lowercase();
    if n == "st" {
        return Some("st0".into());
    }
    if let Some(rest) = n.strip_prefix("st(").and_then(|s| s.strip_suffix(')')) {
        return rest
            .parse::<u8>()
            .ok()
            .filter(|&v| v < 8)
            .map(|v| format!("st{v}"));
    }
    if let Some(rest) = n.strip_prefix("st")
        && let Ok(v) = rest.parse::<u8>()
        && v < 8
    {
        return Some(format!("st{v}"));
    }
    const FIXED: &[&str] = &[
        "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh", "spl", "bpl", "sil", "dil", "ax", "cx",
        "dx", "bx", "sp", "bp", "si", "di", "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "rip", "eip", "ip", "es", "cs",
        "ss", "ds", "fs", "gs", "bsr0",
    ];
    if FIXED.contains(&n.as_str()) {
        return Some(n);
    }
    // r8..r31 with b/l, w, d suffixes. LLVM and XED both print r8b.
    if let Some(rest) = n.strip_prefix('r') {
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        if let Ok(v) = digits.parse::<u8>()
            && (8..32).contains(&v)
        {
            let suffix = &rest[digits.len()..];
            let suffix = match suffix {
                "" | "d" | "w" | "b" => suffix,
                "l" => "b",
                _ => return None,
            };
            return Some(format!("r{v}{suffix}"));
        }
    }
    for (prefix, limit) in [
        ("xmm", 32),
        ("ymm", 32),
        ("zmm", 32),
        ("tmm", 8),
        ("mm", 8),
        ("bnd", 16),
        ("cr", 32),
        ("dr", 32),
        ("tr", 8),
        ("k", 8),
    ] {
        if let Some(rest) = n.strip_prefix(prefix)
            && let Ok(v) = rest.parse::<u8>()
            && v < limit
        {
            return Some(format!("{prefix}{v}"));
        }
    }
    None
}

fn number(s: &str) -> Option<u64> {
    let s = s.trim();
    let (neg, s) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let v = if let Some(h) = s.strip_prefix("0x") {
        u64::from_str_radix(h, 16).ok()?
    } else if !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()) {
        s.parse::<u64>().ok()?
    } else {
        return None;
    };
    Some(if neg { v.wrapping_neg() } else { v })
}

/// Split at commas outside brackets and braces.
fn split_top(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for ch in s.chars() {
        match ch {
            '[' | '{' | '(' => depth += 1,
            ']' | '}' | ')' => depth -= 1,
            ',' if depth == 0 => {
                out.push(cur.trim().to_string());
                cur.clear();
                continue;
            }
            _ => {}
        }
        cur.push(ch);
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn starts_operand(w: &str) -> bool {
    w.contains('[')
        || w.contains(':')
        || w.starts_with('{')
        || w.starts_with('-')
        || w.starts_with(|c: char| c.is_ascii_digit())
        || size_bits(w).is_some()
        || canonical_register(w)
            .is_some_and(|r| !matches!(r.as_str(), "cs" | "ds" | "es" | "ss" | "fs" | "gs"))
        || w.starts_with("st(")
}

fn parse_address(inner: &str, m: &mut Mem) -> Result<(), String> {
    let compact: String = inner.chars().filter(|c| !c.is_whitespace()).collect();
    let mut terms = Vec::new();
    let mut cur = String::new();
    for ch in compact.chars() {
        if (ch == '+' || ch == '-') && !cur.is_empty() {
            terms.push(cur.clone());
            cur.clear();
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        terms.push(cur);
    }
    for t in terms {
        let (neg, body) = match t.strip_prefix('-') {
            Some(b) => (true, b),
            None => (false, t.strip_prefix('+').unwrap_or(&t)),
        };
        if let Some((a, b)) = body.split_once('*') {
            let (reg, scale) = if let Some(r) = canonical_register(a) {
                (r, number(b))
            } else {
                (
                    canonical_register(b).ok_or(format!("index {body}"))?,
                    number(a),
                )
            };
            if neg || m.index.is_some() {
                return Err(format!("address term {t}"));
            }
            m.index = Some(reg);
            m.scale = scale.ok_or(format!("scale {body}"))? as u8;
        } else if let Some(r) = canonical_register(body) {
            if neg {
                return Err(format!("negative register {t}"));
            }
            if m.base.is_none() {
                m.base = Some(r);
            } else if m.index.is_none() {
                m.index = Some(r);
                m.scale = 1;
            } else {
                return Err(format!("third register {t}"));
            }
        } else {
            let v = number(body).ok_or(format!("address term {t}"))? as i64;
            m.disp = m.disp.wrapping_add(if neg { v.wrapping_neg() } else { v });
        }
    }
    Ok(())
}

fn parse_operand(s: &str, t: &mut Text, first: bool) -> Result<Option<Op>, String> {
    let mut s = s.trim().to_string();
    let mut bcst = None;
    // Trailing decorators.
    loop {
        let trimmed = s.trim_end().to_string();
        if !trimmed.ends_with('}') {
            break;
        }
        let open = trimmed.rfind('{').ok_or("unbalanced decorator")?;
        let deco = trimmed[open + 1..trimmed.len() - 1].trim().to_string();
        s = trimmed[..open].to_string();
        if let Some(n) = deco.strip_prefix("1to") {
            bcst = Some(n.parse::<u32>().map_err(|_| format!("broadcast {deco}"))?);
        } else if deco == "z" {
            t.zeroing = true;
        } else if let Some(k) = deco.strip_prefix('k')
            && let Ok(v) = k.parse::<u8>()
        {
            t.mask = v;
        } else if deco.ends_with("sae") {
            t.rounding = Some(deco);
        } else {
            return Err(format!("decorator {deco}"));
        }
    }
    let s = s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    let _ = first;
    if let Some(open) = s.find('[') {
        let close = s.rfind(']').ok_or("unclosed bracket")?;
        let mut m = Mem {
            seg: None,
            printed_seg: None,
            base: None,
            index: None,
            scale: 1,
            disp: 0,
            bits: None,
            bcst,
        };
        let head = s[..open].trim();
        let mut head = head.to_string();
        if let Some(stripped) = head.strip_suffix(':') {
            let (rest, seg) = match stripped.rfind(' ') {
                Some(p) => (stripped[..p].to_string(), stripped[p + 1..].to_string()),
                None => (String::new(), stripped.to_string()),
            };
            m.printed_seg = Some(seg);
            head = rest;
        }
        let mut sized = false;
        for w in head.split_whitespace() {
            match size_bits(w) {
                Some(Some(b)) => {
                    m.bits = Some(b);
                    sized = true
                }
                Some(None) => {}
                None if w == "far" || w == "near" => {}
                None => return Err(format!("memory keyword {w}")),
            }
        }
        if !sized {
            m.bits = None;
        }
        parse_address(&s[open + 1..close], &mut m)?;
        if !s[close + 1..].trim().is_empty() {
            return Err(format!("text after memory {s}"));
        }
        return Ok(Some(Op::Mem(m)));
    }
    if bcst.is_some() {
        return Err(format!("broadcast without memory {s}"));
    }
    if let Some(r) = canonical_register(s) {
        return Ok(Some(Op::Reg(r)));
    }
    // XED names a register block such as the four 4FMAPS sources as zmm6+3.
    if let Some((r, n)) = s.split_once('+')
        && let (Some(r), Ok(n)) = (canonical_register(r), n.parse::<u8>())
    {
        return Ok(Some(Op::Reg(format!("{r}+{n}"))));
    }
    if let Some((sel, off)) = s.split_once(':')
        && let (Some(sel), Some(off)) = (number(sel), number(off))
    {
        return Ok(Some(Op::Far(sel, off)));
    }
    if let Some(v) = number(s) {
        return Ok(Some(Op::Num(v)));
    }
    Err(format!("operand {s}"))
}

/// Parse one Intel-syntax listing.
pub fn parse(text: &str, _flavor: Flavor) -> Result<Text, String> {
    let mut t = Text::default();
    let text = text.trim().to_ascii_lowercase();
    let text = text.replace('\t', " ");
    let chunks = split_top(&text);
    let Some(first) = chunks.first() else {
        return Err("empty".into());
    };
    let words: Vec<&str> = first.split_whitespace().collect();
    let mut k = 0;
    while k < words.len() && PREFIXES.contains(&words[k]) && k + 1 < words.len() {
        // A segment name can be an operand of XLAT in XED's listing.
        if matches!(words[k], "cs" | "ds" | "es" | "ss" | "fs" | "gs")
            && (k + 1 == words.len() || starts_operand(words[k + 1]))
        {
            break;
        }
        t.words.push(words[k].to_string());
        k += 1;
    }
    if k >= words.len() {
        return Err(format!("no mnemonic in {text}"));
    }
    t.mnemonic = words[k].to_string();
    k += 1;
    while k < words.len() && matches!(words[k], "far" | "near") {
        t.mnemonic.push(' ');
        t.mnemonic.push_str(words[k]);
        k += 1;
    }
    while k < words.len() && words[k].starts_with("{dfv=") {
        let list = words[k]
            .strip_prefix("{dfv=")
            .and_then(|w| w.strip_suffix('}'))
            .ok_or(format!("dfv {}", words[k]))?;
        let mut bits = 0;
        for flag in list.split(',').map(str::trim).filter(|f| !f.is_empty()) {
            bits |= match flag {
                "cf" => 1,
                "zf" => 2,
                "sf" => 4,
                "of" => 8,
                _ => return Err(format!("dfv flag {flag}")),
            };
        }
        t.dfv = Some(bits);
        k += 1;
    }
    let first_operand = words[k..].join(" ");
    let mut all = Vec::new();
    if !first_operand.is_empty() {
        all.push(first_operand);
    }
    all.extend(chunks[1..].iter().cloned());
    for (n, s) in all.iter().enumerate() {
        if let Some(op) = parse_operand(s, &mut t, n == 0)? {
            t.ops.push(op);
        }
    }
    // XED lists a direct far pointer as offset, selector. LLVM's lcall
    // and ljmp list the selector first.
    if t.mnemonic.ends_with(" far")
        && let [Op::Num(offset), Op::Num(selector)] = t.ops[..]
    {
        t.ops = vec![Op::Far(selector, offset)];
    } else if matches!(t.mnemonic.as_str(), "lcall" | "ljmp")
        && let [Op::Num(selector), Op::Num(offset)] = t.ops[..]
    {
        t.ops = vec![Op::Far(selector, offset)];
    }
    Ok(t)
}

/// Register spelling from Varcha's register ID.
pub fn register_name(id: u16) -> String {
    let Ok(r) = Register::from_id(id) else {
        return format!("?{id}");
    };
    let n = r.index();
    if r.is_cr() {
        return format!("cr{n}");
    }
    if r.is_dr() {
        return format!("dr{n}");
    }
    if r.is_tr() {
        return format!("tr{n}");
    }
    if r.is_bnd() {
        return format!("bnd{n}");
    }
    if r.is_segment() {
        return ["es", "cs", "ss", "ds", "fs", "gs"][usize::from(n)].into();
    }
    if r.is_tmm() {
        return format!("tmm{n}");
    }
    if r == Register::BSR0 {
        return "bsr0".into();
    }
    if r.is_mm() {
        return format!("mm{n}");
    }
    if r.is_opmask() {
        return format!("k{n}");
    }
    if r.is_st() {
        return format!("st{n}");
    }
    if r.high_byte() {
        return ["ah", "ch", "dh", "bh"][usize::from(n)].into();
    }
    match r.bits() {
        128 => return format!("xmm{n}"),
        256 => return format!("ymm{n}"),
        512 => return format!("zmm{n}"),
        _ => {}
    }
    let bits = r.bits();
    if n >= 8 {
        let suffix = match bits {
            8 => "b",
            16 => "w",
            32 => "d",
            _ => "",
        };
        return format!("r{n}{suffix}");
    }
    let k = usize::from(n);
    match bits {
        8 => ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"][k].into(),
        16 => ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"][k].into(),
        32 => ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"][k].into(),
        _ => ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"][k].into(),
    }
}

fn segment_name(prefix: u64) -> Option<&'static str> {
    Some(match prefix {
        0x26 => "es",
        0x2e => "cs",
        0x36 => "ss",
        0x3e => "ds",
        0x64 => "fs",
        0x65 => "gs",
        _ => return None,
    })
}

/// Effective segment of a memory operand given a printed or encoded override.
pub fn effective_segment(
    mode: u32,
    printed: Option<&str>,
    base: Option<&str>,
    string_destination: bool,
) -> Option<String> {
    if string_destination {
        return (mode != 64).then(|| "es".into());
    }
    if mode == 64 {
        return printed
            .filter(|s| matches!(*s, "fs" | "gs"))
            .map(str::to_string);
    }
    if let Some(s) = printed {
        return Some(s.to_string());
    }
    Some(
        if matches!(base, Some("bp" | "ebp" | "sp" | "esp")) {
            "ss"
        } else {
            "ds"
        }
        .into(),
    )
}

/// Register number of a vector, mask or general register spelling.
pub fn register_index(r: &str) -> Option<u8> {
    let digits: String = r
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

pub fn mask(bits: u8) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

/// Build the semantic view of a Varcha record.
pub fn varcha_text(i: &Instruction<'_>) -> Text {
    let mut t = Text {
        mnemonic: i.mnemonic.to_string(),
        ..Text::default()
    };
    let mode = i.profile.mode;
    let mods = i.modifiers;
    let addr = address_bits(i.profile, mods);
    let next = i.ip.wrapping_add(i.advance);
    let string = string_info(i);
    let seg = segment_name((mods & SEGMENT_MASK) >> 8);
    if mods & EVEX != 0 {
        t.mask = ((mods & MASK) >> 16) as u8;
        t.zeroing = mods & ZEROING != 0;
        t.rounding = evex_options(i).and_then(|o| o.rounding).map(|r| {
            match r {
                Rounding::Nearest => "rn-sae",
                Rounding::Down => "rd-sae",
                Rounding::Up => "ru-sae",
                Rounding::TowardZero => "rz-sae",
                Rounding::Sae => "sae",
            }
            .to_string()
        });
    }
    if conditional_compare(i).is_some() {
        t.dfv = Some(((mods & DFV) >> 32) as u8);
    }
    if let Some(far) = far_pointer(i) {
        t.ops
            .push(Op::Far(far.selector().into(), far.offset().into()));
        return t;
    }
    for op in i.operands() {
        t.ops.push(match *op {
            Operand::Reg(id) => Op::Reg(register_name(id)),
            Operand::Imm(v) => Op::Num(v),
            Operand::Signed(v) => Op::Num(v as u64),
            Operand::Target(v) => Op::Num(v),
            Operand::Mem(m) => {
                let base = (m.base != 0).then(|| register_name(m.base));
                let index = (m.index != 0).then(|| register_name(m.index));
                let destination =
                    string.is_some_and(|s| s.destination_index.is_some_and(|d| d.id() == m.base));
                let (base, disp) = if let Some(target) = m.target {
                    let rip = if addr == 64 { "rip" } else { "eip" };
                    (
                        Some(rip.to_string()),
                        (target.wrapping_sub(next) & mask(addr)) as i64,
                    )
                } else {
                    (base, m.displacement)
                };
                let broadcast = mods & EVEX != 0 && mods & BROADCAST != 0;
                Op::Mem(Mem {
                    seg: effective_segment(mode, seg, base.as_deref(), destination),
                    printed_seg: seg.map(str::to_string),
                    base,
                    scale: if index.is_some() { m.scale } else { 1 },
                    index,
                    disp,
                    bits: Some(m.width.into()),
                    bcst: (broadcast && m.width != 0).then(|| broadcast_count(i, m.width)),
                })
            }
            Operand::None => continue,
            other => Op::Reg(format!("{other:?}")),
        });
    }
    t
}

/// Elements in a broadcast memory operand, from Varcha's per-form metadata.
fn broadcast_count(i: &Instruction<'_>, element: u16) -> u32 {
    match op_info_for(i) {
        Ok(info) if info.broadcast_bits != 0 => {
            u32::from(info.memory_bits) / u32::from(info.broadcast_bits)
        }
        _ => u32::from(width(i)) / u32::from(element),
    }
}

/// Resolve a reference listing's printed segments and RIP displacement.
pub fn resolve_reference(t: &mut Text, i: &Instruction<'_>) {
    let mode = i.profile.mode;
    let string = string_info(i);
    for op in &mut t.ops {
        if let Op::Mem(m) = op {
            let destination = string.is_some_and(|s| {
                s.destination_index
                    .is_some_and(|d| Some(register_name(d.id())) == m.base)
            });
            m.seg = effective_segment(
                mode,
                m.printed_seg.as_deref(),
                m.base.as_deref(),
                destination,
            );
        }
    }
}

/// Element-wise operand equality. Returns the first differing field.
pub fn same_operand(x: &Op, v: &Op, addr: u8) -> Result<(), &'static str> {
    match (x, v) {
        (Op::Reg(a), Op::Reg(b)) if a == b => Ok(()),
        (Op::Reg(_), Op::Reg(_)) => Err("register"),
        (Op::Num(a), Op::Num(b)) => {
            if [64u8, 32, 16, 8].iter().any(|&w| *a == b & mask(w)) {
                Ok(())
            } else {
                Err("number")
            }
        }
        (Op::Far(a, b), Op::Far(c, d)) if a == c && b == d => Ok(()),
        (Op::Far(..), Op::Far(..)) => Err("far pointer"),
        (Op::Mem(a), Op::Mem(b)) => {
            if a.seg != b.seg {
                return Err("segment");
            }
            if a.base != b.base {
                return Err("base");
            }
            if a.index != b.index {
                return Err("index");
            }
            if a.index.is_some() && a.scale != b.scale {
                return Err("scale");
            }
            if (a.disp.wrapping_sub(b.disp) as u64) & mask(addr) != 0 {
                return Err("displacement");
            }
            if a.bcst != b.bcst {
                return Err("broadcast");
            }
            if a.bits.is_some() && a.bits != b.bits {
                return Err("memory size");
            }
            Ok(())
        }
        _ => Err("operand kind"),
    }
}

/// Compare decorators and operands. Returns the first difference.
pub fn compare(x: &Text, v: &Text, addr: u8) -> Result<(), String> {
    if x.ops.len() != v.ops.len() {
        return Err("operand count".into());
    }
    for (n, (a, b)) in x.ops.iter().zip(&v.ops).enumerate() {
        same_operand(a, b, addr).map_err(|e| format!("{e} {n}"))?;
    }
    if x.mask != v.mask {
        return Err("mask".into());
    }
    if x.zeroing != v.zeroing {
        return Err("zeroing".into());
    }
    if x.rounding != v.rounding {
        return Err("rounding".into());
    }
    if x.dfv.unwrap_or(0) != v.dfv.unwrap_or(0) {
        return Err("default flags".into());
    }
    Ok(())
}

/// Counts of compared operand fields, for reporting.
#[derive(Default)]
pub struct Kinds {
    pub registers: usize,
    pub memory: usize,
    pub segments: usize,
    pub bases: usize,
    pub indexes: usize,
    pub displacements: usize,
    pub sizes: usize,
    pub broadcasts: usize,
    pub numbers: usize,
    pub far: usize,
    pub masks: usize,
    pub zeroing: usize,
    pub rounding: usize,
    pub dfv: usize,
}

impl Kinds {
    pub fn add(&mut self, t: &Text) {
        for op in &t.ops {
            match op {
                Op::Reg(_) => self.registers += 1,
                Op::Num(_) => self.numbers += 1,
                Op::Far(..) => self.far += 1,
                Op::Mem(m) => {
                    self.memory += 1;
                    self.segments += usize::from(m.seg.is_some());
                    self.bases += usize::from(m.base.is_some());
                    self.indexes += usize::from(m.index.is_some());
                    self.displacements += usize::from(m.disp != 0);
                    self.sizes += usize::from(m.bits.is_some());
                    self.broadcasts += usize::from(m.bcst.is_some());
                }
            }
        }
        self.masks += usize::from(t.mask != 0);
        self.zeroing += usize::from(t.zeroing);
        self.rounding += usize::from(t.rounding.is_some());
        self.dfv += usize::from(t.dfv.is_some());
    }
}

impl std::fmt::Display for Kinds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "registers={} memory={} (segments={} bases={} indexes={} displacements={} sizes={} broadcasts={}) numbers={} far={} masks={} zeroing={} rounding={} dfv={}",
            self.registers,
            self.memory,
            self.segments,
            self.bases,
            self.indexes,
            self.displacements,
            self.sizes,
            self.broadcasts,
            self.numbers,
            self.far,
            self.masks,
            self.zeroing,
            self.rounding,
            self.dfv
        )
    }
}
