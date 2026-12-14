//! Instruction-level comparison with Intel XED for inputs that both
//! decoders accept with the same length. Three levels are checked, as in
//! the static comparison (backends/x86/XED-INVENTORY.md):
//!
//! 1. Availability. XED decodes the input, so a Varcha record that is
//!    unavailable for execution must belong to a reviewed availability
//!    category.
//! 2. Identity. XED's ICLASS, normalized as `identity()` in
//!    tools/check_xed_inventory.py does, must name Varcha's mnemonic.
//! 3. Operands. XED's Intel listing is parsed into registers, memory
//!    (effective segment, base, index, scale, displacement, size and
//!    broadcast), immediates, targets, far pointers and EVEX decorators by
//!    the parser of benchmarks/comparison/src/bin/check_xed_operands.rs and
//!    compared with Varcha's decoded record. Remaining differences must be
//!    explained by that client's reviewed conventions (`reconcile`) or by a
//!    fuzzer category below.
//!
//! Category IDs of the static comparison must be rows of
//! backends/x86/DIFFERENCES.psv (source `xed-operands`). Categories that only
//! the fuzzer needs are listed in `FUZZ_CATEGORIES` and documented in
//! fuzz/README.md. Both sides are decoded at `XED_IP`, the static
//! comparison's address. As in tools/check_xed_inventory.py (`profile`),
//! the Varcha profile follows XED's form for reserved NOPs and VMMCALL.
use crate::check::Ctx;
use crate::classify::{self, Facts};
use crate::operands::{self, Flavor, Op, Text};
use crate::sink::{Sink, hex};
use crate::xed::Decoded;
use std::collections::HashSet;
use std::sync::OnceLock;
use varcha::{Instruction, Profile, State, Syntax, x86};

/// Address of the operand comparison (check_xed_operands.rs uses 0x1000).
pub const XED_IP: u64 = 0x1000;

/// Reviewed fuzzer categories (fuzz/README.md, XED oracle).
const FUZZ_CATEGORIES: &[&str] = &[
    "comx-reserved-ll",
    "rmpquery-amd-assignment",
    "xed-padlock-segment-operand",
    "xed-register-outside-64-bit",
];

/// Reviewed XED category IDs (source `xed-operands`) in DIFFERENCES.psv.
fn ledger() -> &'static HashSet<String> {
    static IDS: OnceLock<HashSet<String>> = OnceLock::new();
    IDS.get_or_init(|| {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../backends/x86/DIFFERENCES.psv");
        operands::ledger::read(&path)
            .into_iter()
            .filter(|r| r.source == "xed-operands")
            .map(|r| r.id)
            .collect()
    })
}

/// Count a reviewed category, or fail if the ID is neither a ledger row
/// nor a documented fuzzer category.
fn reviewed(s: &mut Sink, level: &str, id: &str, i: &Instruction<'_>, detail: &str) {
    if ledger().contains(id) || FUZZ_CATEGORIES.contains(&id) {
        s.count(format!("xed.{level}.{id}"));
    } else {
        s.fail(
            format!("xed.{level}.unreviewed"),
            format!("{id}/{}", i.mnemonic),
            detail.to_string(),
        );
    }
}

/// Port of `unavailable_category` in check_xed_operands.rs, plus the
/// fuzzer's own availability categories.
fn unavailable_category(i: &Instruction<'_>, form: &str, bytes: &[u8]) -> Option<&'static str> {
    let mode = i.profile.mode;
    if form == "REP_MONTMUL" && x86::address_bits(i.profile, i.modifiers) == 16 {
        return Some("montmul-16bit-address");
    }
    if form == "RDPRU" && mode != 64 && i.mnemonic == "rmpquery" {
        return Some("rmpquery-legacy-mode");
    }
    let evex = classify::after_prefixes(bytes, mode);
    if bytes.get(evex) != Some(&0x62) {
        return None;
    }
    let (p2, modrm) = (*bytes.get(evex + 3)?, *bytes.get(evex + 5)?);
    if form.starts_with("VCVTTBF162I") && p2 & 0x10 != 0 && modrm >= 0xc0 {
        return Some("reserved-bf16-sae");
    }
    // Intel AVX10.2 (361050-004, chapter 8) requires EVEX.L'L = 00 for the
    // COMX comparisons, also with register SAE. Varcha keeps the record
    // structurally with INVALID_ENCODING. XED ignores L'L when EVEX.b is set.
    if matches!(
        i.mnemonic,
        "vcomxss" | "vcomxsd" | "vcomxsh" | "vucomxss" | "vucomxsd" | "vucomxsh"
    ) && i.modifiers & x86::INVALID_ENCODING != 0
        && p2 & 0x60 != 0
    {
        return Some("comx-reserved-ll");
    }
    None
}

/// Condition-code spellings XED's ICLASS uses (tools/check_xed_inventory.py, `CC`).
const CC: &[(&str, &str)] = &[
    ("nb", "ae"),
    ("nbe", "a"),
    ("nl", "ge"),
    ("nle", "g"),
    ("z", "e"),
    ("nz", "ne"),
];

/// XED ICLASS names that Varcha spells differently (`SPELLINGS`).
const SPELLINGS: &[(&str, &str)] = &[
    ("fdisi8087_nop", "fndisi"),
    ("feni8087_nop", "fneni"),
    ("fsetpm287_nop", "fnsetpm"),
    ("fwait", "wait"),
    ("xlat", "xlatb"),
    ("popfd", "popf"),
    ("popfq", "popf"),
    ("pushfd", "pushf"),
    ("pushfq", "pushf"),
    ("sysret64", "sysretq"),
    ("ret_far", "retf"),
    ("prefetch_reserved", "prefetch"),
    ("prefetch_exclusive", "prefetch"),
    ("ret_near", "ret"),
    ("call_near", "call"),
    ("call_far", "call"),
    ("jmp_far", "jmp"),
    ("mov_cr", "mov"),
    ("mov_dr", "mov"),
    ("movsd_xmm", "movsd"),
    ("cmpsd_xmm", "cmpsd"),
    ("bextr_xop", "bextr"),
    ("syscall_amd", "syscall"),
    ("sysret_amd", "sysret"),
    ("pextrw_sse4", "pextrw"),
    ("vpextrw_c5", "vpextrw"),
    ("pcmpistri64", "pcmpistri"),
    ("vpcmpistri64", "vpcmpistri"),
];

/// A 0F 1F NOP whose ModRM.reg is nonzero (`reserved_1f`). The ModRM byte
/// is located after the legacy escape or a REX2 map-1 payload.
fn reserved_1f(iclass: &str, iform: &str, wire: &[u8], mode: u32) -> bool {
    iclass == "NOP"
        && iform.ends_with("_0F1F")
        && classify::modrm_index(wire, mode)
            .and_then(|m| wire.get(m))
            .is_some_and(|m| m & 0x38 != 0)
}

/// `(ccmp|cfcmov|cmov|ctest|j|set|cmp)(n?be?|n?le?|n?z)(xadd)?` with
/// XED's condition spelling replaced by Varcha's.
fn condition_alias(name: &str) -> Option<String> {
    const CONDITIONS: &[&str] = &["b", "be", "nb", "nbe", "l", "le", "nl", "nle", "z", "nz"];
    for head in ["ccmp", "cfcmov", "cmov", "ctest", "j", "set", "cmp"] {
        let Some(rest) = name.strip_prefix(head) else {
            continue;
        };
        for (cond, tail) in [
            (rest, ""),
            (rest.strip_suffix("xadd").unwrap_or(""), "xadd"),
        ] {
            if CONDITIONS.contains(&cond) {
                let cc = CC.iter().find(|(x, _)| *x == cond).map_or(cond, |(_, v)| v);
                return Some(format!("{head}{cc}{tail}"));
            }
        }
    }
    None
}

/// Port of `identity` in tools/check_xed_inventory.py: XED's ICLASS must
/// name Varcha's mnemonic, including mandatory LOCK and REP semantics.
pub fn identity(
    x: &Decoded,
    wire: &[u8],
    mode: u32,
    words: &[&str],
    mnemonic: &str,
) -> Result<(), String> {
    let (iclass, iform) = (x.iclass, x.iform);
    let mut name = iclass.to_ascii_lowercase();
    if let Some(n) = name.strip_suffix("_lock") {
        if !words.contains(&"lock") {
            return Err("lock".into());
        }
        name = n.to_string();
    }
    for prefix in ["rep", "repe", "repne"] {
        if let Some(rest) = name.strip_prefix(&format!("{prefix}_")) {
            // XED calls both F2 and F3 REP on unconditional string operations.
            let allowed: &[&str] = if prefix == "rep" {
                &["rep", "repne"]
            } else {
                &[prefix]
            };
            if !allowed.iter().any(|a| words.contains(a)) {
                return Err(prefix.into());
            }
            name = rest.to_string();
            break;
        }
    }
    if name == "nop"
        && iform != "NOP_90"
        && (!iform.ends_with("_0F1F") || reserved_1f(iclass, iform, wire, mode))
    {
        name = "reservednop".into();
    }
    if let Some(n) = condition_alias(&name) {
        name = n;
    }
    if iform.ends_with("_APX_N3_ZU") {
        name = match name.strip_prefix("set") {
            Some(rest) => format!("setzu{rest}"),
            None => format!("{name}zu"),
        };
    }
    if name == "shl" && mnemonic == "sal" {
        return Ok(());
    }
    if matches!(name.as_str(), "sysexit" | "getsec") && mnemonic == format!("{name}q") {
        return Ok(());
    }
    let spelled = SPELLINGS
        .iter()
        .find(|(x, _)| *x == name)
        .map_or(name.as_str(), |(_, v)| v);
    if spelled == mnemonic {
        Ok(())
    } else {
        Err(format!("{spelled}/{mnemonic}"))
    }
}

/// The Varcha profile that the static comparison selects for XED's form
/// (`profile` in tools/check_xed_inventory.py, chip ALL). MPX and the
/// short UD0 are selected on the XED side instead (`xed::DIALECT`).
fn form_profile(p: Profile, iform: &str) -> (Profile, Option<&'static str>) {
    let mut q = p;
    if iform.starts_with("NOP_") && iform != "NOP_90" && !iform.ends_with("_0F1F") {
        q.extensions_hi |= x86::FORCE_RESERVED_NOP;
        return (q, Some("force-reserved-nop"));
    }
    if iform == "VMMCALL" {
        q.extensions_hi &= !x86::SEV_ES;
        return (q, Some("no-sev-es"));
    }
    (p, None)
}

/// The record in `profile` at `XED_IP`, where XED's listing was formatted.
fn at_listing_ip<'a>(profile: Profile, bytes: &'a [u8], len: usize) -> Option<Instruction<'a>> {
    match varcha::step(profile, bytes, XED_IP, State::default(), true) {
        Ok((j, _)) if j.bytes.len() == len => Some(j),
        _ => None,
    }
}

fn is_segment(r: &str) -> bool {
    matches!(r, "es" | "cs" | "ss" | "ds" | "fs" | "gs")
}

/// Low register number and width of a general register spelled r8–r15.
fn extended_gpr(r: &str) -> Option<(u8, char)> {
    let rest = r.strip_prefix('r')?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    let n: u8 = digits.parse().ok()?;
    let suffix = rest[digits.len()..].chars().next().unwrap_or('q');
    (8..16).contains(&n).then_some((n - 8, suffix))
}

/// The legacy register with the same low number and width.
fn same_low_register(extended: &str, legacy: &str) -> bool {
    const NAMES: [(char, [&str; 8]); 4] = [
        ('b', ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"]),
        ('w', ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"]),
        (
            'd',
            ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"],
        ),
        (
            'q',
            ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"],
        ),
    ];
    extended_gpr(extended).is_some_and(|(n, w)| {
        NAMES
            .iter()
            .any(|(s, row)| *s == w && row[usize::from(n)] == legacy)
    })
}

/// Fuzzer conventions applied after the static comparison's `reconcile`.
fn fuzz_reconcile(x: &mut Text, v: &mut Text, i: &Instruction<'_>) -> Vec<&'static str> {
    let mut ids = Vec::new();
    // XED lists a segment override of a PadLock operation as a trailing
    // pseudo-operand, as it does for XLAT, INS and OUTS. Varcha keeps the
    // PadLock memory operands implicit (VENDOR.md, `padlock_info`).
    if x86::padlock_info(i).is_some()
        && v.ops.is_empty()
        && let [Op::Reg(r)] = &x.ops[..]
        && is_segment(r)
    {
        x.ops.clear();
        ids.push("xed-padlock-segment-operand");
    }
    // Outside 64-bit mode XED applies an inverted XOP/VEX register bit
    // and names R8D-R15D, which exist only in 64-bit mode. Varcha, iced
    // and LLVM read the legacy register with the same low number.
    if i.profile.mode != 64 {
        fn fix(a: &mut Option<String>, b: &Option<String>) -> bool {
            match (a.as_ref(), b.as_ref()) {
                (Some(ra), Some(rb)) if same_low_register(ra, rb) => {
                    *a = Some(rb.clone());
                    true
                }
                _ => false,
            }
        }
        let mut changed = false;
        for (a, b) in x.ops.iter_mut().zip(v.ops.iter()) {
            match (a, b) {
                (Op::Reg(ra), Op::Reg(rb)) if same_low_register(ra, rb) => {
                    *ra = rb.clone();
                    changed = true;
                }
                (Op::Mem(ma), Op::Mem(mb)) => {
                    changed |= fix(&mut ma.base, &mb.base);
                    changed |= fix(&mut ma.index, &mb.index);
                    // SIB.index 100 is "no index" outside 64-bit mode.
                    // With the inverted X bit applied, XED names R12.
                    if mb.index.is_none()
                        && ma
                            .index
                            .as_deref()
                            .and_then(extended_gpr)
                            .is_some_and(|(n, _)| n == 4)
                    {
                        ma.index = None;
                        ma.scale = 1;
                        changed = true;
                    }
                }
                _ => {}
            }
        }
        if changed {
            ids.push("xed-register-outside-64-bit");
        }
    }
    ids
}

/// Operand comparison of check_xed_operands.rs. Returns the reviewed
/// category IDs that explain the remaining differences (empty when all
/// operands are equal), or the first unexplained difference.
fn operand_categories(
    j: &Instruction<'_>,
    xtext: &str,
    form: &str,
    input: &str,
) -> Result<Vec<&'static str>, String> {
    let v = operands::varcha_text(j);
    let parsed = operands::parse(xtext, Flavor::Xed);
    let mut x: Text = parsed.clone().unwrap_or_default();
    operands::resolve_reference(&mut x, j);
    let addr = x86::address_bits(j.profile, j.modifiers);
    let first = match parsed {
        Ok(_) => operands::compare(&x, &v, addr),
        Err(e) => return Err(format!("parse {e}")),
    };
    let Err(e) = first else {
        return Ok(Vec::new());
    };
    let (mut x2, mut v2) = (x.clone(), v.clone());
    let mut ids = operands::xed::reconcile(&mut x2, &mut v2, j, form, input);
    if operands::compare(&x2, &v2, addr).is_ok() && !ids.is_empty() {
        return Ok(ids);
    }
    ids.extend(fuzz_reconcile(&mut x2, &mut v2, j));
    match operands::compare(&x2, &v2, addr) {
        Ok(()) if !ids.is_empty() => Ok(ids),
        Ok(()) => Err(e),
        Err(_) if ids.is_empty() => Err(e),
        Err(e2) => Err(format!("{e2} after {}", ids.join("+"))),
    }
}

/// Compare an input that XED and Varcha accept with the same length.
pub fn compare(ctx: &Ctx, f: &Facts<'_>, i: &Instruction<'_>, x: &Decoded, s: &mut Sink) {
    let input = hex(i.bytes);
    let detail = || classify::evidence(f);
    let (profile, dialect) = form_profile(ctx.profile, x.iform);
    let Some(j) = at_listing_ip(profile, i.bytes, i.bytes.len()) else {
        s.fail(
            "xed.profile",
            format!("{}/{}", i.mnemonic, dialect.unwrap_or("default")),
            detail(),
        );
        return;
    };
    if let Some(d) = dialect {
        s.count(format!("xed.profile.{d}"));
    }
    // 1. Availability.
    if classify::structural(&j) {
        match unavailable_category(&j, x.iform, i.bytes) {
            Some(id) => reviewed(s, "available", id, &j, &detail()),
            None => s.fail(
                "xed.available",
                format!("{}/{}", j.mnemonic, x.iform),
                detail(),
            ),
        }
    } else {
        s.count("xed.available.same");
    }
    // 2. Identity.
    let text = varcha::format_owned(&j, Syntax::Intel).unwrap_or_default();
    let words: Vec<&str> = text.split(' ').collect();
    match identity(x, i.bytes, ctx.mode, &words, j.mnemonic) {
        Ok(()) => s.count("xed.identity.same"),
        // AMD assigns F3 0F 01 FD to RMPQUERY (AMD APM vol. 3); XED's
        // RDPRU pattern ignores the prefix (XED-INVENTORY.md, Outcomes).
        Err(_) if x.iclass == "RDPRU" && j.mnemonic == "rmpquery" => {
            reviewed(s, "identity", "rmpquery-amd-assignment", &j, "")
        }
        Err(reason) => s.fail(
            "xed.identity",
            format!("{}/{}", x.iclass, j.mnemonic),
            format!("{}  identity {reason}\n", detail()),
        ),
    }
    // 3. Operands.
    let Some(xtext) = x.text.as_deref() else {
        s.fail(
            "xed.operands",
            format!("{}/no-listing", j.mnemonic),
            detail(),
        );
        return;
    };
    match operand_categories(&j, xtext, x.iform, &input) {
        Ok(ids) if ids.is_empty() => s.count("xed.operands.equal"),
        Ok(ids) => {
            for id in ids {
                reviewed(s, "operands", id, &j, &detail());
            }
        }
        Err(reason) => {
            let v = operands::varcha_text(&j);
            let parsed = operands::parse(xtext, Flavor::Xed).unwrap_or_default();
            s.fail(
                "xed.operands",
                format!("{}/{}", x.iform, reason.split(' ').next().unwrap_or("")),
                format!(
                    "{}  operands {reason}\n  xed-ops {:?}\n  varcha-ops {:?}\n",
                    detail(),
                    parsed.ops,
                    v.ops
                ),
            );
        }
    }
}
