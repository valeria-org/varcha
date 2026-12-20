//! Compare Varcha with an LLVM-derived x86 instruction inventory.
//!
//! tools/llvm_x86_inventory.py writes one row per LLVM TableGen record and
//! mode with bytes that LLVM's assembler produced, or that LLVM's own
//! disassembler confirmed for the record, and LLVM's Intel listing of those
//! bytes. For each row this client checks that Varcha decodes the complete
//! span, compares the operands semantically with the listing, rebuilds the
//! instruction from its form ID and from its mnemonic, and encodes both. A
//! decode or operand difference must belong to a reviewed category of
//! backends/x86/DIFFERENCES.psv. Encoder and assembler results are reported
//! per extension group. See backends/x86/LLVM-INVENTORY.md.
//!
//! cargo run --release --features operands-check --bin check_llvm_x86 -- target/llvm/inventory.tsv
use std::collections::BTreeMap;
use varcha::{Instruction, State, x86::*};

#[path = "operands/mod.rs"]
mod operands;
use operands::{Flavor, Op, Text, compare, ledger, parse, resolve_reference, varcha_text};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[derive(Default)]
struct Group {
    rows: usize,
    decoded: usize,
    available: usize,
    equal: usize,
    reviewed: usize,
    unexplained: usize,
    exact: usize,
    canonical: usize,
    encode_failed: usize,
    selected: usize,
    selected_exact: usize,
    select_failed: usize,
}

/// Compare a re-decoded encoding with the original record.
fn same_instruction(a: &Instruction<'_>, bytes: &[u8]) -> bool {
    match decode(a.profile, bytes, a.ip, State::default(), true) {
        Ok((b, _)) => {
            b.bytes.len() == bytes.len()
                && b.mnemonic == a.mnemonic
                && operands::compare(&varcha_text(a), &varcha_text(&b), 64).is_ok()
        }
        Err(_) => false,
    }
}

fn encode_check(i: &Instruction<'_>, original: &[u8]) -> Result<bool, String> {
    let mut out = [0u8; 15];
    let n = encode(i, i.ip, &mut out).map_err(|e| format!("{e:?}"))?;
    if out[..n] == *original {
        return Ok(true);
    }
    if same_instruction(i, &out[..n]) {
        Ok(false)
    } else {
        Err(format!("re-decode differs: {:02x?}", &out[..n]))
    }
}

/// Rebuild from the mnemonic through the typed selectors. Returns whether
/// the selected encoding repeats the original bytes. Scalar requests use
/// `Mnemonic::of` and `Modifiers::of`, which recover the qualified selector
/// and the stated options, including an EVEX request.
fn assemble_check(
    i: &Instruction<'_>,
    original: &[u8],
    index: &VectorIndex<'_>,
) -> Result<bool, String> {
    let built = if let Ok(m) = index.named(i.mnemonic)
        && let Some(options) = VectorOptions::of(i)
    {
        select_vector(i.profile, m, i.operands(), options).map_err(|e| format!("vector {e:?}"))?
    } else {
        let m = Mnemonic::of(i).ok_or("no scalar selector")?;
        select(i.profile, m, i.operands(), Modifiers::of(i, m))
            .map_err(|e| format!("scalar {e:?}"))?
    };
    let mut out = [0u8; 15];
    let n = encode(&built, i.ip, &mut out).map_err(|e| format!("encode {e:?}"))?;
    if out[..n] == *original {
        Ok(true)
    } else if same_instruction(i, &out[..n]) {
        Ok(false)
    } else {
        Err("different instruction".into())
    }
}

const FP_PREDICATES: [&str; 32] = [
    "eq", "lt", "le", "unord", "neq", "nlt", "nle", "ord", "eq_uq", "nge", "ngt", "false",
    "neq_oq", "ge", "gt", "true", "eq_os", "lt_oq", "le_oq", "unord_s", "neq_us", "nlt_uq",
    "nle_uq", "ord_s", "eq_us", "nge_uq", "ngt_uq", "false_os", "neq_os", "ge_oq", "gt_oq",
    "true_us",
];
const XOP_PREDICATES: [&str; 8] = ["lt", "le", "gt", "ge", "eq", "neq", "false", "true"];
const INT_PREDICATES: [&str; 8] = ["eq", "lt", "le", "false", "neq", "nlt", "nle", "true"];

/// LLVM's mnemonic for a compare whose predicate immediate is folded into the name.
fn predicate_alias(name: &str, imm: u64) -> Option<String> {
    let (prefix, table): (&str, &[&str]) = if let Some(rest) = name.strip_prefix("vpcom") {
        let _ = rest;
        ("vpcom", &XOP_PREDICATES)
    } else if name.starts_with("vpcmp") {
        ("vpcmp", &INT_PREDICATES)
    } else if name.starts_with("vcmp") {
        ("vcmp", &FP_PREDICATES)
    } else if name.starts_with("cmp") && name.len() == 5 {
        ("cmp", &FP_PREDICATES[..8])
    } else {
        return None;
    };
    let suffix = &name[prefix.len()..];
    Some(format!("{prefix}{}{suffix}", table.get(imm as usize)?))
}

fn is_gpr16(r: &str) -> bool {
    matches!(r, "ax" | "cx" | "dx" | "bx" | "sp" | "bp" | "si" | "di")
        || r.starts_with('r') && r.ends_with('w')
}

/// Reviewed LLVM listing conventions and operand-model differences.
fn reconcile(x: &mut Text, v: &mut Text, i: &Instruction<'_>) -> Vec<&'static str> {
    let mut ids = Vec::new();
    let name = i.mnemonic;
    let opcode = i.bytes.get(i.opcode_offset).copied().unwrap_or(0);
    let mode = i.profile.mode;
    // LLVM folds the compare predicate into the mnemonic.
    if v.ops.len() == x.ops.len() + 1
        && let Some(Op::Num(imm)) = v.ops.last()
        && predicate_alias(name, *imm).as_deref() == Some(x.mnemonic.as_str())
    {
        v.ops.pop();
        ids.push("llvm-predicate-alias");
    }
    // LLVM omits the count of D0 and D1 shifts and rotates.
    if matches!(opcode, 0xd0 | 0xd1)
        && v.ops.len() == x.ops.len() + 1
        && v.ops.last() == Some(&Op::Num(1))
    {
        v.ops.pop();
        ids.push("llvm-shift-one");
    }
    // LLVM lists the implicit XMM0 of the SSE4.1 blends and SHA256RNDS2.
    if matches!(name, "blendvpd" | "blendvps" | "pblendvb" | "sha256rnds2")
        && x.ops.len() == v.ops.len() + 1
        && x.ops.last() == Some(&Op::Reg("xmm0".into()))
    {
        x.ops.pop();
        ids.push("llvm-implicit-xmm0");
    }
    // ST(0) listing in x87 register forms differs in both directions.
    if name.starts_with('f') {
        let st0 = Op::Reg("st0".into());
        if v.ops.len() == x.ops.len() + 1 && v.ops.first() == Some(&st0) && v.ops[1..] == x.ops[..]
        {
            v.ops.remove(0);
            ids.push("llvm-x87-st0");
        } else if x.ops.len() == v.ops.len() + 1 {
            for p in [0, x.ops.len() - 1] {
                if x.ops[p] == st0 {
                    let mut y = x.ops.clone();
                    y.remove(p);
                    if y == v.ops {
                        x.ops = y;
                        ids.push("llvm-x87-st0");
                        break;
                    }
                }
            }
        }
    }
    // XCHG with the accumulator: LLVM lists the accumulator first.
    if name == "xchg" && x.ops.len() == 2 && x.ops[0] == v.ops[1] && x.ops[1] == v.ops[0] {
        x.ops.swap(0, 1);
        ids.push("llvm-xchg-order");
    }
    // Implicit memory operands that Varcha's record lists.
    if matches!(name, "maskmovq" | "maskmovdqu" | "vmaskmovdqu" | "xlatb")
        && v.ops.len() == x.ops.len() + 1
        && let Some(p) = v.ops.iter().position(|o| matches!(o, Op::Mem(_)))
    {
        v.ops.remove(p);
        ids.push(if name == "xlatb" {
            "llvm-xlat-table"
        } else {
            "llvm-masked-store-destination"
        });
    }
    // Selector operands: Varcha keeps the operand-size width, LLVM prints 16 bits.
    if matches!(
        name,
        "lar" | "lsl" | "verr" | "verw" | "ltr" | "lldt" | "lmsw" | "arpl" | "lkgs"
    ) {
        let mut changed = false;
        for (a, b) in x.ops.iter().zip(v.ops.iter_mut()) {
            if let (Op::Reg(ra), Op::Reg(rb)) = (a, &*b)
                && ra != rb
                && is_gpr16(ra)
                && operands::register_index(ra).or(Some(0)).is_some()
            {
                *b = Op::Reg(ra.clone());
                changed = true;
            }
        }
        if changed {
            ids.push("llvm-selector-register-width");
        }
    }
    // Memory widths: LLVM gives RSTORSSP and CLRSSBSY 32 bits and BOUND the element.
    if matches!(name, "rstorssp" | "clrssbsy" | "bound" | "invlpg") {
        let mut changed = false;
        for (a, b) in x.ops.iter_mut().zip(v.ops.iter()) {
            if let (Op::Mem(ma), Op::Mem(mb)) = (a, b)
                && ma.bits != mb.bits
            {
                ma.bits = mb.bits;
                changed = true;
            }
        }
        if changed {
            ids.push(if name == "invlpg" {
                "llvm-address-only-memory"
            } else {
                "llvm-memory-width"
            });
        }
    }
    // LLVM's 32-bit reading of W1 differs in both directions. EVEX and
    // three-byte VEX both carry W in bit 7 of the second payload byte.
    if mode != 64 {
        let w1 = i
            .bytes
            .iter()
            .position(|&b| b == 0x62 || b == 0xc4)
            .and_then(|p| i.bytes.get(p + 2).map(|b| b & 0x80 != 0));
        let shuffle = matches!(name, "vshuff64x2" | "vshufi64x2") && x.mnemonic.ends_with("32x4");
        let narrowed = matches!(name, "vpextrd" | "vpinsrd") && x.mnemonic.ends_with('q');
        if w1 == Some(true) && (shuffle || narrowed) {
            x.ops = v.ops.clone();
            ids.push("llvm-w-outside-long-mode");
        }
    }
    // Known LLVM operand errors where XED and Intel agree with Varcha.
    if name == "set"
        || name.starts_with("set")
            && i.modifiers & EVEX != 0
            && x.words.iter().any(|w| w == "{evex}")
    {
        let mut changed = false;
        for (a, b) in x.ops.iter_mut().zip(v.ops.iter()) {
            if let (Op::Mem(ma), Op::Mem(mb)) = (a, b)
                && ma.disp == mb.disp * 16
            {
                ma.disp = mb.disp;
                changed = true;
            }
        }
        if changed {
            ids.push("llvm-setcc-evex-disp8");
        }
    }
    if name == "urdmsr" && x.ops.len() == 2 && x.ops[0] == v.ops[1] && x.ops[1] == v.ops[0] {
        x.ops.swap(0, 1);
        ids.push("llvm-urdmsr-operands");
    }
    // MOVSXD with a 16-bit destination reads a word. LLVM lists a dword source.
    if name == "movsxd"
        && matches!(v.ops.first(), Some(Op::Reg(r)) if is_gpr16(r))
        && let Some(b) = v.ops.get(1)
    {
        let changed = match (x.ops.get_mut(1), b) {
            (Some(Op::Mem(ma)), Op::Mem(mb)) if ma.bits == Some(32) && mb.bits == Some(16) => {
                ma.bits = Some(16);
                true
            }
            (Some(Op::Reg(ra)), Op::Reg(rb)) if !is_gpr16(ra) && is_gpr16(rb) => {
                *ra = rb.clone();
                true
            }
            _ => false,
        };
        if changed {
            ids.push("llvm-movsxd-word-source");
        }
    }
    if matches!(name, "vmovd" | "vmovw")
        && x.ops.len() == 2
        && matches!((&x.ops[0], &x.ops[1]), (Op::Reg(_), Op::Reg(_)))
        && x.ops[0] == v.ops[1]
        && x.ops[1] == v.ops[0]
    {
        x.ops.swap(0, 1);
        ids.push("llvm-movzxc-store-operands");
    }
    if name == "vmovw"
        && let (Some(Op::Mem(ma)), Some(Op::Mem(mb))) = (x.ops.first_mut(), v.ops.first())
        && ma.bits == Some(32)
        && mb.bits == Some(16)
    {
        ma.bits = Some(16);
        ids.push("llvm-movzxc-store-width");
    }
    ids
}

/// Mnemonics agree after condition-code synonyms and listing spellings.
fn same_mnemonic(llvm: &str, varcha: &str) -> bool {
    fn norm(s: &str) -> String {
        let s = s.trim_start_matches("{evex} ").trim_start_matches("{nf} ");
        // LLVM's AT&T-derived spellings and Intel's names for the same forms.
        let s = match s {
            "movabs" => "mov",
            "lcall" => "call",
            "ljmp" => "jmp",
            "lret" | "lretl" | "lretw" | "retfq" => "retf",
            "xlat" => "xlatb",
            "fcompi" => "fcomip",
            "fucompi" => "fucomip",
            "lgdtw" | "lgdtd" => "lgdt",
            "lidtw" | "lidtd" => "lidt",
            "sgdtw" | "sgdtd" => "sgdt",
            "sidtw" | "sidtd" => "sidt",
            "popal" => "popad",
            "popaw" => "popa",
            "pushal" => "pushad",
            "pushaw" => "pusha",
            "popfd" | "popfq" => "popf",
            "pushfd" | "pushfq" => "pushf",
            "xstorerng" => "xstore",
            // LLVM 23.1.5 spells VBITREV as vbitrevb and the W=1 PCMPESTR*64 forms with a q suffix.
            "vbitrevb" => "vbitrev",
            "pcmpestriq" => "pcmpestri64",
            "pcmpestrmq" => "pcmpestrm64",
            "vpcmpestriq" => "vpcmpestri64",
            "vpcmpestrmq" => "vpcmpestrm64",
            other => other,
        };
        s.to_string()
    }
    norm(llvm) == norm(varcha)
}

/// Reviewed decoder outcomes for records Varcha does not decode as LLVM does.
fn decode_category(
    record: &str,
    bytes: &[u8],
    e: varcha::Error,
    llvm23: bool,
    xed_empty: bool,
) -> Option<&'static str> {
    use varcha::Error::*;
    // Standalone prefixes are records in LLVM, not instructions.
    if record.ends_with("_PREFIX")
        || matches!(record, "LOCK_PREFIX" | "REP_PREFIX" | "REPNE_PREFIX")
    {
        return (e == Truncated).then_some("llvm-prefix-record");
    }
    // LLVM 23.1.5 instantiates VBMACOR16X16X16/VBMACXOR16X16X16 with VNNI_rmb,
    // erroneously allowing EVEX.b broadcast and k/z write-masking. ACE v2 /
    // AVX10.3 §§6.1.1–6.1.2 (class E4NF) and XED 65b44abb forbid both.
    if llvm23
        && xed_empty
        && e == Invalid
        && (record.starts_with("VBMACORZ") || record.starts_with("VBMACXORZ"))
        && (record.contains("rmb") || record.ends_with('k') || record.ends_with("kz"))
    {
        return Some("llvm-vbmac-mask-broadcast");
    }
    let _ = bytes;
    None
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args
        .iter()
        .skip(1)
        .find(|a| !a.starts_with("--"))
        .expect("pass inventory.tsv");
    let details = args.iter().any(|a| a == "--details");
    let llvm23 = args.iter().any(|a| a == "--llvm23");
    let text = std::fs::read_to_string(path).expect("read inventory");
    let mut lines = text.lines();
    let header: Vec<_> = lines.next().unwrap().split('\t').collect();
    let col = |name: &str| header.iter().position(|h| *h == name).unwrap();
    let (c_record, c_group, c_subset, c_mode, c_status, c_bytes, c_intel) = (
        col("record"),
        col("group"),
        col("subset"),
        col("mode"),
        col("status"),
        col("bytes"),
        col("llvm_intel"),
    );
    let (c_inst, c_xed_form, c_xed) = (col("llvm_inst"), col("xed_iform"), col("xed_intel"));
    let known_xed: std::collections::BTreeSet<String> = ledger::read(&ledger::default_path())
        .into_iter()
        .filter(|r| r.source == "xed-operands")
        .map(|r| r.id)
        .collect();
    let mut xed_tally: BTreeMap<String, [usize; 4]> = BTreeMap::new();
    let mut xed_ids: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut mnemonics: BTreeMap<String, (usize, String)> = BTreeMap::new();
    let mut storage = VectorIndexStorage::empty();
    let index = storage.get_or_build().unwrap();
    let mut groups: BTreeMap<String, Group> = BTreeMap::new();
    let mut tally = ledger::Tally::default();
    let mut unexplained: BTreeMap<String, (usize, String)> = BTreeMap::new();
    let mut encoder: BTreeMap<String, (usize, String)> = BTreeMap::new();
    let mut not_built: BTreeMap<String, usize> = BTreeMap::new();
    let mut kinds = operands::Kinds::default();
    let mut examples = Vec::new();
    for line in lines {
        let f: Vec<_> = line.split('\t').collect();
        // LLVM's own disassembler splits some assembled encodings in two.
        // Those bytes are still checked against XED, when XED reads them.
        let split = f[c_status] == "split" && !f[c_bytes].is_empty() && !f[c_xed].is_empty();
        if !matches!(f[c_status], "assembled" | "derived") && !split {
            *not_built
                .entry(format!("{} {}", f[c_group], f[c_status]))
                .or_default() += 1;
            continue;
        }
        let mode: u32 = f[c_mode].parse().unwrap();
        let key = if split {
            format!("{mode} {} (XED only)", f[c_group])
        } else {
            format!("{mode} {}", f[c_group])
        };
        let g = groups.entry(key.clone()).or_default();
        g.rows += 1;
        let bytes = hex(f[c_bytes]);
        let mut p = DEFAULT;
        p.mode = mode;
        let note = |reason: String, map: &mut BTreeMap<String, (usize, String)>| {
            let e = map
                .entry(format!("{} {reason}", f[c_group]))
                .or_insert((0, String::new()));
            e.0 += 1;
            if e.1.is_empty() || details {
                e.1 = format!(
                    "{mode} {} {} {} | {}",
                    f[c_record], f[c_subset], f[c_bytes], f[c_intel]
                );
                if details {
                    println!("DETAIL {} {reason}: {}", f[c_group], e.1);
                }
            }
        };
        let (i, _) = match decode(p, &bytes, 0, State::default(), true) {
            Ok(x) if x.0.bytes.len() == bytes.len() => x,
            Ok(x) => {
                g.unexplained += 1;
                note(format!("length {}", x.0.bytes.len()), &mut unexplained);
                continue;
            }
            Err(e) => {
                if let Some(id) =
                    decode_category(f[c_record], &bytes, e, llvm23, f[c_xed_form].is_empty())
                {
                    g.reviewed += 1;
                    if !tally.0.contains_key(id) {
                        examples.push(format!(
                            "{id}|{mode}|{}|error:{e:?}|{}",
                            f[c_bytes], f[c_intel]
                        ));
                    }
                    tally.add(id, mode);
                } else {
                    g.unexplained += 1;
                    note(format!("decode {e:?}"), &mut unexplained);
                }
                continue;
            }
        };
        g.decoded += 1;
        g.available += usize::from(i.available);
        let v = varcha_text(&i);
        // Third listing: XED's reading of the same bytes, with XED's reviewed rules.
        if !f[c_xed].is_empty() {
            let t = xed_tally.entry(key.clone()).or_default();
            t[0] += 1;
            let mut x = parse(f[c_xed], Flavor::Xed).unwrap_or_default();
            resolve_reference(&mut x, &i);
            let addr = address_bits(i.profile, i.modifiers);
            match compare(&x, &v, addr) {
                Ok(()) => t[1] += 1,
                Err(e) => {
                    let (mut x2, mut v2) = (x.clone(), v.clone());
                    let ids =
                        operands::xed::reconcile(&mut x2, &mut v2, &i, f[c_xed_form], f[c_bytes]);
                    if !ids.is_empty()
                        && compare(&x2, &v2, addr).is_ok()
                        && ids.iter().all(|id| known_xed.contains(*id))
                    {
                        t[2] += 1;
                        for id in ids {
                            *xed_ids.entry(id).or_default() += 1;
                        }
                    } else {
                        t[3] += 1;
                        note(format!("xed {e}"), &mut unexplained);
                    }
                }
            }
        }
        if split {
            match encode_check(&i, &bytes) {
                Ok(true) => g.exact += 1,
                Ok(false) => g.canonical += 1,
                Err(e) => {
                    g.encode_failed += 1;
                    note(format!("encode {e}"), &mut encoder);
                }
            }
            continue;
        }
        let parsed = parse(f[c_intel], Flavor::Llvm);
        let mut x = parsed.clone().unwrap_or_default();
        resolve_reference(&mut x, &i);
        let addr = address_bits(i.profile, i.modifiers);
        let mut outcome = match parsed {
            Ok(_) => compare(&x, &v, addr),
            Err(e) => Err(format!("parse {e}")),
        };
        // LLVM's 32-bit disassembler ignores EVEX.W on these records, so its
        // listing names another form than its assembler. XED is the arbiter.
        let xed_name = f[c_xed]
            .split_whitespace()
            .find(|w| !w.contains('{'))
            .unwrap_or("");
        let self_inconsistent = f[c_inst] != f[c_record];
        let alias = predicate_alias(
            i.mnemonic,
            match v.ops.last() {
                Some(Op::Num(n)) => *n,
                _ => 99,
            },
        );
        let mut mnemonic_id = None;
        if !same_mnemonic(&x.mnemonic, i.mnemonic) && alias.as_deref() != Some(x.mnemonic.as_str())
        {
            if self_inconsistent && mode != 64 && xed_name == i.mnemonic {
                mnemonic_id = Some("llvm-evex-w-ignored");
            } else if mode != 64
                && matches!(i.mnemonic, "vpextrd" | "vpinsrd" | "pextrd" | "pinsrd")
                && xed_name == i.mnemonic
            {
                // Counted with the operand difference of the same row.
            } else {
                let e = mnemonics
                    .entry(format!("{} {} -> {}", f[c_group], x.mnemonic, i.mnemonic))
                    .or_insert((0, String::new()));
                e.0 += 1;
                e.1 = format!(
                    "{mode} {} {} self={}",
                    f[c_record], f[c_bytes], !self_inconsistent
                );
            }
        }
        if let Some(id) = mnemonic_id {
            if !tally.0.contains_key(id) {
                let mut listing = String::new();
                varcha::x86::format(&i, varcha::Syntax::Intel, &mut listing).unwrap();
                examples.push(format!(
                    "{id}|{mode}|{}|{listing}|{}",
                    f[c_bytes], f[c_intel]
                ));
            }
            tally.add(id, mode);
        }
        // EVEX and APX selections the listing makes explicit.
        if outcome.is_ok() && x.words.iter().any(|w| w == "{nf}") != (i.modifiers & NF != 0) {
            outcome = Err("nf".into());
        }
        match outcome {
            Ok(()) => {
                g.equal += 1;
                kinds.add(&x);
            }
            Err(e) => {
                let mut x2 = x.clone();
                let mut v2 = v.clone();
                let ids = reconcile(&mut x2, &mut v2, &i);
                match compare(&x2, &v2, addr) {
                    Ok(()) if !ids.is_empty() => {
                        g.reviewed += 1;
                        kinds.add(&x2);
                        for id in ids {
                            if !tally.0.contains_key(id) {
                                let mut listing = String::new();
                                varcha::x86::format(&i, varcha::Syntax::Intel, &mut listing)
                                    .unwrap();
                                examples.push(format!(
                                    "{id}|{mode}|{}|{listing}|{}",
                                    f[c_bytes], f[c_intel]
                                ));
                            }
                            tally.add(id, mode);
                        }
                    }
                    _ => {
                        g.unexplained += 1;
                        note(e, &mut unexplained);
                    }
                }
            }
        }
        if !i.available {
            continue;
        }
        match encode_check(&i, &bytes) {
            Ok(true) => g.exact += 1,
            Ok(false) => g.canonical += 1,
            Err(e) => {
                g.encode_failed += 1;
                note(format!("encode {e}"), &mut encoder);
            }
        }
        match assemble_check(&i, &bytes, &index) {
            Ok(exact) => {
                g.selected += 1;
                g.selected_exact += usize::from(exact);
            }
            Err(e) => {
                g.select_failed += 1;
                note(format!("assemble {e}"), &mut encoder);
            }
        }
    }
    println!(
        "mode group: rows decoded available operands_equal reviewed unexplained | encode exact canonical failed | assemble ok (same bytes) failed"
    );
    for (key, g) in &groups {
        println!(
            "{key}: {} {} {} {} {} {} | {} {} {} | {} ({}) {}",
            g.rows,
            g.decoded,
            g.available,
            g.equal,
            g.reviewed,
            g.unexplained,
            g.exact,
            g.canonical,
            g.encode_failed,
            g.selected,
            g.selected_exact,
            g.select_failed
        );
    }
    for (k, n) in &not_built {
        println!("not built: {k} {n}");
    }
    println!("compared after normalization: {kinds}");
    let mut extra_bad = 0;
    if llvm23 {
        let vbmac = tally.0.remove("llvm-vbmac-mask-broadcast");
        if vbmac != Some([28, 28, 28]) {
            println!("llvm-vbmac-mask-broadcast: expected [28, 28, 28], found {vbmac:?}");
            extra_bad += 1;
        } else {
            println!(
                "  llvm-vbmac-mask-broadcast [28, 28, 28] (LLVM 23.1.5 VNNI_rmb bug; ACE v2 and XED reject)"
            );
        }
    }
    let rows = ledger::read(&ledger::default_path());
    let bad = tally.check(&rows, "llvm-mc") + extra_bad;
    for (id, counts) in &tally.0 {
        println!("  {id} {counts:?}");
    }
    if args.iter().any(|a| a == "--examples") {
        for e in &examples {
            println!("EXAMPLE {e}");
        }
    }
    for (key, t) in &xed_tally {
        println!(
            "xed {key}: rows={} equal={} reviewed={} unexplained={}",
            t[0], t[1], t[2], t[3]
        );
    }
    for (id, n) in &xed_ids {
        println!("  xed {id} {n}");
    }
    for (key, (n, example)) in &mnemonics {
        println!("MNEMONIC {n} {key}: {example}");
    }
    for (key, (n, example)) in &encoder {
        println!("ENCODER {n} {key}: {example}");
    }
    for (key, (n, example)) in &unexplained {
        println!("UNEXPLAINED {n} {key}: {example}");
    }
    if bad != 0 || !unexplained.is_empty() || !mnemonics.is_empty() {
        std::process::exit(1);
    }
}
