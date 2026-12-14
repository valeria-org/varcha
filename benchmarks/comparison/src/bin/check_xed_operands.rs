//! Operand-level comparison with Intel XED. Reads the `witnesses.tsv` report
//! of tools/check_xed_inventory.py, which holds XED's Intel listing for each
//! mode, decoder slot and input. Each listing is parsed into registers,
//! memory (effective segment, base, index, scale, displacement, size and
//! broadcast), immediates, branch targets, far pointers and EVEX
//! decorators. Varcha's operands come from the decoded record in the same
//! mode and profile at IP 0x1000. Every remaining difference must belong
//! to a reviewed category in backends/x86/DIFFERENCES.psv with its exact
//! per-mode count. See backends/x86/XED-INVENTORY.md.
//!
//! cargo run --release --bin check_xed_operands -- target/xed-inventory/witnesses.tsv [--details]
use std::collections::BTreeMap;
use varcha::{Profile, State, x86::*};

#[path = "operands/mod.rs"]
mod operands;
use operands::{Flavor, Op, Text, compare, ledger, parse, resolve_reference, varcha_text};

const IP: u64 = 0x1000;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn profile(mode: u32, name: &str) -> Profile {
    let mut p = DEFAULT;
    p.mode = mode;
    match name {
        "default" => {}
        "+force-reserved-nop" => p.extensions_hi |= FORCE_RESERVED_NOP,
        "+mpx" => p.extensions_hi |= MPX,
        "-bmi1" => p.options &= !BMI1,
        "-lzcnt" => p.options &= !LZCNT,
        "-sev-es" => p.extensions_hi &= !SEV_ES,
        "+no-wbnoinvd" => p.extensions_hi |= NO_WBNOINVD,
        "+no-pause" => p.extensions_hi |= NO_PAUSE,
        "+p5-rep" => p.extensions_hi |= P5_REP,
        "+short-ud0" => p.extensions |= SHORT_UD0,
        _ => panic!("unknown profile {name}"),
    }
    p
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).expect("pass witnesses.tsv");
    let details = args.iter().any(|a| a == "--details");
    let text = std::fs::read_to_string(path).expect("read witnesses.tsv");
    let mut lines = text.lines();
    let header: Vec<_> = lines.next().unwrap().split('\t').collect();
    let col = |name: &str| header.iter().position(|h| *h == name).unwrap();
    let (c_mode, c_form, c_input, c_intel, c_profile) = (
        col("mode"),
        col("iform"),
        col("input"),
        col("intel"),
        col("profile"),
    );
    let mut tally = ledger::Tally::default();
    let mut kinds = operands::Kinds::default();
    let mut examples = Vec::new();
    let mut totals: BTreeMap<u32, [usize; 4]> = BTreeMap::new();
    let mut unexplained: BTreeMap<String, (usize, String)> = BTreeMap::new();
    for line in lines {
        let f: Vec<_> = line.split('\t').collect();
        let mode: u32 = f[c_mode].parse().unwrap();
        let bytes = hex(f[c_input]);
        let p = profile(mode, f[c_profile]);
        let t = totals.entry(mode).or_default();
        t[0] += 1;
        let (i, _) = match decode(p, &bytes, IP, State::default(), true) {
            Ok(x) => x,
            Err(e) => panic!("{line}: {e:?}"),
        };
        let v = varcha_text(&i);
        let parsed = parse(f[c_intel], Flavor::Xed);
        let mut x = parsed.clone().unwrap_or_default();
        resolve_reference(&mut x, &i);
        let addr = address_bits(i.profile, i.modifiers);
        let outcome = match parsed {
            Ok(_) => compare(&x, &v, addr),
            Err(e) => Err(format!("parse {e}")),
        };
        let category = match outcome {
            Ok(()) => {
                t[1] += 1;
                kinds.add(&x);
                continue;
            }
            Err(e) => {
                let _ = &e;
                let mut x2 = x.clone();
                let mut v2 = v.clone();
                let ids = reconcile(&mut x2, &mut v2, &i, f[c_form], f[c_input]);
                match compare(&x2, &v2, addr) {
                    Ok(()) if !ids.is_empty() => {
                        kinds.add(&x2);
                        Ok(ids)
                    }
                    Ok(()) => Err(e),
                    Err(e2) => Err(if ids.is_empty() {
                        e
                    } else {
                        format!("{e2} after {}", ids.join("+"))
                    }),
                }
            }
        };
        match category {
            Ok(ids) => {
                t[2] += 1;
                for id in ids {
                    if !tally.0.contains_key(id) {
                        let mut text = String::new();
                        varcha::x86::format(&i, varcha::Syntax::Intel, &mut text).unwrap();
                        examples.push(format!(
                            "{id}|{mode}|{}|{}|{text}|{}",
                            f[c_profile], f[c_input], f[c_intel]
                        ));
                    }
                    tally.add(id, mode);
                }
            }
            Err(reason) => {
                t[3] += 1;
                let key = format!("{reason} {}", f[c_form]);
                let e = unexplained.entry(key).or_insert((0, String::new()));
                e.0 += 1;
                if e.1.is_empty() || details {
                    e.1 = format!(
                        "{mode} {} | {} | {:?} | {:?}",
                        f[c_input], f[c_intel], x.ops, v.ops
                    );
                }
            }
        }
    }
    for (mode, [n, same, classified, other]) in &totals {
        println!(
            "{mode}: observations={n} operands_equal={same} reviewed={classified} unexplained={other}"
        );
    }
    println!("compared after normalization: {kinds}");
    let rows = ledger::read(&ledger::default_path());
    let bad = tally.check(&rows, "xed-operands");
    for (id, counts) in &tally.0 {
        println!("  {id} {counts:?}");
    }
    if args.iter().any(|a| a == "--examples") {
        for e in &examples {
            println!("EXAMPLE {e}");
        }
    }
    for (key, (n, example)) in &unexplained {
        println!("UNEXPLAINED {n} {key}: {example}");
    }
    if bad != 0 || !unexplained.is_empty() {
        std::process::exit(1);
    }
}

fn is_segment(r: &str) -> bool {
    matches!(r, "es" | "cs" | "ss" | "ds" | "fs" | "gs")
}

fn gpr_number(r: &str) -> Option<(u8, u16)> {
    const NAMES: [[&str; 8]; 4] = [
        ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"],
        ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"],
        ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"],
        ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"],
    ];
    for (w, row) in NAMES.iter().enumerate() {
        if let Some(n) = row.iter().position(|x| *x == r) {
            return Some((n as u8, 8 << w));
        }
    }
    let rest = r.strip_prefix('r')?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    let n: u8 = digits.parse().ok()?;
    let bits = match &rest[digits.len()..] {
        "b" => 8,
        "w" => 16,
        "d" => 32,
        "" => 64,
        _ => return None,
    };
    Some((n, bits))
}

/// Replace Varcha registers whose number matches but whose width differs.
fn same_number_width(x: &Text, v: &mut Text, xbits: u16, vbits: &[u16]) -> bool {
    let mut changed = false;
    for (a, b) in x.ops.iter().zip(v.ops.iter_mut()) {
        if let (Op::Reg(ra), Op::Reg(rb)) = (a, &*b)
            && let (Some((na, wa)), Some((nb, wb))) = (gpr_number(ra), gpr_number(rb))
            && na == nb
            && wa == xbits
            && vbits.contains(&wb)
        {
            *b = Op::Reg(ra.clone());
            changed = true;
        }
    }
    changed
}

fn remove_first<T: PartialEq>(v: &mut Vec<T>, item: &T) -> bool {
    match v.iter().position(|x| x == item) {
        Some(p) => {
            v.remove(p);
            true
        }
        None => false,
    }
}

/// Apply the reviewed listing conventions and operand-model differences
/// that hold for this observation. Each rule tests the exact situation it
/// documents. The caller compares the remaining operands afterwards.
fn reconcile(
    x: &mut Text,
    v: &mut Text,
    i: &varcha::Instruction<'_>,
    form: &str,
    input: &str,
) -> Vec<&'static str> {
    let mut ids = Vec::new();
    let mode = i.profile.mode;
    let name = i.mnemonic;
    let string = string_info(i);
    // XED shows the writemask of gathers, scatters and their prefetches as an operand.
    if v.mask != 0
        && x.mask == 0
        && (name.contains("gather") || name.contains("scatter"))
        && remove_first(&mut x.ops, &Op::Reg(format!("k{}", v.mask)))
    {
        x.mask = v.mask;
        ids.push("xed-writemask-operand");
    }
    // XED names a register block by its first register and count.
    let mut block = false;
    for op in &mut x.ops {
        if let Op::Reg(r) = op
            && let Some((first, _)) = r.split_once('+')
            && v.ops.contains(&Op::Reg(first.to_string()))
        {
            *op = Op::Reg(first.to_string());
            block = true;
        }
    }
    if block {
        ids.push("xed-register-block");
    }
    // The /is4 byte: XED prints the raw byte, Varcha a separate register and control.
    if matches!(name, "vpermil2ps" | "vpermil2pd")
        && v.ops.len() == 5
        && let (Some(Op::Num(raw)), Some(Op::Num(control))) = (x.ops.last(), v.ops.last())
    {
        let selector = if mode == 64 { 15 } else { 7 };
        let selected = ((raw >> 4) & selector) as u8;
        let is4 = v.ops[2..4].iter().any(|o| match o {
            Op::Reg(r) => operands::register_index(r).map(|n| n & selector as u8) == Some(selected),
            _ => false,
        });
        if raw & 15 == *control && is4 {
            let n = x.ops.len() - 1;
            x.ops[n] = Op::Num(*control);
            ids.push("is4-immediate");
        }
    }
    // Implicit string operands.
    if let Some(s) = string {
        use varcha::x86::StringOp::*;
        match s.operation {
            Lods | Stos | Scas => {
                let acc = ["al", "ax", "eax", "rax"][s.element_bits.trailing_zeros() as usize - 3];
                if remove_first(&mut v.ops, &Op::Reg(acc.into())) {
                    ids.push("string-accumulator");
                }
            }
            Ins | Outs => {
                let seg = v
                    .ops
                    .iter()
                    .find_map(|o| match o {
                        Op::Mem(m) => Some(m.printed_seg.clone()),
                        _ => None,
                    })
                    .unwrap_or_default();
                if let Some(Op::Reg(r)) = x.ops.last()
                    && is_segment(r)
                    && seg.as_deref() == Some(r.as_str())
                {
                    x.ops.pop();
                }
                if x.ops.is_empty() && v.ops.len() == 2 && v.ops.contains(&Op::Reg("dx".into())) {
                    v.ops.clear();
                    ids.push("string-io-port");
                }
            }
            _ => {}
        }
    }
    // Implicit memory of masked stores and XLAT, with XED's segment pseudo-operand.
    if matches!(name, "maskmovq" | "maskmovdqu" | "vmaskmovdqu" | "xlatb")
        && let Some(p) = v.ops.iter().position(|o| matches!(o, Op::Mem(_)))
    {
        let Op::Mem(m) = v.ops.remove(p) else {
            unreachable!()
        };
        if let Some(Op::Reg(r)) = x.ops.last()
            && is_segment(r)
            && m.printed_seg.as_deref() == Some(r.as_str())
        {
            x.ops.pop();
        }
        ids.push(if name == "xlatb" {
            "xlat-table"
        } else {
            "masked-store-destination"
        });
    }
    // MOVDIR64B writes ES:[reg]. XED adds ES as a pseudo-operand.
    if name == "movdir64b" && x.ops.last() == Some(&Op::Reg("es".into())) {
        x.ops.pop();
        ids.push("xed-segment-operand");
    }
    // XED names fixed register inputs of these system instructions.
    if matches!(
        name,
        "invlpga"
            | "vmrun"
            | "vmload"
            | "vmsave"
            | "skinit"
            | "pvalidate"
            | "psmash"
            | "rmpadjust"
            | "rmpupdate"
    ) && v.ops.is_empty()
        && !x.ops.is_empty()
        && x.ops.iter().all(|o| matches!(o, Op::Reg(_)))
    {
        x.ops.clear();
        ids.push("system-implicit-registers");
    }
    // XED shows ST0 where Varcha keeps it implicit.
    if name.starts_with('f') && x.ops.len() == v.ops.len() + 1 {
        for p in [0, x.ops.len() - 1] {
            if x.ops[p] == Op::Reg("st0".into()) {
                let mut y = x.ops.clone();
                y.remove(p);
                if y.iter()
                    .zip(&v.ops)
                    .all(|(a, b)| a == b || matches!((a, b), (Op::Mem(_), Op::Mem(_))))
                {
                    x.ops = y;
                    ids.push("x87-implicit-st0");
                    break;
                }
            }
        }
    }
    // MPX: XED prints the BNDLDX/BNDSTX index as a separate operand.
    if matches!(name, "bndldx" | "bndstx")
        && x.ops.len() == 3
        && let Some(Op::Reg(index)) = x.ops.last().cloned()
        && let Some(Op::Mem(m)) = x.ops.iter_mut().find(|o| matches!(o, Op::Mem(_)))
        && m.index.is_none()
    {
        m.index = Some(index);
        m.scale = 1;
        x.ops.pop();
        ids.push("xed-mpx-index");
    }
    // MPX keeps the 64-bit address despite 67 in long mode.
    if mode == 64 && name.starts_with("bnd") && input.contains("67") {
        let mut changed = false;
        for (a, b) in x.ops.iter().zip(v.ops.iter_mut()) {
            if let (Op::Mem(ma), Op::Mem(mb)) = (a, b) {
                for (ra, rb) in [(&ma.base, &mut mb.base), (&ma.index, &mut mb.index)] {
                    if let (Some(ra), Some(rb_name)) = (ra, rb.as_ref())
                        && ra != rb_name
                        && gpr_number(ra).map(|g| g.0) == gpr_number(rb_name).map(|g| g.0)
                    {
                        *rb = Some(ra.clone());
                        changed = true;
                    }
                }
                if ma.base.as_deref() == Some("eip") && mb.base.as_deref() == Some("rip") {
                    mb.base = Some("eip".into());
                    changed = true;
                }
            }
        }
        if changed {
            ids.push("mpx-address-width");
        }
    }
    // Register widths.
    if form.contains("GPR32")
        && !matches!(name, "ud0" | "ud1")
        && same_number_width(x, v, 32, &[64])
    {
        ids.push("gpr32-ignored-w");
    }
    if form == "MOV_SEG_GPR16" && same_number_width(x, v, 16, &[32, 64]) {
        ids.push("segment-source-width");
    }
    if form == "LSL_GPRv_GPRz" {
        let mut y = x.clone();
        if let (Some(Op::Reg(a)), Some(Op::Reg(b))) = (y.ops.get_mut(1), v.ops.get(1))
            && gpr_number(a).map(|g| g.0) == gpr_number(b).map(|g| g.0)
            && a != b
        {
            *a = b.clone();
            *x = y;
            ids.push("lsl-source-width");
        }
    }
    if form.contains("GPR16")
        && !form.starts_with("MOV_SEG")
        && same_number_width(x, v, 16, &[32, 64])
    {
        ids.push("selector-register-width");
    }
    if matches!(name, "ud0" | "ud1") && form.contains("GPR32") {
        let changed = same_number_width(x, v, 32, &[16, 64]);
        let mut memory = false;
        if let (Some(Op::Mem(a)), Some(Op::Mem(b))) = (x.ops.get(1), v.ops.get_mut(1))
            && a.bits == Some(32)
            && matches!(b.bits, Some(16 | 64))
        {
            b.bits = Some(32);
            memory = true;
        }
        if changed || memory {
            // Remove a GPR32 attribution made above for the same width rule.
            if let Some(p) = ids.iter().position(|id| *id == "gpr32-ignored-w") {
                ids.remove(p);
            }
            ids.push("ud-operand-width");
        }
    }
    // Address generation ignores the segment. Varcha keeps an encoded override.
    if form.contains("AGEN") {
        let mut changed = false;
        for (a, b) in x.ops.iter_mut().zip(v.ops.iter()) {
            if let (Op::Mem(ma), Op::Mem(mb)) = (a, b)
                && ma.seg != mb.seg
                && ma.printed_seg.is_none()
            {
                ma.seg = mb.seg.clone();
                changed = true;
            }
        }
        if changed {
            ids.push("agen-segment");
        }
    }
    // INVLPG names an address without reading data there.
    if name == "invlpg"
        && let (Some(Op::Mem(a)), Some(Op::Mem(b))) = (x.ops.first_mut(), v.ops.first())
        && b.bits == Some(0)
    {
        a.bits = None;
        ids.push("address-only-memory");
    }
    // Reserved NOPs show non-operative ModRM fields differently.
    if form.starts_with("NOP_") && form != "NOP_90" && (name == "reservednop" || name == "nop") {
        let xm: Vec<_> = x
            .ops
            .iter()
            .filter(|o| matches!(o, Op::Mem(_)))
            .cloned()
            .collect();
        let vm: Vec<_> = v
            .ops
            .iter()
            .filter(|o| matches!(o, Op::Mem(_)))
            .cloned()
            .collect();
        if xm.len() == vm.len()
            && xm.iter().zip(&vm).all(|(a, b)| {
                operands::same_operand(a, b, address_bits(i.profile, i.modifiers)).is_ok()
            })
        {
            x.ops = vm.clone();
            v.ops = vm;
            ids.push("reserved-nop-fields");
        }
    }
    if mode == 64 && form == "NOP_90" && input == "f34790" {
        x.ops = v.ops.clone();
        ids.push("no-pause-rexb");
    }
    ids
}
