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
use operands::{Flavor, compare, ledger, parse, resolve_reference, varcha_text, xed::reconcile};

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

/// Reviewed reasons why a record that XED decodes is unavailable in Varcha.
fn unavailable_category(
    i: &varcha::Instruction<'_>,
    form: &str,
    bytes: &[u8],
) -> Option<&'static str> {
    let mode = i.profile.mode;
    if form == "REP_MONTMUL" && address_bits(i.profile, i.modifiers) == 16 {
        return Some("montmul-16bit-address");
    }
    if form == "RDPRU" && mode != 64 && i.mnemonic == "rmpquery" {
        return Some("rmpquery-legacy-mode");
    }
    let evex = bytes.iter().position(|&b| b == 0x62)?;
    let (p2, modrm) = (*bytes.get(evex + 3)?, *bytes.get(evex + 5)?);
    if form.starts_with("VCVTTBF162I") && p2 & 0x10 != 0 && modrm >= 0xc0 {
        return Some("reserved-bf16-sae");
    }
    None
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).expect("pass witnesses.tsv");
    let details = args.iter().any(|a| a == "--details");
    let text = std::fs::read_to_string(path).expect("read witnesses.tsv");
    let mut lines = text.lines();
    let header: Vec<_> = lines.next().unwrap().split('\t').collect();
    let col = |name: &str| header.iter().position(|h| *h == name).unwrap();
    let c_code = col("code");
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
        // The inventory checked this form ID against XED's IFORM. Any change
        // of length or form ID on the current tree fails here.
        assert_eq!(i.bytes.len(), bytes.len(), "{line}");
        assert_eq!(
            i.code,
            f[c_code].parse::<u32>().unwrap(),
            "form ID changed: {line}"
        );
        // XED decodes every witness. A Varcha record that is unavailable for
        // execution must be one of the reviewed availability differences.
        if !i.available {
            match unavailable_category(&i, f[c_form], &bytes) {
                Some(id) => {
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
                None => {
                    let e = unexplained
                        .entry(format!("unavailable {}", f[c_form]))
                        .or_insert((0, String::new()));
                    e.0 += 1;
                    e.1 = format!("{mode} {}", f[c_input]);
                }
            }
        }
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
