//! Reassemble x86 listings produced with individual formatter options.
//!
//! Usage: format_reassemble INPUT_DIR WORK_DIR [--llvm-mc PATH] [--ml64 PATH] [--gnu-as PATH]
//!        [--llvm-bin DIR] [--limit N] [--only SYNTAX] [--xed INPUTS_TSV]
//!
//! Every distinct instruction of the four pinned 64-bit streams is listed
//! once per option set (with `--xed`, also every 64-bit XED witness input
//! that decodes to its full length), assembled by LLVM MC (Intel and AT&T),
//! ML64 (MASM) and GNU as (Intel and AT&T, styles `gnu-intel` and
//! `gnu-gas`), and compared with its original bytes. The labels of the GNU
//! as object are read with `llvm-nm` from `--llvm-bin`. Instructions with a
//! relative operand need a layout and are skipped. An option passes when it
//! reproduces exactly the same instructions as the default listing of the
//! same syntax and introduces no rejection.
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use varcha::{Instruction, Operand, State, Syntax, x86};
use x86::{
    ConditionA, ConditionAe, ConditionB, ConditionBe, ConditionE, ConditionG, ConditionGe,
    ConditionL, ConditionLe, ConditionNe, ConditionNp, ConditionP, FormatOptions, Immediates,
    MemorySize, NumberBase,
};

type Edit = fn(&mut FormatOptions<'static>);

fn options() -> Vec<(&'static str, Edit)> {
    vec![
        ("default", |_| {}),
        ("uppercase_all", |f| *f = f.uppercase_all()),
        ("uppercase mnemonics registers keywords", |f| {
            f.uppercase_mnemonics = true;
            f.uppercase_registers = true;
            f.uppercase_keywords = true;
        }),
        ("uppercase_hex", |f| f.uppercase_hex = true),
        ("number_base=decimal", |f| f.number_base = NumberBase::Decimal),
        ("number_base=octal", |f| f.number_base = NumberBase::Octal),
        ("number_base=binary", |f| f.number_base = NumberBase::Binary),
        ("small_hex_numbers_in_decimal=false", |f| f.small_hex_numbers_in_decimal = false),
        ("hex suffix h", |f| {
            f.hex.prefix = "";
            f.hex.suffix = "h";
            f.add_leading_zero_to_hex_numbers = true;
        }),
        ("leading_zeros", |f| {
            f.leading_zeros = true;
            f.displacement_leading_zeros = true;
        }),
        ("space_after_operand_separator=false", |f| f.space_after_operand_separator = false),
        ("space_between_memory_add_operators=false", |f| {
            f.space_between_memory_add_operators = false
        }),
        ("space_between_memory_mul_operators", |f| f.space_between_memory_mul_operators = true),
        ("space_after_memory_bracket", |f| f.space_after_memory_bracket = true),
        ("scale_before_index", |f| f.scale_before_index = true),
        ("always_show_scale", |f| f.always_show_scale = true),
        ("always_show_scale=false", |f| f.always_show_scale = false),
        ("show_zero_displacements", |f| f.show_zero_displacements = true),
        ("memory_size=default", |f| f.memory_size = MemorySize::Default),
        ("signed_memory_displacements=false", |f| f.signed_memory_displacements = false),
        ("immediates=signed", |f| f.immediates = Immediates::Signed),
        ("immediates=unsigned", |f| f.immediates = Immediates::Unsigned),
        ("always_show_segment_register", |f| f.always_show_segment_register = true),
        ("first_operand_char_index=10", |f| f.first_operand_char_index = 10),
        ("first_operand_char_index=10 tab_size=4", |f| {
            f.first_operand_char_index = 10;
            f.tab_size = 4;
        }),
        ("use_pseudo_ops", |f| f.use_pseudo_ops = true),
        ("prefer_st0", |f| f.prefer_st0 = true),
        ("conditions=alternate", |f| {
            f.conditions.b = ConditionB::Nae;
            f.conditions.ae = ConditionAe::Nb;
            f.conditions.e = ConditionE::Z;
            f.conditions.ne = ConditionNe::Nz;
            f.conditions.be = ConditionBe::Na;
            f.conditions.a = ConditionA::Nbe;
            f.conditions.p = ConditionP::Pe;
            f.conditions.np = ConditionNp::Po;
            f.conditions.l = ConditionL::Nge;
            f.conditions.ge = ConditionGe::Nl;
            f.conditions.le = ConditionLe::Ng;
            f.conditions.g = ConditionG::Nle;
        }),
        ("gas_naked_registers", |f| f.gas_naked_registers = true),
        ("gas_show_mnemonic_size_suffix", |f| f.gas_show_mnemonic_size_suffix = true),
        ("gas_space_after_memory_operand_comma", |f| {
            f.gas_space_after_memory_operand_comma = true
        }),
        ("masm_displ_in_brackets=false", |f| f.masm_displ_in_brackets = false),
        ("show_useless_prefixes", |f| f.show_useless_prefixes = true),
    ]
}

// Relative operands depend on the final placement.
fn relative(i: &Instruction<'_>) -> bool {
    i.operands().iter().any(|o| {
        matches!(o, Operand::Target(_)) || matches!(o, Operand::Mem(m) if m.target.is_some())
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn llvm(mc: &Path, dir: &Path, lines: &[String], att: bool) -> Vec<Option<Vec<u8>>> {
    let mut source = String::new();
    for (n, line) in lines.iter().enumerate() {
        source.push_str(&format!("L{n}:\n{line}\n"));
    }
    let file = dir.join("listing.s");
    fs::write(&file, source).unwrap();
    let run = Command::new(mc)
        .args([
            "--triple=x86_64",
            if att { "-x86-asm-syntax=att" } else { "-x86-asm-syntax=intel" },
            "--show-encoding",
        ])
        .arg(&file)
        .output()
        .expect("llvm-mc");
    let mut results = vec![None; lines.len()];
    let mut current = None;
    for line in String::from_utf8_lossy(&run.stdout).lines() {
        let line = line.trim();
        if let Some(label) = line.strip_prefix('L').and_then(|l| l.strip_suffix(':')) {
            current = label.parse::<usize>().ok();
        }
        if let (Some(n), Some(enc)) = (current, line.split("# encoding: [").nth(1)) {
            let bytes: Vec<u8> = enc
                .trim_end_matches(']')
                .split(',')
                .filter_map(|x| u8::from_str_radix(x.trim().trim_start_matches("0x"), 16).ok())
                .collect();
            results[n].get_or_insert_with(Vec::new).extend(bytes);
        }
    }
    results
}

fn ml64(ml: &Path, dir: &Path, lines: &[String]) -> Vec<Option<Vec<u8>>> {
    let mut results = vec![None; lines.len()];
    let mut keep: Vec<usize> = (0..lines.len()).collect();
    for _ in 0..4 {
        let source: String = std::iter::once(".code".to_string())
            .chain(keep.iter().map(|&n| lines[n].clone()))
            .chain(std::iter::once("END".to_string()))
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(dir.join("listing.asm"), source + "\n").unwrap();
        let run = Command::new(ml)
            .current_dir(dir)
            .args(["/nologo", "/c", "/Folisting.obj", "/Fllisting.lst", "listing.asm"])
            .output()
            .expect("ml64");
        if !run.status.success() {
            let text = String::from_utf8_lossy(&run.stdout).to_string();
            let mut bad = BTreeSet::new();
            for part in text.split("listing.asm(").skip(1) {
                if let Some(n) = part.split(')').next().and_then(|n| n.parse::<usize>().ok())
                    && n >= 2
                    && n - 2 < keep.len()
                {
                    bad.insert(n - 2);
                }
            }
            if bad.is_empty() {
                panic!("ML64 failed: {}", &text[..text.len().min(400)]);
            }
            if std::env::var_os("ML64_ERRORS").is_some() {
                eprintln!("{}", &text[..text.len().min(600)]);
            }
            keep = keep.iter().enumerate().filter(|(k, _)| !bad.contains(k)).map(|(_, &n)| n).collect();
            continue;
        }
        let obj = fs::read(dir.join("listing.obj")).unwrap();
        let size = u32::from_le_bytes(obj[36..40].try_into().unwrap()) as usize;
        let offset = u32::from_le_bytes(obj[40..44].try_into().unwrap()) as usize;
        assert_eq!(&obj[20..25], b".text");
        let section = &obj[offset..offset + size];
        let listing = fs::read_to_string(dir.join("listing.lst")).unwrap_or_default();
        let mut starts = Vec::new();
        for line in listing.lines() {
            let b = line.as_bytes();
            if b.len() > 13
                && b[0] == b' '
                && b[1..9].iter().all(u8::is_ascii_hexdigit)
                && &b[9..11] == b"  "
                && b[11].is_ascii_hexdigit()
                && b[12].is_ascii_hexdigit()
                && matches!(b[13], b' ' | b'\t' | b'|' | b'/' | b':')
            {
                starts.push(usize::from_str_radix(&line[1..9], 16).unwrap());
            }
        }
        if starts.len() != keep.len() {
            panic!("unexpected ML64 listing: {} starts for {} lines", starts.len(), keep.len());
        }
        let ends: Vec<usize> = starts.iter().skip(1).copied().chain(std::iter::once(size)).collect();
        for ((&n, &a), &b) in keep.iter().zip(&starts).zip(&ends) {
            results[n] = Some(section[a..b].to_vec());
        }
        return results;
    }
    results
}

/// Assemble with GNU as. Each line gets a label, so the bytes of every
/// instruction come from the symbol table. Lines that GNU as rejects are
/// dropped and the rest assembled again.
fn gnu(gas: &Path, tools: &Path, dir: &Path, lines: &[String], att: bool, naked: bool) -> Vec<Option<Vec<u8>>> {
    let mut results = vec![None; lines.len()];
    let mut keep: Vec<usize> = (0..lines.len()).collect();
    let header = if !att {
        ".intel_syntax noprefix"
    } else if naked {
        ".att_syntax noprefix"
    } else {
        ".att_syntax prefix"
    };
    for _ in 0..6 {
        let mut source = format!("{header}\n.text\n");
        for &n in &keep {
            source.push_str(&format!("v{n}:\n{}\n", lines[n]));
        }
        source.push_str("vend:\n");
        fs::write(dir.join("gnu.s"), source).unwrap();
        let _ = fs::remove_file(dir.join("gnu.o"));
        let run = Command::new(gas)
            .current_dir(dir)
            .args(["--64", "-o", "gnu.o", "gnu.s"])
            .output()
            .expect("GNU as");
        if !run.status.success() {
            let text = String::from_utf8_lossy(&run.stderr).to_string();
            let mut bad = BTreeSet::new();
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("gnu.s:")
                    && rest.contains("Error")
                    && let Some(n) = rest.split(':').next().and_then(|n| n.parse::<usize>().ok())
                    && n >= 4
                    && (n - 4) % 2 == 0
                    && (n - 4) / 2 < keep.len()
                {
                    bad.insert((n - 4) / 2);
                }
            }
            if bad.is_empty() {
                panic!("GNU as failed: {}", &text[..text.len().min(400)]);
            }
            if std::env::var_os("GNU_ERRORS").is_some() {
                eprintln!("{}", &text[..text.len().min(600)]);
            }
            keep = keep.iter().enumerate().filter(|(k, _)| !bad.contains(k)).map(|(_, &n)| n).collect();
            continue;
        }
        let nm = Command::new(tools.join("llvm-nm"))
            .current_dir(dir)
            .args(["--defined-only", "gnu.o"])
            .output()
            .expect("llvm-nm");
        // A COFF object without an optional header: the first section
        // header follows the 20-byte file header.
        let obj = fs::read(dir.join("gnu.o")).unwrap();
        assert_eq!(&obj[20..25], b".text");
        let size = u32::from_le_bytes(obj[36..40].try_into().unwrap()) as usize;
        let offset = u32::from_le_bytes(obj[40..44].try_into().unwrap()) as usize;
        let text = obj[offset..offset + size].to_vec();
        let mut at = std::collections::BTreeMap::new();
        for line in String::from_utf8_lossy(&nm.stdout).lines() {
            let mut parts = line.split_whitespace();
            let (Some(addr), Some(_), Some(name)) = (parts.next(), parts.next(), parts.next()) else {
                continue;
            };
            let Ok(addr) = usize::from_str_radix(addr, 16) else { continue };
            if name == "vend" {
                at.insert(usize::MAX, addr);
            } else if let Some(n) = name.strip_prefix('v').and_then(|n| n.parse::<usize>().ok()) {
                at.insert(n, addr);
            }
        }
        let end = at[&usize::MAX];
        for (k, &n) in keep.iter().enumerate() {
            let a = at[&n];
            let b = keep.get(k + 1).map_or(end, |m| at[m]);
            results[n] = Some(text[a..b].to_vec());
        }
        return results;
    }
    results
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let inputs = Path::new(&args[1]);
    let dir = PathBuf::from(&args[2]);
    fs::create_dir_all(&dir).unwrap();
    let flag = |name: &str| args.iter().position(|a| a == name).map(|k| PathBuf::from(&args[k + 1]));
    let mc = flag("--llvm-mc").unwrap_or_else(|| PathBuf::from("llvm-mc"));
    let ml = flag("--ml64");
    let gas = flag("--gnu-as");
    let tools = flag("--llvm-bin").unwrap_or_else(|| PathBuf::from("C:/LLVM21/bin"));
    let limit = flag("--limit").map_or(usize::MAX, |p| p.to_string_lossy().parse().unwrap());
    let only = flag("--only").map(|p| p.to_string_lossy().to_string());
    let names = ["mixed", "backend", "cpp", "holdout"];
    let data: Vec<Vec<u8>> = names.iter().map(|n| fs::read(inputs.join(format!("{n}.bin"))).unwrap()).collect();
    let mut seen = BTreeSet::new();
    let mut items = Vec::new();
    let mut skipped = 0;
    for bytes in &data {
        let mut at = 0;
        while at < bytes.len() {
            let (i, _) = x86::decode(x86::DEFAULT, &bytes[at..], 0x1000, State::default(), true).unwrap();
            at += i.bytes.len();
            if relative(&i) {
                skipped += 1;
            } else if seen.insert(i.bytes.to_vec()) && items.len() < limit {
                items.push(i);
            }
        }
    }
    let xed_rows: Vec<Vec<u8>> = flag("--xed").map_or_else(Vec::new, |path| {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .skip(1)
            .filter_map(|l| l.split('\t').next())
            .map(|h| (0..h.len() / 2).map(|k| u8::from_str_radix(&h[2 * k..2 * k + 2], 16).unwrap()).collect())
            .collect()
    });
    for raw in &xed_rows {
        if let Ok((i, _)) = x86::decode(x86::DEFAULT, raw, 0x1000, State::default(), true)
            && i.bytes.len() == raw.len()
            && i.available
        {
            if relative(&i) {
                skipped += 1;
            } else if seen.insert(i.bytes.to_vec()) && items.len() < limit {
                items.push(i);
            }
        }
    }
    println!("{} distinct instructions, {skipped} relative instructions skipped", items.len());
    let mut styles = vec![("intel", Syntax::Intel, false), ("gas", Syntax::Gas, true)];
    if ml.is_some() {
        styles.push(("masm", Syntax::Masm, false));
    }
    if gas.is_some() {
        styles.push(("gnu-intel", Syntax::Intel, false));
        styles.push(("gnu-gas", Syntax::Gas, true));
    }
    println!("syntax,option,exact,changed,rejected,new_changed,new_rejected");
    let mut failures = 0;
    for (label, syntax, att) in styles {
        if only.as_deref().is_some_and(|o| o != label) {
            continue;
        }
        let mut base: Option<Vec<Option<Vec<u8>>>> = None;
        for (name, edit) in options() {
            let att_style = matches!(label, "gas" | "gnu-gas");
            if !att_style && name.starts_with("gas_") || label != "masm" && name.starts_with("masm_") {
                continue;
            }
            let mut f = FormatOptions::new(syntax);
            edit(&mut f);
            let lines: Vec<String> = items
                .iter()
                .map(|i| {
                    let mut s = String::new();
                    x86::format_with(i, &f, &mut s).unwrap();
                    s
                })
                .collect();
            if std::env::var_os("DUMP_LISTINGS").is_some() {
                let file = format!("{label}-{}.txt", name.replace([' ', '='], "_"));
                fs::write(dir.join(file), lines.join("\n")).unwrap();
            }
            let out = if label == "masm" {
                ml64(ml.as_deref().unwrap(), &dir, &lines)
            } else if label.starts_with("gnu") {
                gnu(gas.as_deref().unwrap(), &tools, &dir, &lines, att, name == "gas_naked_registers")
            } else {
                llvm(&mc, &dir, &lines, att)
            };
            let verdict = |k: usize, r: &Option<Vec<u8>>| match r {
                Some(b) if b.as_slice() == items[k].bytes => 0,
                Some(_) => 1,
                None => 2,
            };
            let mut counts = [0usize; 3];
            let (mut new_changed, mut new_rejected) = (0, 0);
            for (k, r) in out.iter().enumerate() {
                let v = verdict(k, r);
                counts[v] += 1;
                if let Some(b) = &base {
                    let was = verdict(k, &b[k]);
                    if v > was {
                        if v == 1 {
                            new_changed += 1;
                        } else {
                            new_rejected += 1;
                        }
                        if new_changed + new_rejected <= 3 || std::env::var_os("ALL_DIFFERENCES").is_some() {
                            eprintln!("{label} {name}: {} -> {:?} `{}`", hex(items[k].bytes), r.as_deref().map(hex), lines[k]);
                        }
                    }
                }
            }
            println!(
                "{label},{name},{},{},{},{new_changed},{new_rejected}",
                counts[0], counts[1], counts[2]
            );
            if new_changed + new_rejected > 0 {
                failures += 1;
            }
            if base.is_none() {
                base = Some(out);
            }
        }
    }
    println!("{failures} option listings differ from the default reassembly");
}
