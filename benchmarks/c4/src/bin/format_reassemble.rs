//! Reassemble x86 listings produced with individual formatter options.
//!
//! Usage: format_reassemble INPUT_DIR WORK_DIR [--llvm-mc PATH] [--ml64 PATH] [--gnu-as PATH]
//!        [--llvm-bin DIR] [--nasm PATH] [--limit N] [--only SYNTAX] [--xed INPUTS_TSV]
//!
//! Every distinct instruction of the four pinned 64-bit streams is listed
//! once per option set (with `--xed`, also every 64-bit XED witness input
//! that decodes to its full length), assembled by LLVM MC (Intel and AT&T),
//! ML64 (MASM), GNU as (Intel and AT&T, styles `gnu-intel` and `gnu-gas`)
//! and NASM, and compared with its original bytes. The labels of the GNU
//! as object, COFF or ELF, are read with `llvm-nm` from `--llvm-bin` (by
//! default `C:/LLVM21/bin` on Windows and `PATH` elsewhere). NASM writes a
//! flat binary that ends with a table of its line labels. Instructions with
//! a relative operand need a layout and are skipped. An option passes when
//! it reproduces exactly the same instructions as the default listing of
//! the same syntax and introduces no rejection. For NASM the distinct
//! relative instructions are also listed (style `nasm-relative`): instruction
//! k is decoded at `RELATIVE_BASE + 16 * k` and assembled in a 16-byte slot
//! at that address, so branch targets and RIP-relative operands keep their
//! displacements.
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
        ("nasm_show_sign_extended_immediate_size", |f| {
            f.nasm_show_sign_extended_immediate_size = true
        }),
        ("show_useless_prefixes", |f| f.show_useless_prefixes = true),
        ("show_branch_size", |f| f.show_branch_size = true),
        ("branch_leading_zeros", |f| f.branch_leading_zeros = true),
        ("rip_relative_addresses", |f| f.rip_relative_addresses = true),
    ]
}

// These options only change relative operands, which only `nasm-relative` lists.
const RELATIVE_OPTIONS: [&str; 3] = ["show_branch_size", "branch_leading_zeros", "rip_relative_addresses"];
const RELATIVE_BASE: u64 = 0x8000_0000;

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

/// The `.text` contents of a GNU as object: COFF from a MinGW build or
/// ELF64 from a Linux build.
fn text_section(obj: &[u8]) -> Vec<u8> {
    let u16_at = |at: usize| u16::from_le_bytes(obj[at..at + 2].try_into().unwrap()) as usize;
    let u32_at = |at: usize| u32::from_le_bytes(obj[at..at + 4].try_into().unwrap()) as usize;
    let u64_at = |at: usize| u64::from_le_bytes(obj[at..at + 8].try_into().unwrap()) as usize;
    if obj.starts_with(b"\x7fELF") {
        assert_eq!((obj[4], obj[5]), (2, 1), "64-bit little-endian ELF");
        let (table, size, count, names) = (u64_at(0x28), u16_at(0x3a), u16_at(0x3c), u16_at(0x3e));
        let header = |k: usize| table + k * size;
        let strings = u64_at(header(names) + 24);
        let name = |k: usize| {
            let start = strings + u32_at(header(k));
            let end = start + obj[start..].iter().position(|&b| b == 0).unwrap();
            &obj[start..end]
        };
        let k = (0..count).find(|&k| name(k) == b".text").expect("ELF .text section");
        let (offset, length) = (u64_at(header(k) + 24), u64_at(header(k) + 32));
        return obj[offset..offset + length].to_vec();
    }
    // A COFF object without an optional header: the first section
    // header follows the 20-byte file header.
    assert_eq!(&obj[20..25], b".text");
    let size = u32_at(36);
    let offset = u32_at(40);
    obj[offset..offset + size].to_vec()
}

/// Assemble with GNU as. Each line gets a label, so the bytes of every
/// instruction come from the symbol table. Lines that GNU as rejects are
/// dropped and the rest assembled again.
fn gnu(gas: &Path, nm: &Path, dir: &Path, lines: &[String], att: bool, naked: bool) -> Vec<Option<Vec<u8>>> {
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
        let nm = Command::new(nm)
            .current_dir(dir)
            .args(["--defined-only", "gnu.o"])
            .output()
            .expect("llvm-nm");
        let text = text_section(&fs::read(dir.join("gnu.o")).unwrap());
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

/// Assemble with NASM into a flat binary. Each line gets a label and the
/// file ends with a table of their offsets, so the bytes of every
/// instruction come from the output itself. Lines that NASM rejects are
/// dropped and the rest assembled again. NASM reads an unknown name alone
/// on a line as a label and only warns, so that warning is an error here.
fn nasm(nasm: &Path, dir: &Path, lines: &[String]) -> Vec<Option<Vec<u8>>> {
    let mut results = vec![None; lines.len()];
    let mut keep: Vec<usize> = (0..lines.len()).collect();
    for _ in 0..8 {
        // NASM's default is absolute addressing. Relative operands are skipped.
        let mut source = String::from("bits 64\ndefault abs\n");
        for &n in &keep {
            source.push_str(&format!("v{n}:\n{}\n", lines[n]));
        }
        source.push_str("vend:\n");
        for &n in &keep {
            source.push_str(&format!("dd v{n}\n"));
        }
        source.push_str("dd vend\n");
        fs::write(dir.join("nasm.asm"), source).unwrap();
        let _ = fs::remove_file(dir.join("nasm.bin"));
        let run = Command::new(nasm)
            .current_dir(dir)
            .args(["-Werror=label-orphan", "-f", "bin", "-o", "nasm.bin", "nasm.asm"])
            .output()
            .expect("NASM");
        if !run.status.success() {
            let text = String::from_utf8_lossy(&run.stderr).to_string();
            let mut bad = BTreeSet::new();
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("nasm.asm:")
                    && rest.contains(": error:")
                    && let Some(n) = rest.split(':').next().and_then(|n| n.parse::<usize>().ok())
                    && n >= 4
                    && (n - 4) % 2 == 0
                    && (n - 4) / 2 < keep.len()
                {
                    bad.insert((n - 4) / 2);
                }
            }
            if bad.is_empty() {
                panic!("NASM failed: {}", &text[..text.len().min(400)]);
            }
            if std::env::var_os("NASM_ERRORS").is_some() {
                eprintln!("{}", &text[..text.len().min(600)]);
            }
            keep = keep.iter().enumerate().filter(|(k, _)| !bad.contains(k)).map(|(_, &n)| n).collect();
            continue;
        }
        let out = fs::read(dir.join("nasm.bin")).unwrap();
        let table = out.len() - 4 * (keep.len() + 1);
        let at = |k: usize| u32::from_le_bytes(out[table + 4 * k..table + 4 * k + 4].try_into().unwrap()) as usize;
        assert_eq!(at(keep.len()), table, "NASM label table");
        for (k, &n) in keep.iter().enumerate() {
            results[n] = Some(out[at(k)..at(k + 1)].to_vec());
        }
        return results;
    }
    results
}

/// Assemble relative instructions with NASM, line n in the 16-byte slot at
/// `RELATIVE_BASE + 16 * n`. Lines that NASM rejects are dropped and the
/// rest assembled again. The other slots stay at their addresses.
fn nasm_slots(nasm: &Path, dir: &Path, lines: &[String]) -> Vec<Option<Vec<u8>>> {
    let mut results = vec![None; lines.len()];
    let mut keep: Vec<usize> = (0..lines.len()).collect();
    for _ in 0..8 {
        let mut source = format!("bits 64\ndefault abs\norg {RELATIVE_BASE:#x}\n");
        for &n in &keep {
            source.push_str(&format!("times {} - ($ - $$) db 0x90\nv{n}:\n{}\ne{n}:\n", 16 * n, lines[n]));
        }
        for &n in &keep {
            source.push_str(&format!("dd v{n} - $$, e{n} - $$\n"));
        }
        fs::write(dir.join("slots.asm"), source).unwrap();
        let _ = fs::remove_file(dir.join("slots.bin"));
        let run = Command::new(nasm)
            .current_dir(dir)
            .args(["-Werror=label-orphan", "-f", "bin", "-o", "slots.bin", "slots.asm"])
            .output()
            .expect("NASM");
        if !run.status.success() {
            let text = String::from_utf8_lossy(&run.stderr).to_string();
            let mut bad = BTreeSet::new();
            for line in text.lines() {
                // Line 6 + 4k holds the instruction of kept line k. An
                // error on the padding of slot k + 1 (line 8 + 4k) means
                // that the instruction of slot k grew past 16 bytes.
                if let Some(rest) = line.strip_prefix("slots.asm:")
                    && rest.contains(": error:")
                    && let Some(n) = rest.split(':').next().and_then(|n| n.parse::<usize>().ok())
                    && n >= 6
                    && matches!((n - 6) % 4, 0 | 2)
                    && (n - 6) / 4 < keep.len()
                {
                    bad.insert((n - 6) / 4);
                }
            }
            if bad.is_empty() {
                panic!("NASM failed: {}", &text[..text.len().min(400)]);
            }
            if std::env::var_os("NASM_ERRORS").is_some() {
                eprintln!("{}", &text[..text.len().min(600)]);
            }
            keep = keep.iter().enumerate().filter(|(k, _)| !bad.contains(k)).map(|(_, &n)| n).collect();
            continue;
        }
        let out = fs::read(dir.join("slots.bin")).unwrap();
        let table = out.len() - 8 * keep.len();
        let at = |k: usize| u32::from_le_bytes(out[table + 4 * k..table + 4 * k + 4].try_into().unwrap()) as usize;
        for (k, &n) in keep.iter().enumerate() {
            assert_eq!(at(2 * k), 16 * n, "NASM slot address");
            results[n] = Some(out[at(2 * k)..at(2 * k + 1)].to_vec());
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
    let nm = flag("--llvm-bin").map_or_else(
        || PathBuf::from(if cfg!(windows) { "C:/LLVM21/bin/llvm-nm" } else { "llvm-nm" }),
        |dir| dir.join("llvm-nm"),
    );
    let nasm_path = flag("--nasm");
    let limit = flag("--limit").map_or(usize::MAX, |p| p.to_string_lossy().parse().unwrap());
    let only = flag("--only").map(|p| p.to_string_lossy().to_string());
    let names = ["mixed", "backend", "cpp", "holdout"];
    let data: Vec<Vec<u8>> = names.iter().map(|n| fs::read(inputs.join(format!("{n}.bin"))).unwrap()).collect();
    let mut seen = BTreeSet::new();
    let mut items = Vec::new();
    let mut skipped = 0;
    let mut relative_seen = BTreeSet::new();
    let mut relative_raw: Vec<Vec<u8>> = Vec::new();
    for bytes in &data {
        let mut at = 0;
        while at < bytes.len() {
            let (i, _) = x86::decode(x86::DEFAULT, &bytes[at..], 0x1000, State::default(), true).unwrap();
            at += i.bytes.len();
            if relative(&i) {
                skipped += 1;
                if relative_seen.insert(i.bytes.to_vec()) && relative_raw.len() < limit {
                    relative_raw.push(i.bytes.to_vec());
                }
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
                if relative_seen.insert(i.bytes.to_vec()) && relative_raw.len() < limit {
                    relative_raw.push(i.bytes.to_vec());
                }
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
    let mut relative_items = Vec::new();
    if nasm_path.is_some() {
        styles.push(("nasm", Syntax::Nasm, false));
        styles.push(("nasm-relative", Syntax::Nasm, false));
        for (k, raw) in relative_raw.iter().enumerate() {
            let ip = RELATIVE_BASE + 16 * k as u64;
            let (i, _) = x86::decode(x86::DEFAULT, raw, ip, State::default(), true).unwrap();
            assert!(i.bytes.len() == raw.len() && relative(&i));
            relative_items.push(i);
        }
        println!("{} distinct relative instructions for NASM", relative_items.len());
    }
    println!("syntax,option,exact,changed,rejected,new_changed,new_rejected");
    let mut failures = 0;
    for (label, syntax, att) in styles {
        if only.as_deref().is_some_and(|o| o != label) {
            continue;
        }
        let mut base: Option<Vec<Option<Vec<u8>>>> = None;
        let items = if label == "nasm-relative" { &relative_items } else { &items };
        for (name, edit) in options() {
            let att_style = matches!(label, "gas" | "gnu-gas");
            if !att_style && name.starts_with("gas_")
                || label != "masm" && name.starts_with("masm_")
                || !label.starts_with("nasm") && name.starts_with("nasm_")
                || label != "nasm-relative" && RELATIVE_OPTIONS.contains(&name)
            {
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
                gnu(gas.as_deref().unwrap(), &nm, &dir, &lines, att, name == "gas_naked_registers")
            } else if label == "nasm" {
                nasm(nasm_path.as_deref().unwrap(), &dir, &lines)
            } else if label == "nasm-relative" {
                nasm_slots(nasm_path.as_deref().unwrap(), &dir, &lines)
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
                } else if v > 0 && std::env::var_os("ALL_DIFFERENCES").is_some() {
                    // The default listing's own alternative encodings and rejections.
                    eprintln!("{label} {name}: {} -> {:?} `{}`", hex(items[k].bytes), r.as_deref().map(hex), lines[k]);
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
