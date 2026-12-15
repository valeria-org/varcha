//! Output equality check for the x86 formatter.
//!
//! Usage: format_equal INPUT_DIR XED_TSV OUT_DIR [BASELINE_DIR]
//!
//! Decodes every instruction of the four pinned streams (64-bit) and every
//! XED witness input in 16-, 32- and 64-bit mode, then writes one listing
//! file per source and syntax. Each line holds the plain `format` text and
//! four `render` variants: token spans, decimal radix with uppercase names,
//! hexadecimal radix without aliases, and a resolver that names every
//! offered address. With BASELINE_DIR, every file must match the file of
//! the same name there byte for byte. The first differences are printed and
//! the exit status is nonzero on any mismatch.
//!
//! Every record that packs into an `x86::Inst` is also listed from the
//! packed record, with `format_inst`, a reused `InstFormatter`, its
//! `format_bytes` into a wide buffer and into one of the text's length,
//! and two option sets through `format_inst_with`. Each text must equal
//! the general record's text under the same options.
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufWriter, Write};
use std::path::Path;
use varcha::printing::{Options, Part, Printer, Radix, Reference, Role, Symbol};
use varcha::x86::{FormatOptions, Immediates, MemorySize, NumberBase};
use varcha::{Instruction, Profile, State, Syntax, x86};

const IP: u64 = 0x1_4000_1000;
const SYNTAXES: [(Syntax, &str); 6] = [
    (Syntax::Default, "default"),
    (Syntax::Intel, "intel"),
    (Syntax::Masm, "masm"),
    (Syntax::Nasm, "nasm"),
    (Syntax::Gas, "gas"),
    (Syntax::Fast, "fast"),
];

fn role(r: Role) -> char {
    (b'A' + r as u8) as char
}

fn spans(out: &mut String, parts: &[Part]) {
    for p in parts {
        let _ = write!(out, "{}{}.", role(p.role), p.len);
        match p.operand {
            Some(n) => out.push((b'0' + n) as char),
            None => out.push('-'),
        }
    }
}

// Names live in a fixed arena so the resolver can hand out borrowed text.
fn name_of(r: Reference) -> String {
    let kind = match r.kind {
        varcha::printing::ReferenceKind::Target => 't',
        varcha::printing::ReferenceKind::Memory => 'm',
        varcha::printing::ReferenceKind::Switch => 's',
    };
    format!("{kind}{}_{:x}", r.operand, r.address)
}

fn render(i: &Instruction<'_>, options: Options, observe: bool, resolve: bool) -> String {
    let mut text = String::new();
    let mut parts = Vec::new();
    let mut names: Vec<(String, i64)> = Vec::new();
    // First pass: collect references so the second pass can borrow names.
    if resolve {
        let mut seen = Vec::new();
        let mut probe = |r: Reference| -> Option<Symbol<'static>> {
            seen.push(r);
            None
        };
        let mut sink = String::new();
        let _ = x86::render(i, &mut Printer::new(&mut sink, options, Some(&mut probe), None));
        for r in seen {
            names.push((name_of(r), (r.address % 3) as i64 - 1));
        }
    }
    let mut next = 0;
    let mut lookup = |r: Reference| -> Option<Symbol<'_>> {
        let (name, addend) = names.get(next)?;
        next += 1;
        // Every third reference stays numeric.
        if r.address % 7 == 3 {
            return None;
        }
        Some(Symbol { name, addend: *addend })
    };
    let mut observer = |p: Part| parts.push(p);
    let result = x86::render(
        i,
        &mut Printer::new(
            &mut text,
            options,
            if resolve { Some(&mut lookup) } else { None },
            if observe { Some(&mut observer) } else { None },
        ),
    );
    if result.is_err() {
        text.push_str("<error>");
    }
    if observe {
        text.push('|');
        spans(&mut text, &parts);
    }
    text
}

fn line(out: &mut String, i: &Instruction<'_>, syntax: Syntax) {
    let mut plain = String::new();
    if x86::format(i, syntax, &mut plain).is_err() {
        plain.push_str("<error>");
    }
    out.push_str(&plain);
    let base = Options { syntax, ..Options::default() };
    out.push('\t');
    out.push_str(&render(i, base, true, false));
    out.push('\t');
    out.push_str(&render(
        i,
        Options {
            radix: Radix::Decimal,
            uppercase_mnemonics: true,
            uppercase_registers: true,
            ..base
        },
        false,
        false,
    ));
    out.push('\t');
    out.push_str(&render(
        i,
        Options { radix: Radix::Hex, no_aliases: true, ..base },
        true,
        false,
    ));
    out.push('\t');
    out.push_str(&render(i, base, true, true));
    out.push('\n');
}

struct Source<'a> {
    name: String,
    items: Vec<(String, Result<Instruction<'a>, varcha::Error>)>,
}

fn stream<'a>(name: &str, bytes: &'a [u8]) -> Source<'a> {
    let mut items = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let r = x86::decode(x86::DEFAULT, &bytes[at..], IP + at as u64, State::default(), true);
        let n = r.as_ref().map_or(1, |(i, _)| i.bytes.len());
        items.push((format!("{at:x}"), r.map(|(i, _)| i)));
        at += n;
    }
    Source { name: name.into(), items }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|k| u8::from_str_radix(&s[2 * k..2 * k + 2], 16).unwrap()).collect()
}

/// Option sets that exercise the byte-dependent and optional rules.
fn variants(syntax: Syntax) -> [FormatOptions<'static>; 2] {
    let base = FormatOptions::new(syntax);
    [
        FormatOptions {
            leading_zeros: true,
            displacement_leading_zeros: true,
            branch_leading_zeros: true,
            show_branch_size: true,
            immediates: Immediates::Signed,
            show_useless_prefixes: true,
            nasm_show_sign_extended_immediate_size: true,
            gas_show_mnemonic_size_suffix: true,
            ..base.uppercase_all()
        },
        FormatOptions {
            number_base: NumberBase::Decimal,
            memory_size: MemorySize::Minimal,
            use_pseudo_ops: true,
            space_after_memory_bracket: true,
            space_between_memory_mul_operators: true,
            always_show_segment_register: true,
            rip_relative_addresses: !base.rip_relative_addresses,
            first_operand_char_index: 9,
            ..base
        },
    ]
}

/// Packed-record listings that differ from the general record's.
fn check_packed(src: &Source<'_>, packed: &mut usize) -> usize {
    let mut bad = 0;
    for (syntax, label) in SYNTAXES {
        let mut cached = x86::InstFormatter::with_syntax(syntax);
        let options = variants(syntax);
        for (id, item) in &src.items {
            let Ok(i) = item else { continue };
            let Ok(p) = x86::Inst::from_instruction(i) else { continue };
            if syntax == Syntax::Default {
                *packed += 1;
            }
            let mut want = String::new();
            let _ = x86::format(i, syntax, &mut want);
            let mut texts = [String::new(), String::new()];
            let _ = x86::format_inst(&p, i.bytes, syntax, &mut texts[0]);
            let _ = cached.format(&p, i.bytes, &mut texts[1]);
            // The byte destination, with room for a line and with exactly
            // the text's length.
            let mut buf = [0u8; 256];
            let mut bytes = |room: usize| match cached.format_bytes(&p, i.bytes, &mut buf[..room]) {
                Ok(n) => String::from_utf8_lossy(&buf[..n]).into_owned(),
                Err(e) => format!("{e:?}"),
            };
            let (wide, exact) = (bytes(256), bytes(want.len().min(256)));
            let mut pairs = vec![
                (want.clone(), texts[0].clone()),
                (want.clone(), texts[1].clone()),
                (want.clone(), wide),
                (want, exact),
            ];
            for f in &options {
                let (mut a, mut b) = (String::new(), String::new());
                let _ = x86::format_with(i, f, &mut a);
                let _ = x86::format_inst_with(&p, i.bytes, f, &mut b);
                pairs.push((a, b));
            }
            for (n, (a, b)) in pairs.iter().enumerate() {
                if a != b {
                    if bad < 8 {
                        println!("{}.{label} {id} packed check {n}\n  - {a}\n  + {b}", src.name);
                    }
                    bad += 1;
                }
            }
        }
    }
    bad
}

fn write_source(dir: &Path, src: &Source<'_>) -> std::io::Result<()> {
    for (syntax, label) in SYNTAXES {
        let path = dir.join(format!("{}.{label}.txt", src.name));
        let mut f = BufWriter::new(fs::File::create(path)?);
        let mut text = String::with_capacity(512);
        for (id, item) in &src.items {
            text.clear();
            text.push_str(id);
            text.push('\t');
            match item {
                Ok(i) => line(&mut text, i, syntax),
                Err(e) => {
                    let _ = writeln!(text, "decode error {e:?}");
                }
            }
            f.write_all(text.as_bytes())?;
        }
        f.flush()?;
    }
    Ok(())
}

fn compare(base: &Path, new: &Path) -> usize {
    let mut names: Vec<_> = fs::read_dir(base)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".txt"))
        .collect();
    names.sort();
    let mut total = 0;
    for name in names {
        let a = std::io::BufReader::new(fs::File::open(base.join(&name)).unwrap());
        let Ok(b) = fs::File::open(new.join(&name)) else {
            println!("{name}: missing");
            total += 1;
            continue;
        };
        let b = std::io::BufReader::new(b);
        let mut lines_b = b.lines();
        let mut bad = 0;
        let mut count = 0;
        for la in a.lines() {
            let la = la.unwrap();
            count += 1;
            let lb = lines_b.next().map(Result::unwrap).unwrap_or_default();
            if la != lb {
                if bad < 8 {
                    println!("{name}:{count}\n  - {la}\n  + {lb}");
                }
                bad += 1;
            }
        }
        if lines_b.next().is_some() {
            println!("{name}: extra lines");
            bad += 1;
        }
        if bad > 0 {
            println!("{name}: {bad} of {count} lines differ");
        }
        total += bad;
    }
    total
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let inputs = Path::new(&args[1]);
    let xed = Path::new(&args[2]);
    let out = Path::new(&args[3]);
    fs::create_dir_all(out).unwrap();
    let names = ["mixed", "backend", "cpp", "holdout"];
    let data: Vec<_> =
        names.iter().map(|n| fs::read(inputs.join(format!("{n}.bin"))).unwrap()).collect();
    let mut count = 0;
    let mut packed = 0;
    let mut packed_bad = 0;
    for (n, bytes) in names.iter().zip(&data) {
        let src = stream(n, bytes);
        count += src.items.len();
        write_source(out, &src).unwrap();
        packed_bad += check_packed(&src, &mut packed);
    }
    let rows: Vec<Vec<u8>> = fs::read_to_string(xed)
        .unwrap()
        .lines()
        .skip(1)
        .filter_map(|l| l.split('\t').next().map(hex))
        .collect();
    for mode in [16u32, 32, 64] {
        let profile = Profile { mode, ..x86::DEFAULT };
        let items = rows
            .iter()
            .map(|raw| {
                let id = raw.iter().map(|b| format!("{b:02x}")).collect::<String>();
                (id, x86::decode(profile, raw, 0x1000, State::default(), true).map(|(i, _)| i))
            })
            .collect::<Vec<_>>();
        count += items.len();
        let src = Source { name: format!("xed{mode}"), items };
        write_source(out, &src).unwrap();
        packed_bad += check_packed(&src, &mut packed);
    }
    println!("{count} decodes written to {}", out.display());
    println!("{packed} packed records listed, {packed_bad} packed listings differ");
    let mut failed = packed_bad > 0;
    if let Some(base) = args.get(4) {
        let bad = compare(Path::new(base), out);
        if bad > 0 {
            println!("{bad} lines differ");
            failed = true;
        } else {
            println!("all listings match {base}");
        }
    }
    if failed {
        std::process::exit(1);
    }
}
