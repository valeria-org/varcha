//! Independent Arm encodings and LLVM 21.1 listings for FEAT_LSUI.
use super::{encodings, llvm_features};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use varcha_arm::{lsui, *};
use varcha_core::printing::{Options, Printer};
use varcha_core::{Error, Instruction, Profile, State};

const P: Profile = A64.with_extensions(ext::LSUI);

fn line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn check(word: u32, text: &str, no_aliases: bool) -> (u32, bool, String) {
    let b = word.to_le_bytes();
    let i = decode(P, &b, 0, State::default(), true).unwrap().0;
    let f = lsui::Form::of(&i).unwrap();
    let info = lsui::info(&i).unwrap();
    let mut shown = String::new();
    let options = Options {
        no_aliases,
        ..Options::default()
    };
    render(&i, &mut Printer::new(&mut shown, options, None, None)).unwrap();
    assert_eq!(shown, text, "{word:08x}");
    let made = f.assemble(P, 0, i.operands());
    let mut out = [0; 4];
    if info.constrained {
        assert!(!i.available);
        assert_eq!(made, Err(Error::Operand));
        assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
    } else {
        assert!(i.available);
        let built = made.unwrap();
        assert_eq!(i, Instruction { bytes: &b, ..built });
        assert_eq!(encode(&built, 0x4000, &mut out), Ok(4));
        assert_eq!(out, b);
        assert_eq!(encode(&i, 0, &mut out), Ok(4));
        assert_eq!(out, b);
    }
    // LLVM 21.1 disassembles the STT aliases as LDT forms. Always test
    // LLVM assembly of the preferred Arm spelling separately.
    let mut preferred = String::new();
    format(&i, Default::default(), &mut preferred).unwrap();
    (i.code, info.constrained, preferred)
}

#[test]
#[ignore = "VARCHA_LLVM_AARCH64 with Armv9.6-A LSUI listing"]
fn llvm_arm_files_lsui() {
    let root = std::path::PathBuf::from(std::env::var_os("VARCHA_LLVM_AARCH64").unwrap());
    let file = std::fs::read_to_string(root.join("armv9.6a-lsui.s")).unwrap();
    let mut ids = BTreeSet::new();
    let mut words = BTreeSet::new();
    let mut rows = 0;
    let mut aliases = 0;
    let mut lines = file.lines();
    while let Some(row) = lines.next() {
        let (asm, encoding, expanded) = if let Some((_, tail)) = row.split_once("// CHECK:") {
            let Some((text, bytes)) = tail.split_once("// encoding: [") else {
                continue;
            };
            (text, bytes, true)
        } else if let Some((_, text)) = row.split_once("// CHECK-INST:") {
            let (_, bytes) = lines.next().unwrap().split_once("encoding: [").unwrap();
            (text, bytes, false)
        } else {
            continue;
        };
        let raw: Vec<_> = encoding
            .split_once(']')
            .unwrap()
            .0
            .split(',')
            .map(|s| u8::from_str_radix(s.trim().strip_prefix("0x").unwrap(), 16).unwrap())
            .collect();
        let word = u32::from_le_bytes(raw.try_into().unwrap());
        let text = line(asm);
        let (code, bad, preferred) = check(word, &text, expanded);
        assert!(!bad);
        ids.insert(code);
        words.insert(word);
        aliases += usize::from(text != preferred);
        rows += 1;
    }
    eprintln!(
        "LSUI LLVM listing {rows} rows, {} words, {} IDs, {aliases} alias differences",
        words.len(),
        ids.len()
    );
    // Both listings omit W LDTXR and LDATXR, signed-offset X STTP,
    // and signed-offset Q LDTP. The disassembly matrix covers all four.
    let missing: Vec<_> = lsui::forms()
        .map(lsui::Form::code)
        .filter(|code| !ids.contains(code))
        .collect();
    assert_eq!(
        missing,
        [0x895f_7c00, 0x895f_fc00, 0xe900_0000, 0xed40_0000]
    );
    let expanded = !file.contains("// CHECK-INST:");
    assert_eq!(
        (rows, words.len(), aliases),
        (111, 107, if expanded { 36 } else { 0 })
    );
}

// Vary both encoded data fields, a normal base and SP, and every pair
// displacement. The masks below are independent of the product catalog.
fn samples() -> Vec<u32> {
    let mut words = Vec::new();
    for n in [11, 31] {
        for t in 0..32 {
            let low = n << 5 | t;
            for x in [0, 1 << 30] {
                for order in [0, 1 << 15] {
                    words.push(0x895f_7c00 | x | order | low);
                }
            }
            for s in 0..32 {
                let regs = s << 16 | low;
                for extra in [0, 1 << 15, 1 << 22, 0x0040_8000] {
                    words.push(0x4980_7c00 | extra | regs);
                    words.push(0xc980_7c00 | extra | regs);
                }
                for x in [0, 1 << 30] {
                    for order in [0, 1 << 15] {
                        words.push(0x8900_7c00 | x | order | regs);
                    }
                    for op in [0x0400, 0x1400, 0x3400, 0x8400] {
                        for order in 0..4 {
                            words.push(0x1920_0000 | x | order << 22 | op | regs);
                        }
                    }
                }
                for pair in [0xe800_0000, 0xec00_0000] {
                    for mode in 0..8 {
                        let imm7 = (s + t * 32) & 127;
                        words.push(pair | mode << 22 | imm7 << 15 | s << 10 | low);
                    }
                }
            }
        }
    }
    words
}

fn raw_input(words: &[u32]) -> String {
    let mut input = String::new();
    for w in words {
        let [a, b, c, d] = w.to_le_bytes();
        writeln!(input, "0x{a:02x} 0x{b:02x} 0x{c:02x} 0x{d:02x}").unwrap();
    }
    input
}

#[test]
#[ignore = "Requires llvm-mc for A64 FEAT_LSUI"]
fn llvm_lsui_registers_order_and_offsets() {
    let words = samples();
    assert_eq!(words.len(), 123136);
    let out = llvm_features(raw_input(&words), true, "+lsui");
    assert!(matches!(out.status.code(), Some(0 | 1)));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(!stderr.contains("error:"));
    let mut rejected = BTreeSet::new();
    let mut warnings = BTreeSet::new();
    for row in stderr.lines().filter(|l| l.contains("warning:")) {
        let (n, kind) = row
            .strip_prefix("<stdin>:")
            .unwrap()
            .split_once(":1: warning: ")
            .unwrap();
        let index = n.parse::<usize>().unwrap() - 1;
        assert!(index < words.len());
        match kind {
            "invalid instruction encoding" => assert!(rejected.insert(index)),
            "potentially undefined instruction encoding" => assert!(warnings.insert(index)),
            _ => panic!("{row}"),
        }
    }
    let raw = encodings(&out.stdout);
    let listing = std::str::from_utf8(&out.stdout).unwrap();
    let mut rows = listing
        .lines()
        .filter_map(|s| s.split_once("// encoding: [").map(|(op, _)| line(op)));
    let mut encoded = raw.iter();
    let mut ids = BTreeSet::new();
    let mut source = String::new();
    let mut valid = Vec::new();
    let mut aliases = 0;
    let mut overlaps = 0;
    for (n, &word) in words.iter().enumerate() {
        if rejected.contains(&n) {
            assert_eq!(
                decode(P, &word.to_le_bytes(), 0, State::default(), true),
                Err(Error::Invalid),
                "{word:08x}"
            );
            continue;
        }
        assert_eq!(encoded.next(), Some(&word));
        let asm = rows.next().unwrap();
        let (id, overlap, text) = check(word, &asm, true);
        ids.insert(id);
        if warnings.contains(&n) {
            assert!(overlap, "{word:08x} {text}");
        }
        if overlap {
            overlaps += 1;
        } else {
            aliases += usize::from(asm != text);
            writeln!(source, "{text}").unwrap();
            valid.push(word);
        }
    }
    assert!(rows.next().is_none() && encoded.next().is_none());
    eprintln!(
        "LSUI {} inputs, {} IDs, {} odd CASPT, {} overlaps ({} warned), {} aliases, {} reassemblies",
        words.len(),
        ids.len(),
        rejected.len(),
        overlaps,
        warnings.len(),
        aliases,
        valid.len()
    );
    assert_eq!(ids.len(), 64);
    assert_eq!(rejected.len(), 6144);
    assert_eq!(
        (overlaps, warnings.len(), aliases, valid.len()),
        (1142, 762, 768, 115850)
    );
    let out = llvm_features(source, false, "+lsui");
    assert!(
        out.status.success() && out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr[..out.stderr.len().min(500)])
    );
    let assembled = encodings(&out.stdout);
    assert_eq!(assembled.len(), valid.len());
    for (w, refword) in assembled.into_iter().zip(valid) {
        assert_eq!(w, refword);
    }
}

fn diagnostics(words: &[u32], features: &str, warning: &str) -> Vec<u32> {
    let out = llvm_features(raw_input(words), true, features);
    assert!(matches!(out.status.code(), Some(0 | 1)));
    let errors = String::from_utf8(out.stderr).unwrap();
    assert!(!errors.contains("error:"));
    let mut lines = errors.lines().filter(|l| l.contains("warning:"));
    for n in 1..=words.len() {
        assert_eq!(
            lines.next().unwrap(),
            format!("<stdin>:{n}:1: warning: {warning} instruction encoding")
        );
    }
    assert!(lines.next().is_none());
    encodings(&out.stdout)
}

#[test]
#[ignore = "Requires llvm-mc for A64 FEAT_LSUI"]
fn llvm_lsui_fixed_bits_and_disabled() {
    let mut invalid = Vec::new();
    let mut raw = Vec::new();
    let mut canonical = Vec::new();
    for order in 0..4 {
        for size in [0, 1 << 30] {
            for operation in [2, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15] {
                invalid.push(0x1922_0420u32 | size | order << 22 | operation << 12);
            }
        }
        for base in [0x4982_0020, 0xc982_0020] {
            let fixed = base | (order & 1) << 15 | (order >> 1) << 22;
            for rt2 in 0..31 {
                let word = fixed | rt2 << 10;
                raw.push(word);
                canonical.push(fixed | 0x7c00);
                assert_eq!(
                    decode(P, &word.to_le_bytes(), 0, State::default(), true),
                    Err(Error::Invalid)
                );
            }
        }
    }
    assert_eq!(invalid.len(), 96);
    for w in &invalid {
        assert_eq!(
            decode(P, &w.to_le_bytes(), 0, State::default(), true),
            Err(Error::Invalid)
        );
    }
    assert!(diagnostics(&invalid, "+lsui", "invalid").is_empty());
    assert_eq!(raw.len(), 248);
    for size in [0, 1 << 30] {
        for mode in [0, 1 << 15] {
            for rt2 in 0..32 {
                for rs in 0..32 {
                    if rs == 31 && rt2 == 31 {
                        continue;
                    }
                    let load = 0x8940_0020 | size | mode;
                    raw.push(load | rs << 16 | rt2 << 10);
                    canonical.push(load | 0x001f_7c00);
                }
                if rt2 != 31 {
                    let store = 0x8902_0020 | size | mode;
                    raw.push(store | rt2 << 10);
                    canonical.push(store | 0x7c00);
                }
            }
        }
    }
    assert_eq!(raw.len(), 248 + 4216);
    for w in &raw[248..] {
        let b = w.to_le_bytes();
        let i = decode(P, &b, 0, State::default(), true).unwrap().0;
        assert_eq!(i.modifiers, UNPRIVILEGED | ATOMIC_SBO);
        assert!(!i.available && lsui::info(&i).unwrap().constrained);
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Operand));
    }
    // LLVM warns and canonicalizes both families. Arm marks only the
    // exclusive fields as Should-Be-One, so Varcha rejects malformed CAS.
    let llvm = diagnostics(&raw, "+lsui", "potentially undefined");
    assert_eq!(llvm.len(), raw.len());
    for (w, expected) in llvm.into_iter().zip(canonical) {
        assert_eq!(w, expected);
    }

    let mut words = Vec::new();
    for form in lsui::forms() {
        let mut b = [0; 4];
        encode(&form.example(), 0, &mut b).unwrap();
        let disabled = decode(A64, &b, 0, State::default(), true).unwrap().0;
        assert!(!disabled.available && !lsui::info(&disabled).unwrap().constrained);
        assert_eq!(encode(&disabled, 0, &mut []), Err(Error::Profile));
        words.push(u32::from_le_bytes(b));
    }
    assert_eq!(words.len(), 64);
    assert!(diagnostics(&words, "-lsui", "invalid").is_empty());
}
