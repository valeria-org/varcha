//! LLVM MC examples and an independent field sweep across the three
//! outer-product layouts. Only text is passed to the assembler.
use super::*;
use sme::outer::{Control, Form, Layout};
use std::fmt::Write as _;

const EXTENDED: Profile =
    FULL.with_extensions(ext::SME_MOP4 | ext::SME_TMOP | ext::SME_F8F32 | ext::SME_F8F16);
const FEATURES: &str = "-mattr=+sme2,+sme-i16i64,+sme-f64f64,+sme-f16f16,+sme-b16b16,+sme-f8f16,+sme-f8f32,+sme-mop4,+sme-tmop";

// Arm specifies destructive tile accumulation. Take the actual register
// numbers from the independent spelling, including both ends of a pair.
fn registers(reference: &str, m: sme::Info) {
    let text = reference.to_ascii_lowercase();
    let mut operands = text.split_whitespace();
    let tile = operands.nth(1).unwrap().trim_end_matches(',');
    let (za, size) = tile.strip_prefix("za").unwrap().split_once('.').unwrap();
    let step = match size {
        "h" => 2,
        "s" => 4,
        "d" => 8,
        _ => panic!("{reference}"),
    };
    let mut mask = 0u16;
    for alias in (za.parse::<usize>().unwrap()..16).step_by(step) {
        mask |= 1 << alias;
    }
    let (mut vectors, mut predicates) = (0u32, 0u16);
    for token in operands.flat_map(|word| word.split(|c: char| !c.is_ascii_alphanumeric())) {
        if let Some(z) = token.strip_prefix('z') {
            vectors |= 1 << z.parse::<u8>().unwrap();
        }
        if let Some(p) = token.strip_prefix('p') {
            predicates |= 1 << p.parse::<u8>().unwrap();
        }
    }
    assert_eq!((m.za_read, m.za_written), (mask, mask), "{reference}");
    assert_eq!(
        (m.vector_read, m.vector_written),
        (vectors, 0),
        "{reference}"
    );
    assert_eq!(
        (m.predicate_read, m.predicate_written),
        (predicates, 0),
        "{reference}"
    );
    assert_eq!((m.gpr_read, m.gpr_written), (0, 0));
    assert_eq!((m.state_required, m.state_written), (3, 0));
}

fn verify(w: u32, i: &Instruction<'_>, reference: &str) -> Form {
    let actual = text(i, false);
    assert_eq!(
        compact(&actual),
        compact(reference),
        "{w:08x} {actual} vs {reference}"
    );
    assert!(i.available);
    let form = Form::of(i).unwrap();
    let meta = sme::info(i).unwrap();
    registers(reference, meta);
    assert_eq!(
        (form.feature, form.extensions),
        (meta.feature, meta.extensions)
    );
    assert_ne!(form.extensions, 0);
    // Reconstruct from the architectural fields, not Varcha's operands.
    let n = ((w >> 5) & 31) as u8;
    let m = ((w >> 16) & 31) as u8;
    let (zn, zm, control) = match form.layout {
        Layout::Quarter => (n & 14, 16 + (m & 14), Control::Quarter),
        Layout::Predicated => (
            n,
            m,
            Control::Predicated {
                pn: ((w >> 10) & 7) as u8,
                pm: ((w >> 13) & 7) as u8,
            },
        ),
        Layout::Sparse => (
            n & 30,
            m,
            Control::Sparse {
                zk: (if w & 4096 != 0 { 28 } else { 20 }) + ((w >> 10) & 3) as u8,
                index: ((w >> 4) & 3) as u8,
            },
        ),
    };
    let p = A64
        .with_options(form.feature)
        .with_extensions(form.extensions);
    let built = form
        .assemble(p, 0x1000, (w & 7) as u8, zn, zm, control)
        .unwrap();
    assert_eq!(built.operands(), i.operands());
    assert_eq!(built.effects, i.effects);
    assert_eq!(sme::info(&built), Some(meta));
    for item in [i, &built] {
        let mut out = [0; 4];
        assert_eq!(encode(item, 0x2000, &mut out), Ok(4));
        assert_eq!(out, w.to_le_bytes());
    }
    form
}

#[test]
#[ignore = "VARCHA_LLVM_AARCH64 with the pinned SME2p2 and FP8_SME2 directories"]
fn llvm_arm_files_outer() {
    let root = PathBuf::from(std::env::var_os("VARCHA_LLVM_AARCH64").unwrap());
    let mut files = vec![root.join("FP8_SME2/mopa.s")];
    for entry in std::fs::read_dir(root.join("SME2p2")).unwrap() {
        let file = entry.unwrap();
        let name = file.file_name();
        let file_name = name.to_str().unwrap();
        if (file_name.contains("mop4") || file_name.contains("tmopa"))
            && file_name.ends_with(".s")
            && !file_name.contains("diagnostic")
        {
            files.push(file.path());
        }
    }
    assert_eq!(files.len(), 35);
    let mut counts = [0; 3];
    let mut ids = BTreeSet::new();
    let mut seen = BTreeSet::new();
    for file in files {
        let src = std::fs::read_to_string(file).unwrap();
        let mut inst = None;
        let mut encoding = None;
        for line in src.lines() {
            if let Some(t) = line.strip_prefix("// CHECK-INST:") {
                assert!(inst.replace(t).is_none());
            }
            if let Some(b) = line.strip_prefix("// CHECK-ENCODING:") {
                let b = b.trim().trim_start_matches('[').split_once(']').unwrap().0;
                assert!(encoding.replace(word(b)).is_none());
            }
            let Some(requires) = line.strip_prefix("// CHECK-ERROR:") else {
                continue;
            };
            let mut options = SME2;
            let mut extensions = 0;
            for feature in requires
                .trim()
                .trim_start_matches("instruction requires:")
                .split_whitespace()
            {
                match feature {
                    "sme-mop4" => extensions |= ext::SME_MOP4,
                    "sme-tmop" => extensions |= ext::SME_TMOP,
                    "sme-f8f16" => extensions |= ext::SME_F8F16,
                    "sme-f8f32" => extensions |= ext::SME_F8F32,
                    "sme-i16i64" => options |= SME_I16I64,
                    "sme-f64f64" => options |= SME_F64F64,
                    "sme-f16f16" => options |= SME_F16F16,
                    "sme-b16b16" => options |= SME_B16B16,
                    other => panic!("unknown fixture requirement {other}"),
                }
            }
            let w = encoding.take().unwrap();
            let bytes = w.to_le_bytes();
            let i = decode(EXTENDED, &bytes, 0, State::default(), true)
                .unwrap()
                .0;
            let form = verify(w, &i, inst.take().unwrap());
            assert_eq!(
                (form.feature, form.extensions),
                (options, extensions),
                "{w:08x}"
            );
            ids.insert(i.code);
            seen.insert(w);
            counts[form.layout as usize] += 1;
        }
        assert!(inst.is_none() && encoding.is_none());
    }
    println!(
        "35 files, {counts:?} rows, {} words, {} identities",
        seen.len(),
        ids.len()
    );
    assert_eq!(counts, [4, 408, 39]);
    assert_eq!(seen.len(), 451);
    assert_eq!(ids.len(), 151);
}

// Exhaust every MOP4 register combination and the reserved tile, sign
// and operand-class combinations. Probe each separately reserved bit too.
fn quarter() -> Vec<u32> {
    let mut words = vec![];
    for top in [0x80, 0x81, 0xa0, 0xa1] {
        for high in [0, 0x20, 0xc0, 0xe0] {
            let wide = high >= 0xc0;
            if !wide && top >= 0xa0 {
                continue;
            }
            for low in [0, 8, 16, 24, 0x8000, 0x8008, 0x8010, 0x8018] {
                if wide && low & 8 == 0 {
                    continue;
                }
                for group in [0, 512, 1 << 20, 1 << 20 | 512] {
                    let fixed = top << 24 | high << 16 | low | group;
                    for m in 0..8 {
                        for n in 0..8 {
                            for d in 0..8 {
                                words.push(fixed | m << 17 | n << 6 | d);
                            }
                        }
                    }
                    for reserved in [5, 10, 11, 12, 13, 14, 16] {
                        words.push(fixed | 1 << reserved);
                    }
                }
            }
        }
    }
    words
}

fn sparse() -> Vec<u32> {
    let mut words = vec![];
    for fixed in [0x8040_0000, 0x8060_0000, 0x8140_0000, 0x8160_0000] {
        for class in [0, 8, 0x8000, 0x8008] {
            for tile in 0..8 {
                for control in 0..8 {
                    for index in 0..4 {
                        for zn in [0, 30] {
                            for zm in [0, 31] {
                                words.push(
                                    fixed
                                        | class
                                        | tile
                                        | control << 10
                                        | index << 4
                                        | zn << 5
                                        | zm << 16,
                                );
                            }
                        }
                    }
                }
            }
            for reserved in [13, 14] {
                words.push(fixed | class | 1 << reserved);
            }
        }
    }
    words
}

fn predicated() -> Vec<u32> {
    let mut words = vec![];
    for pred in 0..64 {
        for low in 0..32 {
            for zn in [0, 31] {
                for zm in [0, 31] {
                    words.push(0x80a0_0000 | pred << 10 | low | zn << 5 | zm << 16);
                }
            }
        }
    }
    words
}

#[test]
#[ignore = "Requires LLVM MC 21.1.0"]
fn llvm_sme_outer() {
    for (layout, words) in [
        (Layout::Quarter, quarter()),
        (Layout::Sparse, sparse()),
        (Layout::Predicated, predicated()),
    ] {
        let mut codes = BTreeSet::new();
        let mut valid = 0;
        for chunk in words.chunks(8192) {
            let mut input = String::new();
            for w in chunk {
                let [a, b, c, d] = w.to_le_bytes();
                writeln!(input, "0x{a:02x} 0x{b:02x} 0x{c:02x} 0x{d:02x}").unwrap();
            }
            let out = llvm_with(FEATURES, "-disassemble", input);
            let mut bad = vec![false; chunk.len()];
            for line in String::from_utf8_lossy(&out.stderr)
                .lines()
                .filter(|s| s.contains("warning:") || s.contains("error:"))
            {
                assert!(
                    line.contains("warning: invalid instruction encoding"),
                    "{line}"
                );
                let at = line.split(':').nth(1).unwrap().parse::<usize>().unwrap() - 1;
                assert!(!bad[at]);
                bad[at] = true;
            }
            let output = String::from_utf8(out.stdout).unwrap();
            let mut lines = output
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('.'));
            let mut assembly = String::new();
            let mut accepted = vec![];
            for (&w, reject) in chunk.iter().zip(bad) {
                let bytes = w.to_le_bytes();
                let result = decode(EXTENDED, &bytes, 0, State::default(), true);
                if reject {
                    assert!(result.is_err(), "{w:08x} {result:?}");
                } else {
                    let reference = lines.next().unwrap();
                    let i = result
                        .unwrap_or_else(|e| panic!("{w:08x} {reference} {e:?}"))
                        .0;
                    let form = verify(w, &i, reference);
                    assert_eq!(form.layout, layout);
                    codes.insert(i.code);
                    accepted.push(w);
                    writeln!(assembly, "{}", text(&i, false)).unwrap();
                }
            }
            assert!(lines.next().is_none());
            if !accepted.is_empty() {
                let out = llvm_with(FEATURES, "-show-encoding", assembly);
                assert!(
                    out.stderr.is_empty(),
                    "{}",
                    String::from_utf8_lossy(&out.stderr)
                );
                let output = String::from_utf8(out.stdout).unwrap();
                let encoded = output
                    .lines()
                    .filter_map(|s| s.split_once("encoding: ["))
                    .map(|(_, b)| word(b.split_once(']').unwrap().0));
                assert!(encoded.eq(accepted.iter().copied()));
                valid += accepted.len();
            }
        }
        println!(
            "{layout:?} {} decisions, {valid} valid, {} rejected, {} IDs",
            words.len(),
            words.len() - valid,
            codes.len()
        );
        let expected = match layout {
            Layout::Quarter => (132864, 42496, 136),
            Layout::Sparse => (16416, 5888, 13),
            Layout::Predicated => (8192, 1536, 2),
        };
        assert_eq!((words.len(), valid, codes.len()), expected);
        let forms: BTreeSet<_> = sme::outer::forms()
            .filter(|f| f.layout == layout && f.extensions != 0)
            .map(|f| f.op.code())
            .collect();
        assert_eq!(codes, forms);
    }
}
