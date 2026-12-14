//! Independent LLVM MC comparison for permutation selector boundaries,
//! register classes, reserved fields and feature alternatives.
use super::*;
use sve::perm::Perm;

fn samples() -> Vec<u32> {
    let mut out = BTreeSet::new();
    for size in 0..4 {
        for regs in [0x00, 0x41, 0x1ef, 0x3ff] {
            let lo = size << 22 | regs;
            for shift in 0..4 {
                out.insert(0x043f_a000 | shift << 10 | lo);
            }
            for base in [
                0x0520_2800,
                0x0520_2c00,
                0x0520_3000,
                0x0520_3400,
                0x4400_e000,
                0x4400_e400,
                0x4400_e800,
                0x4400_ec00,
                0x4400_f800,
            ] {
                out.insert(base | 31 << 16 | lo);
            }
            for k in 0..32 {
                out.insert(0x0520_2000 | k << 16 | lo);
                if size == 0 || size == 1 && k < 16 {
                    out.insert(0x0520_2400 | k << 16 | lo);
                }
            }
            for k in 8..16 {
                out.insert(0x0520_3800 | k << 16 | lo);
            }
            for pg in [0, 3, 7] {
                for base in [0x052c_8000, 0x052d_8000] {
                    out.insert(base | pg << 10 | lo);
                }
            }
            for imm in [
                0, 1, 7, 8, 19, 21, 24, 31, 32, 48, 63, 64, 126, 127, 128, 255, 4096,
            ] {
                out.insert(0x0500_0000 | imm << 5 | lo & !0x3e0);
                if size < 2 && imm < 256 {
                    out.insert(0x0520_0000 | (imm >> 3) << 16 | (imm & 7) << 10 | lo);
                }
            }
            if size == 2 {
                for k in [0, 1, 2, 3, 6, 7] {
                    out.insert(0x053f_0000 | k << 10 | lo);
                }
            }
        }
    }
    out.into_iter().collect()
}

fn run(profile: Profile, attrs: &str, words: &[u32]) -> (usize, usize) {
    let mut binary = String::new();
    for w in words {
        writeln!(
            binary,
            "{}",
            w.to_le_bytes().map(|b| format!("0x{b:02x}")).join(" ")
        )
        .unwrap();
    }
    let out = llvm(binary, "-disassemble", attrs);
    let invalid = rejected_lines(&out, words.len());
    let listing = String::from_utf8(out.stdout).unwrap();
    let mut lines = listing
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('.'));
    let mut expected = vec![];
    let mut assembly = String::new();
    let mut ids = BTreeSet::new();
    let mut matched = 0;
    let mut errors = 0;
    for (&word, rejected) in words.iter().zip(invalid) {
        let bytes = word.to_le_bytes();
        let candidate = decode(profile, &bytes, 0, State::default(), true);
        let reference = (!rejected).then(|| lines.next().unwrap());
        if candidate.as_ref().is_ok_and(|(i, _)| i.available) == rejected {
            if errors < 8 {
                println!(
                    "{attrs} {word:08x} LLVM {reference:?}, Varcha {:?}",
                    candidate.as_ref().map(|(i, _)| (i.mnemonic, i.available))
                );
            }
            errors += 1;
            continue;
        }
        let Some(line) = reference else {
            if let Ok((i, _)) = candidate {
                assert!(Perm::of(&i).is_some());
                assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
            }
            continue;
        };
        matched += 1;
        let i = candidate.unwrap().0;
        let op = Perm::of(&i).unwrap();
        ids.insert(op.code());
        let spelled = text(&i, false);
        // LLVM sometimes chooses signed decimal for MOV. Compare its
        // mnemonic, register arrangement and numeric lane value separately.
        if i.mnemonic == "dupm" && line.starts_with("mov") {
            let (left, number) = line.split_once('#').unwrap();
            let numeric = number.split_whitespace().next().unwrap();
            let value = if let Some(h) = numeric.strip_prefix("0x") {
                u64::from_str_radix(h, 16).unwrap()
            } else {
                numeric.parse::<i64>().unwrap() as u64
            };
            let mask = u64::MAX >> (64 - op.element_bits());
            assert_eq!(compact(left), compact(spelled.split_once('#').unwrap().0));
            assert_eq!(i.operands[1], varcha_core::Operand::Imm(value & mask));
        } else {
            assert_eq!(compact(line), compact(&spelled), "{attrs} {word:08x}");
        }
        let mut raw = [0; 4];
        encode(&i, 0x4000, &mut raw).unwrap();
        assert_eq!(raw, bytes);
        let fresh = op.assemble(profile, 0, i.operands()).unwrap();
        encode(&fresh, 0, &mut raw).unwrap();
        let canonical = u32::from_le_bytes(raw);
        writeln!(assembly, "{spelled}").unwrap();
        expected.push(canonical);
        let base = text(&i, true);
        if base != spelled {
            writeln!(assembly, "{base}").unwrap();
            expected.push(canonical);
        }
    }
    assert!(lines.next().is_none());
    assert_eq!(errors, 0, "{attrs}");
    if attrs == "-mattr=+sve2p1,+f64mm" {
        let expected_ids = sve::perm::forms().map(Perm::code).collect::<BTreeSet<_>>();
        assert_eq!(ids, expected_ids);
    } else if words.len() == 32768 {
        assert_eq!(ids.len(), 16);
    }
    if !expected.is_empty() {
        let assembled = llvm(assembly, "-show-encoding", attrs);
        assert!(
            assembled.status.success() && assembled.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&assembled.stderr[..assembled.stderr.len().min(500)])
        );
        let out = String::from_utf8(assembled.stdout).unwrap();
        let mut actual = encodings(&out);
        for &word in &expected {
            assert_eq!(actual.next(), Some(word), "{word:08x}");
        }
        assert_eq!(actual.next(), None);
    }
    println!(
        "{attrs} matched {matched} / {}, assembled {}",
        words.len(),
        expected.len()
    );
    (matched, expected.len())
}

#[test]
#[ignore = "uses llvm-mc for SVE/SME availability, text and assembly"]
fn llvm_sve_permutation() {
    let words = samples();
    assert_eq!(words.len(), 1560);
    for (name, options, extensions, counts) in [
        ("+sve2p1,+f64mm", SVE2 | F64MM, ext::SVE2P1, (1418, 1942)),
        ("+sve", SVE, 0, (880, 1404)),
        ("+sve2", SVE2, 0, (1024, 1548)),
        ("+sme", SME, 0, (960, 1484)),
        ("+sme2p1", SME2, ext::SME2P1, (1330, 1854)),
    ] {
        let p = A64.with_options(options).with_extensions(extensions);
        assert_eq!(run(p, &format!("-mattr={name}"), &words), counts);
    }
}

#[test]
#[ignore = "uses llvm-mc on all four logical immediate spaces"]
fn llvm_sve_masks() {
    let words: Vec<_> = (0..4)
        .flat_map(|op| (0..8192).map(move |imm| 0x0500_001f | op << 22 | imm << 5))
        .collect();
    assert_eq!(
        run(A64.with_options(SVE), "-mattr=+sve", &words),
        (30720, 37052)
    );
}
