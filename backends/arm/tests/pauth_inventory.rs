//! Independent AARCHMRS selector field sweeps against LLVM MC.
//! All input and output are text. The probes are never executed.
#![cfg(all(feature = "asm", feature = "format"))]
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write;
use std::process::{Command, Stdio};
use varcha_arm::{
    pauth::{self, Form},
    *,
};
use varcha_core::{Operand, State};

fn probes() -> BTreeSet<u32> {
    let mut words = BTreeSet::new();
    // Data-processing one-source. Include the reserved selectors and
    // neighbouring values of each fixed LR, Rn and Z field.
    for op in 0..64 {
        for n in [0, 1, 30, 31] {
            for d in [0, 17, 29, 30, 31] {
                words.insert(0xdac1_0000 | op << 10 | n << 5 | d);
            }
        }
    }
    for n in 0..32 {
        for d in [0, 30, 31] {
            for m in [0, 2, 31] {
                words.insert(0x9ac0_3000 | m << 16 | n << 5 | d);
            }
        }
        // BR and BLR, with register or zero modifier. The register
        // field is fixed to 31 in the zero-modifier group.
        for key in [0, 1] {
            for link in [0, 1] {
                let base = 0xd61f_0800 | link << 21 | key << 10 | n << 5;
                for m in [0, 30, 31] {
                    words.insert(base | m);
                    words.insert(base | 1 << 24 | m);
                }
            }
            words.insert(0xd65f_0be0 | key << 10 | n);
            words.insert(0xd69f_0be0 | key << 10 | n);
        }
    }
    for key in [0, 1] {
        for imm in [0, 1, 2, 0x1021, 0x7fff, 0x8000, 0xfffe, 0xffff] {
            for top in [0x5500_001f, 0xf380_001f] {
                words.insert(top | key << 21 | imm << 5);
            }
        }
        // Check the full unsigned field and split sign bit. The base is
        // SP in one configuration and X1 in the other.
        for wb in [0, 1] {
            let top = 0xf820_0400 | key << 23 | wb << 11;
            for n in [1, 31] {
                for s in [0, 1] {
                    for imm in 0..512 {
                        words.insert(top | s << 22 | imm << 12 | n << 5);
                    }
                }
            }
            for n in 0..32 {
                words.insert(top | n << 5 | n);
            }
        }
    }
    for n in [7, 8, 10, 12, 14, 24, 25, 26, 27, 28, 29, 30, 31, 39] {
        words.insert(0xd503_201f | n << 5);
    }
    words
}

fn llvm(input: String, dis: bool) -> (Vec<(u32, String)>, BTreeSet<usize>) {
    let mut cmd = Command::new("llvm-mc");
    cmd.args([
        "--triple=aarch64",
        "--mattr=+pauth,+pauth-lr",
        "--show-encoding",
    ]);
    if dis {
        cmd.arg("--disassemble");
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let send = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let result = child.wait_with_output().unwrap();
    send.join().unwrap().unwrap();
    let notes = String::from_utf8_lossy(&result.stderr);
    assert!(
        matches!(result.status.code(), Some(0 | 1))
            && !notes.contains("error:")
            && !notes.contains("not a recognized")
            && (dis || notes.is_empty() && result.status.success()),
        "{}",
        notes.chars().take(500).collect::<String>()
    );
    let mut rejected = BTreeSet::new();
    for line in notes.lines().filter(|s| s.contains("warning:")) {
        assert!(
            line.contains("invalid instruction encoding")
                || line.contains("potentially undefined instruction encoding"),
            "{line}"
        );
        let at = line.split(':').nth(1).unwrap().parse::<usize>().unwrap() - 1;
        assert!(rejected.insert(at));
    }
    let output = String::from_utf8(result.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| {
            let (assembly, raw) = line.split_once("// encoding: [")?;
            let bytes: Vec<_> = raw
                .split_once(']')?
                .0
                .split(',')
                .map(|b| u8::from_str_radix(&b[2..], 16).unwrap())
                .collect();
            Some((
                u32::from_le_bytes(bytes.try_into().unwrap()),
                assembly.split_whitespace().next()?.to_owned(),
            ))
        })
        .collect();
    (output, rejected)
}

#[test]
#[ignore = "uses LLVM MC 21.1.0"]
fn llvm_constrained_transfers() {
    // All pair register combinations at both displacement limits, then
    // every displacement with varying registers. Both authentication keys
    // cover the entire split offset and all non-SP writeback overlaps.
    let mut expected = Vec::new();
    for size in 0..3 {
        for mode in 0..4 {
            let code = 0x2c40_0000u32 | size << 30 | mode << 23;
            for imm in 0..128 {
                let op = code | imm << 15;
                if imm == 63 || imm == 64 {
                    for n in 0..32 {
                        for t in 0..32 {
                            expected.push(op | t << 10 | n << 5 | t);
                        }
                    }
                } else {
                    expected.push(op | (imm & 31) << 10 | (!imm & 31) << 5 | (imm & 31));
                }
            }
        }
    }
    for key in [0xf820_0c00, 0xf8a0_0c00] {
        for imm in 0..1024 {
            let t = imm % 31;
            expected.push(key | (imm & 512) << 13 | (imm & 511) << 12 | t << 5 | t);
        }
    }
    assert_eq!(expected.len(), 28_136);
    let mut input = String::new();
    for word in &expected {
        let [a, b, c, d] = word.to_le_bytes();
        writeln!(input, "[{a:#04x} {b:#04x} {c:#04x} {d:#04x}]").unwrap();
    }
    let (known, warnings) = llvm(input, true);
    // MC outputs an exact word and a diagnostic on each line. A hard
    // rejection has no encoded instruction, so fails this comparison.
    assert_eq!(known.len(), expected.len());
    assert!(warnings.into_iter().eq(0..expected.len()));
    let p = A64.with_options(PAUTH);
    for ((word, name), w) in known.into_iter().zip(expected) {
        assert_eq!(word, w);
        let b = w.to_le_bytes();
        let i = decode(p, &b, 0, State::default(), true).unwrap().0;
        assert_eq!(i.mnemonic, name);
        assert!(load::effects(&i).unwrap().constrained && !i.available);
    }
}

#[test]
#[ignore = "uses LLVM MC 21.1.0"]
fn llvm_pauth() {
    let words: Vec<_> = probes().into_iter().collect();
    let mut input = String::new();
    for w in &words {
        let [a, b, c, d] = w.to_le_bytes();
        writeln!(input, "[{a:#04x} {b:#04x} {c:#04x} {d:#04x}]").unwrap();
    }
    let (actual, rejected) = llvm(input, true);
    let known: BTreeMap<_, _> = actual.into_iter().collect();
    let mut source = String::new();
    let mut checked = Vec::new();
    let mut keys = BTreeSet::new();
    let mut hints = BTreeSet::new();
    let mut retained_overlap = 0;
    let p = A64.with_options(PAUTH_LR);
    let ip = 0x40_000u64;
    for (n, &w) in words.iter().enumerate() {
        let b = w.to_le_bytes();
        let decoded = decode(p, &b, ip, State::default(), true);
        if rejected.contains(&n) {
            if let Some(name) = known.get(&w) {
                // LLVM disassembles with a warning for constrained-
                // unpredictable load destination / base writeback overlap.
                assert!(w & 0xff20_0c00 == 0xf820_0c00 && w & 31 == (w >> 5) & 31 && w & 31 != 31);
                let (i, _) = decoded.unwrap();
                assert_eq!(i.mnemonic, name);
                assert!(!i.available);
                assert!(load::effects(&i).unwrap().constrained);
                retained_overlap += 1;
            } else {
                assert!(decoded.is_err(), "unexpected {w:08x} {decoded:?}");
            }
            continue;
        }
        let name = known
            .get(&w)
            .unwrap_or_else(|| panic!("no exact LLVM word {w:08x}"));
        let (i, _) = decoded.unwrap_or_else(|e| panic!("{w:08x} {name} {e:?}"));
        assert!(i.available);
        let mut text = String::new();
        format(&i, Default::default(), &mut text)
            .unwrap_or_else(|_| panic!("format {w:08x} {i:?}"));
        assert_eq!(
            text.split_whitespace().next(),
            Some(name.as_str()),
            "{w:08x} {text}"
        );
        let made = if let Some(h) = system::Hint::of(&i) {
            hints.insert(h.immediate());
            h.assemble(p, ip).unwrap()
        } else {
            let f = Form::of(&i).unwrap();
            keys.insert(f.code());
            assert_eq!(f.mnemonic(), name);
            if f.has_label() {
                let [Operand::Target(address)] = i.operands() else {
                    panic!()
                };
                // Varcha prints an absolute symbol address. The LLVM
                // parser wants the relative byte offset as an immediate.
                assert_eq!(&text, &format!("{name} 0x{address:x}"));
                text = format!("{name} #{}", *address as i64 - ip as i64);
            }
            f.assemble(p, ip, i.operands()).unwrap()
        };
        let mut out = [0; 4];
        encode(&made, ip, &mut out).unwrap();
        assert_eq!(out, b);
        assert_eq!(pauth::info(&i), pauth::info(&made));
        encode(&i, ip, &mut out).unwrap();
        assert_eq!(out, b);
        writeln!(source, "{text}").unwrap();
        checked.push(w);
    }
    let (assembly, errors) = llvm(source, false);
    assert!(errors.is_empty());
    assert_eq!(assembly.len(), checked.len());
    for (&w, (got, _)) in checked.iter().zip(assembly) {
        assert_eq!(got, w, "{w:08x}");
    }
    eprintln!(
        "{} probes, {} positive, {} invalid, {} constrained, {} dedicated IDs and {} hints",
        words.len(),
        checked.len(),
        rejected.len() - retained_overlap,
        retained_overlap,
        keys.len(),
        hints.len()
    );
    assert_eq!((keys.len(), hints.len(), retained_overlap), (51, 14, 62));
    assert_eq!(
        (words.len(), checked.len(), rejected.len()),
        (10830, 9396, 1434)
    );
}
