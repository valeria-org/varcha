//! Independent decoder and assembler comparison over data-processing
//! selector fields. LLVM disassembly is matched by exact returned bytes.
//! Raw bytes never become executable code.
#![cfg(all(feature = "asm", feature = "format"))]
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::process::{Command, Stdio};
use varcha_arm::{
    neon::{self, Op},
    *,
};
use varcha_core::{Profile, State};

const FULL: u64 = FP16 | BF16 | RDM | DOTPROD | FCMA | I8MM | FHM | CRYPTO;
const FEATURES: &str = "+neon,+crypto,+crc,+fullfp16,+dotprod,+bf16,+i8mm,+fp16fml";

fn words() -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    for registers in [0x0002_0004, 0x004a_c0ae] {
        for u in 0..=1 {
            for q in 0..=1 {
                for op in 0..16 {
                    let code = 0xf200_0000 | u << 24 | op << 8 | q << 6;
                    for size in 0..4 {
                        let w = code | size << 20 | registers;
                        // Same-length, widening, lane and extract.
                        out.extend([w, w | 16, w | 1 << 23]);
                    }
                    // Selectors around each element-width boundary.
                    for count in [1, 8, 9, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 127] {
                        // VCVT_XS T1/A1 requires imm6[5:4] == 11 for half.
                        // LLVM 21 also accepts #17..32. See tests/neon.rs.
                        if (12..=13).contains(&op) && (32..48).contains(&count) {
                            continue;
                        }
                        out.insert(
                            code | 0x0080_0010
                                | (registers & 0x0040_f02f)
                                | (count & 63) << 16
                                | (count & 64) << 1,
                        );
                    }
                }
            }
        }
        // Two-register miscellaneous space, table lengths and VDUP indices.
        for n in 0..16 {
            for sub in 0..64 {
                out.insert(0xf3b00000 | n << 16 | sub << 6 | (registers & 0x0040_f02f));
            }
        }
        // Unconditional A-profile coprocessor-space SIMD selectors.
        for top in [0xfc, 0xfd, 0xfe] {
            for selector in 0..8 {
                for cp in [8, 12, 13] {
                    for q in 0..=1 {
                        for b in 0..=1 {
                            out.insert(
                                top << 24
                                    | ((selector & 4) << 21)
                                    | (selector & 3) << 20
                                    | registers
                                    | cp << 8
                                    | q << 6
                                    | b << 4,
                            );
                        }
                    }
                }
            }
        }
    }
    out
}

fn raw(p: Profile, word: u32) -> [u8; 4] {
    let t = if p.mode == 16 && word >> 24 == 0xf4 {
        0xf900_0000 | (word & 0x00ff_ffff)
    } else if p.mode == 16 && word >> 24 < 0xfc {
        0xef00_0000 | (word & 0xff_ffff) | (word & 0x100_0000) << 4
    } else {
        word
    };
    if p.options & BIG_ENDIAN != 0 {
        t.to_be_bytes()
    } else if p.mode == 16 {
        t.rotate_left(16).to_le_bytes()
    } else {
        t.to_le_bytes()
    }
}

fn llvm(triple: &str, src: String, dis: bool) -> Vec<([u8; 4], String)> {
    let mut cmd = Command::new("llvm-mc");
    cmd.args([
        "--show-encoding",
        "--triple",
        triple,
        &format!("-mattr={FEATURES}"),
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
    let writer = std::thread::spawn(move || stdin.write_all(src.as_bytes()));
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    let notes = String::from_utf8_lossy(&output.stderr);
    if dis {
        assert!(
            matches!(output.status.code(), Some(0 | 1))
                && !notes.contains("error:")
                && !notes.contains("not a recognized feature"),
            "{}",
            notes.chars().take(500).collect::<String>()
        );
    } else {
        assert!(
            output.status.success() && notes.is_empty(),
            "{triple} {}",
            notes.chars().take(1200).collect::<String>()
        );
    }
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| {
            let (assembly, tail) = line.split_once("@ encoding: [")?;
            let bytes = tail
                .split_once(']')?
                .0
                .split(',')
                .map(|b| u8::from_str_radix(&b[2..], 16).unwrap())
                .collect::<Vec<_>>();
            let text = assembly.split_whitespace().collect::<Vec<_>>().join(" ");
            Some((bytes.try_into().ok()?, text))
        })
        .collect()
}

fn compare_catalog(p: Profile, triple: &str) {
    let mut source = String::from(".syntax unified\n");
    let mut expected = Vec::new();
    for op in neon::forms() {
        let i = op.example(p).unwrap();
        let mut bytes = [0; 4];
        assert_eq!(encode(&i, 0, &mut bytes), Ok(4));
        format(&i, Default::default(), &mut source).unwrap();
        source.push('\n');
        expected.push((i.code, bytes));
        if p.mode == 16 && op.allows_it() {
            // The helper keeps only the four-byte encodings, excluding
            // each separate IT instruction from the returned examples.
            let it = State { a: 0x18, b: 0 };
            let j = neon::assemble_thumb(p, 2, it, op, i.operands()).unwrap();
            source.push_str("it ne\n");
            format(&j, Default::default(), &mut source).unwrap();
            source.push('\n');
            expected.push((j.code, bytes));
        }
    }
    assert_eq!(expected.len(), if p.mode == 16 { 1048 + 853 } else { 1048 });
    let assembly = llvm(triple, source, false);
    assert_eq!(assembly.len(), expected.len());
    for ((id, bytes), (actual, _)) in expected.into_iter().zip(assembly) {
        assert_eq!(bytes, actual, "{triple} catalog ID {id:08x}");
    }
}

fn run(p: Profile, triple: &str) {
    let candidates = words();
    let mut probes = String::new();
    for &w in &candidates {
        let [a, b, c, d] = raw(p.with_options(0), w);
        probes.push_str(&format!("[0x{a:02x} 0x{b:02x} 0x{c:02x} 0x{d:02x}]\n"));
    }
    let reference: BTreeMap<_, _> = llvm(triple, probes, true)
        .into_iter()
        .map(|(bytes, text)| {
            let name = text
                .split_whitespace()
                .next()
                .unwrap()
                .split('.')
                .next()
                .unwrap()
                .to_owned();
            (bytes, name)
        })
        .collect();
    let mut names = BTreeSet::new();
    let mut keys = BTreeSet::new();
    let mut assembly = String::from(".syntax unified\n");
    let mut data = Vec::new();
    let mut holes = Vec::new();
    let mut skipped = 0;
    let mut overflow = 0;
    for &w in &candidates {
        let bytes = raw(p, w);
        let expected = reference.get(&bytes);
        let decoded = decode(p, &bytes, 0, State::default(), true);
        // Arm marks a D-register list past D31 unpredictable. LLVM may
        // print a wrapped list. Keep the stricter rule at both boundaries.
        if w & 0xffb0_0c10 == 0xf3b0_0800
            && ((w >> 3 & 16) + (w >> 16 & 15)) + (w >> 8 & 3) + 1 > 32
        {
            assert!(decoded.is_err());
            if expected.is_some() {
                overflow += 1;
            }
            continue;
        }
        let Ok((i, _)) = decoded else {
            if let Some(name) = expected {
                holes.push(format!("{w:08x} {name} {decoded:?}"))
            }
            continue;
        };
        if crypto::operation(&i).is_some() {
            skipped += 1;
            continue;
        }
        let op = Op::of(&i).unwrap_or_else(|| panic!("{w:08x} {i:?}"));
        let mut text = String::new();
        format(&i, Default::default(), &mut text).unwrap();
        let mnemonic = text
            .split_whitespace()
            .next()
            .unwrap()
            .split('.')
            .next()
            .unwrap();
        if expected.map(String::as_str) != Some(mnemonic) {
            holes.push(format!("{w:08x} {expected:?} {text}"))
        }
        names.insert(i.mnemonic);
        keys.insert(i.code);
        assert!(i.available);
        assert_eq!(Op::from_code(i.code), Some(op));
        assert_eq!(op.code(p), i.code);
        let mut dst = [0; 4];
        let copy = neon::assemble(p, 4, op, i.operands())
            .unwrap_or_else(|e| panic!("{w:08x} {text} {e:?}"));
        assert_eq!(copy.effects, i.effects);
        assert!(simd::effects(&i).is_some());
        assert_eq!(encode(&copy, 4, &mut dst), Ok(4));
        assert_eq!(bytes, dst);
        assert_eq!(encode(&i, 8, &mut dst), Ok(4));
        assert_eq!(bytes, dst);
        assembly.push_str(&text);
        assembly.push('\n');
        data.push((w, bytes, text));
    }
    eprintln!(
        "{triple} {} probes, {} other crypto forms, {} NEON cases, {} keys, {} base mnemonics, {} discrepancies",
        candidates.len(),
        skipped,
        data.len(),
        keys.len(),
        names.len(),
        holes.len()
    );
    assert_eq!(overflow, 20);
    assert_eq!(
        (
            candidates.len(),
            skipped,
            data.len(),
            keys.len(),
            names.len()
        ),
        (5968, 30, 3512, 1048, 131)
    );
    assert!(holes.is_empty(), "{:?}", &holes[..holes.len().min(20)]);
    let catalog: BTreeSet<_> = neon::forms().map(|op| op.code(p)).collect();
    assert_eq!(
        catalog, keys,
        "{triple} catalog differs from LLVM selectors"
    );
    compare_catalog(p, triple);
    let encoded = llvm(triple, assembly, false);
    assert_eq!(encoded.len(), data.len());
    for ((w, raw, text), (actual, _)) in data.iter().zip(encoded) {
        assert_eq!(*raw, actual, "{w:08x} {text}");
    }
}

#[test]
#[ignore = "Requires LLVM MC 21.1.0 with ARM and Thumb"]
fn llvm_neon_selector_fields() {
    for (p, triple) in [
        (A32, "armv8.9a"),
        (THUMB, "thumbv8.9a"),
        (A32.with_options(BIG_ENDIAN), "armebv8.9a"),
        (THUMB.with_options(BIG_ENDIAN), "thumbebv8.9a"),
    ] {
        run(p.with_options(p.options | FULL), triple);
    }
}

// Every L, A, type, size, lane and alignment combination, with all three
// Rm roles and two D-register banks. D25 + 3*2 reaches D31 exactly.
fn structure_run(p: Profile, triple: &str) {
    use structure::{Kind, Op};
    let mut candidates = Vec::new();
    let mut input = String::new();
    for (regs, post) in [(0x0001_3000, 0), (0x004d_9000, 14)] {
        for load in 0..=1 {
            for single in 0..=1 {
                for sub in 0..256 {
                    for rm in [15, 13, post] {
                        let w = 0xf400_0000 | regs | load << 21 | single << 23 | sub << 4 | rm;
                        // LLVM's disassembler consumes LE bytes even on BE
                        // triples. The returned encodings use target order.
                        let [a, b, c, d] = raw(p.with_options(0), w);
                        input.push_str(&format!("[0x{a:02x} 0x{b:02x} 0x{c:02x} 0x{d:02x}]\n"));
                        candidates.push(w);
                    }
                }
            }
        }
    }
    let reference: BTreeMap<_, _> = llvm(triple, input, true).into_iter().collect();
    let mut keys = BTreeSet::new();
    let mut valid = Vec::new();
    let mut assembly = String::from(".syntax unified\n");
    let mut counts = [0usize; 3];
    for w in candidates.iter().copied() {
        let bytes = raw(p, w);
        let decoded = decode(p, &bytes, 0, State::default(), true);
        let Some(expected) = reference.get(&bytes) else {
            assert!(decoded.is_err(), "{triple} {w:08x} {decoded:?}");
            continue;
        };
        let i = decoded
            .unwrap_or_else(|e| panic!("{triple} {w:08x} {expected} {e:?}"))
            .0;
        assert!(i.available);
        let mut text = String::new();
        format(&i, Default::default(), &mut text).unwrap();
        assert_eq!(&text, expected, "{triple} {w:08x}");
        let m = structure::info(&i).unwrap();
        let op = Op::of(&i).unwrap();
        assert_eq!(Op::from_code(i.code), Some(op));
        let shape = match m.kind {
            Kind::Multiple => Op::multiple(
                m.load,
                m.fields,
                m.element_bits,
                m.registers,
                m.stride,
                m.alignment_bits,
                m.update,
            ),
            Kind::Lane => Op::lane(
                m.load,
                m.fields,
                m.element_bits,
                m.stride,
                m.alignment_bits,
                m.update,
            ),
            Kind::Replicate => Op::replicate(
                m.fields,
                m.element_bits,
                m.registers,
                m.stride,
                m.alignment_bits,
                m.update,
            ),
        };
        assert_eq!(shape, Ok(op), "{text}");
        let fresh = structure::assemble(p, 4, op, i.operands()).unwrap();
        assert_eq!(fresh.effects, i.effects);
        assert_eq!(fresh.modifiers, i.modifiers);
        assert_eq!(structure::info(&fresh), Some(m));
        let mut dst = [0; 4];
        assert_eq!(encode(&fresh, 4, &mut dst), Ok(4));
        assert_eq!(dst, bytes);
        assert_eq!(encode(&i, 8, &mut dst), Ok(4));
        assert_eq!(dst, bytes);
        keys.insert(i.code);
        counts[m.kind as usize] += 1;
        assembly.push_str(&text);
        assembly.push('\n');
        valid.push((bytes, w));
    }
    eprintln!(
        "{triple} {} structure probes, {} accepted, {} keys, by kind {counts:?}",
        candidates.len(),
        valid.len(),
        keys.len()
    );
    assert_eq!(
        (candidates.len(), valid.len(), reference.len(), keys.len()),
        (6144, 3060, 3060, 978)
    );
    assert_eq!(counts, [1320, 1488, 252]);
    let reassembled = llvm(triple, assembly, false);
    assert_eq!(reassembled.len(), valid.len());
    for ((bytes, w), (observed, _)) in valid.into_iter().zip(reassembled) {
        assert_eq!(bytes, observed, "{triple} {w:08x}");
    }
}

#[test]
#[ignore = "Requires LLVM MC 21.1.0 with ARM and Thumb"]
fn llvm_neon_structure_fields() {
    for (p, triple) in [
        (A32, "armv8.9a"),
        (THUMB, "thumbv8.9a"),
        (A32.with_options(BIG_ENDIAN), "armebv8.9a"),
        (THUMB.with_options(BIG_ENDIAN), "thumbebv8.9a"),
    ] {
        structure_run(p, triple);
    }
}
