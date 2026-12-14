//! Optional LSFE comparisons with LLVM's static listings and llvm-mc.
//! No instructions are executed.
#![cfg(all(feature = "asm", feature = "format"))]
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write as _;
use std::process::{Command, Stdio};
use varcha_arm::*;
use varcha_core::{Error, Profile, State};

const P: Profile = A64.with_extensions(ext::LSFE);

fn parse_bytes(s: &str) -> u32 {
    let (_, bytes) = s.split_once('[').unwrap();
    let b: Vec<_> = bytes
        .split_once(']')
        .unwrap()
        .0
        .split(',')
        .map(|x| u8::from_str_radix(x.trim().strip_prefix("0x").unwrap(), 16).unwrap())
        .collect();
    u32::from_le_bytes(b.try_into().unwrap())
}

fn normalize(asm: &str) -> String {
    asm.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn check(word: u32, asm: &str) -> (u32, String) {
    let b = word.to_le_bytes();
    let i = decode(P, &b, 0, State::default(), true)
        .unwrap_or_else(|e| panic!("{word:08x} {asm} {e:?}"))
        .0;
    assert!(i.available);
    let meta = fpatomic::info(&i).unwrap();
    let mut shown = String::new();
    format(&i, Default::default(), &mut shown).unwrap();
    assert_eq!(shown, asm, "{word:08x}");
    let count = if meta.form.access.returns_old() { 3 } else { 2 };
    let explicit = fpatomic::assemble(P, 0, meta.form, &i.operands[..count]).unwrap();
    let source = ((word >> 16) & 31) as u8;
    let base = ((word >> 5) & 31) as u8;
    let dest = (word & 0x8000 == 0).then_some((word & 31) as u8);
    let built = meta.form.assemble(P, 0, source, dest, base).unwrap();
    assert_eq!(built, explicit);
    assert_eq!(
        (meta.gpr_read, meta.v_read, meta.v_written),
        (1 << base, 1 << source, dest.map_or(0, |t| 1 << t))
    );
    for op in [built, i] {
        let mut out = [0; 4];
        assert_eq!(encode(&op, 4, &mut out), Ok(4));
        assert_eq!(out, b);
    }
    (i.code, shown)
}

#[test]
#[ignore = "VARCHA_LLVM_AARCH64 with the pinned LSFE listings"]
fn llvm_arm_files_fpatomic() {
    let dir =
        std::path::PathBuf::from(std::env::var_os("VARCHA_LLVM_AARCH64").unwrap()).join("LSFE");
    let mut words = BTreeSet::new();
    let mut ids = BTreeMap::new();
    for family in ["add", "max", "min", "maxnm", "minnm"] {
        for (prefix, count) in [("ldf", 32), ("stf", 16)] {
            let path = dir.join(format!("{prefix}{family}.s"));
            let file =
                std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{} {e}", path.display()));
            let mut rows = 0;
            let mut lines = file.lines();
            while let Some(line) = lines.next() {
                let Some(text) = line.strip_prefix("// CHECK-INST:") else {
                    continue;
                };
                let bytes = lines
                    .next()
                    .unwrap()
                    .strip_prefix("// CHECK-ENCODING:")
                    .unwrap();
                let word = parse_bytes(bytes);
                assert!(words.insert(word));
                let (code, _) = check(word, &normalize(text));
                *ids.entry(code).or_insert(0) += 1;
                rows += 1;
            }
            assert_eq!(rows, count, "{}", path.display());
        }
    }
    assert_eq!(words.len(), 240);
    assert_eq!(ids.len(), 120);
    assert!(ids.values().all(|n| *n == 2));
}

fn llvm(input: String, words: Option<&[u32]>, features: &str) -> Vec<(u32, String)> {
    let mut cmd = Command::new("llvm-mc");
    cmd.args([
        "--triple=aarch64",
        "--show-encoding",
        &format!("-mattr={features}"),
    ]);
    if words.is_some() {
        cmd.arg("--disassemble");
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    let messages = String::from_utf8_lossy(&output.stderr);
    let valid = if words.is_some() {
        matches!(output.status.code(), Some(0 | 1))
            && !messages.contains("error:")
            && !messages.contains("not a recognized feature")
    } else {
        output.status.success() && messages.is_empty()
    };
    assert!(valid, "{}", messages.chars().take(400).collect::<String>());
    let rows: Vec<_> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| {
            let (text, bytes) = line.split_once("// encoding:")?;
            Some((parse_bytes(bytes), normalize(text)))
        })
        .collect();
    // Require a numbered diagnostic or a byte-identical result per input.
    if let Some(words) = words {
        let mut rejected = BTreeSet::new();
        for line in messages.lines().filter(|s| s.contains("warning:")) {
            let n: usize = line
                .strip_prefix("<stdin>:")
                .unwrap()
                .strip_suffix(":1: warning: invalid instruction encoding")
                .unwrap()
                .parse()
                .unwrap();
            assert!((1..=words.len()).contains(&n) && rejected.insert(n));
        }
        let mut decoded = rows.iter();
        for (index, word) in words.iter().enumerate() {
            if !rejected.contains(&(index + 1)) {
                assert_eq!(decoded.next().map(|(w, _)| w), Some(word));
            }
        }
        assert!(decoded.next().is_none());
    }
    rows
}

fn disassemble(words: &[u32], features: &str) -> Vec<(u32, String)> {
    let mut source = String::new();
    for word in words {
        let [a, b, c, d] = word.to_le_bytes();
        writeln!(source, "0x{a:02x} 0x{b:02x} 0x{c:02x} 0x{d:02x}").unwrap();
    }
    llvm(source, Some(words), features)
}

// Independent constants from the Arm encoding diagrams.
fn selectors() -> impl Iterator<Item = u32> {
    [0x3c20_0000, 0x7c20_0000, 0xbc20_0000, 0xfc20_0000]
        .into_iter()
        .flat_map(|size| {
            [0, 4, 5, 6, 7].into_iter().flat_map(move |op| {
                [
                    0,
                    0x0080_0000,
                    0x0040_0000,
                    0x00c0_0000,
                    0x801f,
                    0x0040_801f,
                ]
                .into_iter()
                .map(move |access| size | op << 12 | access)
            })
        })
}

#[test]
#[ignore = "requires llvm-mc with AArch64 LSFE"]
fn llvm_lsfe_register_fields() {
    // All Rs/Rt pairs at both X11 and SP for returning forms, and all
    // Rs/Rn for the non-returning forms (where Rt is fixed).
    let mut words = Vec::new();
    for code in selectors() {
        for rs in 0..32 {
            for n in 0..32 {
                if code & 0x8000 == 0 {
                    for base in [11, 31] {
                        words.push(code | rs << 16 | base << 5 | n);
                    }
                } else {
                    words.push(code | rs << 16 | n << 5);
                }
            }
        }
    }
    assert_eq!(words.len(), 204800);
    let decoded = disassemble(&words, "+lsfe");
    assert_eq!(decoded.len(), words.len());
    let mut source = String::new();
    for (word, asm) in decoded {
        let (_, shown) = check(word, &asm);
        writeln!(source, "{shown}").unwrap();
    }
    let encoded = llvm(source, None, "+lsfe");
    assert_eq!(encoded.len(), words.len());
    for (word, (actual, text)) in words.into_iter().zip(encoded) {
        assert_eq!(word, actual, "{text}");
    }
}

#[test]
#[ignore = "requires llvm-mc with AArch64 LSFE"]
fn llvm_lsfe_allocations_and_profile_gates() {
    // All size, A, R, o3, opc, Rt combinations, including reserved store
    // destinations, attempted acquire stores and unassigned operations.
    let mut words = Vec::new();
    for size in 0..4 {
        for order in 0..4 {
            for selector in 0..16 {
                for rt in 0..32 {
                    words.push(0x3c22_0020 | size << 30 | order << 22 | selector << 12 | rt);
                }
            }
        }
    }
    assert_eq!(words.len(), 8192);
    for (features, p, count) in [
        ("+lsfe", P, 2600),
        ("-neon,+lsfe", P.with_options(NO_ASIMD), 2600),
        (
            "+fullfp16,+bf16,+lse,-lsfe",
            A64.with_options(FP16 | BF16 | LSE),
            0,
        ),
    ] {
        let accepted: BTreeMap<_, _> = disassemble(&words, features).into_iter().collect();
        assert_eq!(accepted.len(), count);
        let mut rejected = 0;
        for &w in &words {
            let bytes = w.to_le_bytes();
            match decode(p, &bytes, 0, State::default(), true) {
                Ok((i, _)) => {
                    assert_eq!(i.available, accepted.contains_key(&w), "{w:08x} {features}")
                }
                Err(Error::Invalid) => {
                    assert!(!accepted.contains_key(&w));
                    rejected += 1;
                }
                other => panic!("{w:08x} {other:?}"),
            }
        }
        assert_eq!(rejected, 5592);
    }
}
