//! Selector and operand boundary sample. Independent assembly sources
//! exercise positive coverage separately from the recognized-word sweep.
#![cfg(all(feature = "asm", feature = "format"))]
#[path = "sve_inventory/perm.rs"]
mod perm;
#[path = "sve_inventory/unary.rs"]
mod unary;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write;
use std::process::{Command, Stdio};
use varcha_arm::*;
use varcha_core::{
    Error, Instruction, Profile, State,
    printing::{Options, Printer},
};

const FULL: Profile = A64.with_options(SVE2 | BF16 | F32MM | F64MM);
const LLVM_FULL: &str = "-mattr=+sve2,+bf16,+f32mm,+f64mm";
const TOPS: [u32; 16] = [
    0x04, 0x05, 0x24, 0x25, 0x44, 0x45, 0x64, 0x65, 0x84, 0x85, 0xa4, 0xa5, 0xc4, 0xc5, 0xe4, 0xe5,
];

fn text(i: &Instruction<'_>, no_aliases: bool) -> String {
    let mut s = String::new();
    let options = Options {
        no_aliases,
        ..Default::default()
    };
    render(i, &mut Printer::new(&mut s, options, None, None)).unwrap();
    s
}

// Enumerate top bytes, size and selector bits without reproducing the
// decoder's per-family tables. Keep extreme and interior register sets.
// This counts accepted forms, not all architecturally assigned encodings.
fn candidates() -> impl Iterator<Item = u32> {
    TOPS.into_iter().flat_map(|top| {
        (0..1 << 14).flat_map(move |key| {
            [0, 0x41, 0x51, 0x1ef, 0x1ff, 0x241, 0x251, 0x3ef, 0x3ff]
                .into_iter()
                .map(move |regs| top << 24 | key << 10 | regs)
        })
    })
}

fn decode_one(bytes: &[u8]) -> Option<Instruction<'_>> {
    let i = decode(FULL, bytes, 0, State::default(), true).ok()?.0;
    // MOVPRFX must be assembled with a suitable follower. Its separate
    // fixture in sme_inventory exercises both streaming and SVE profiles.
    if i.modifiers & MATRIX != 0 || i.mnemonic == "movprfx" {
        return None;
    }
    assert_ne!(i.modifiers & SCALABLE, 0);
    // Keep this historical subset stable. The complete memory decision
    // comparison in sve_memory_inventory also checks the newer forms.
    let detail = sve::info(&i)?;
    if !i.available
        || detail.replicate_bytes != 0
        || sve::perm::Perm::of(&i)
            .is_some_and(|op| i.mnemonic != "splice" || op.shape() != sve::perm::Shape::Destructive)
        || detail.prefetch.is_some()
        || detail.extensions != 0
        || detail.options & (CPA | LUT) != 0
        || matches!(
            i.mnemonic,
            "urecpe"
                | "ursqrte"
                | "ctermeq"
                | "ctermne"
                | "sqincp"
                | "uqincp"
                | "sqdecp"
                | "uqdecp"
                | "incp"
                | "decp"
        )
    {
        return None;
    }
    // Indexed integers, dot pairs and grouped narrowing have their own
    // decision sweep, including feature-specific optional encodings.
    if matches!(i.code >> 24, 0x44 | 0x45) {
        let detail = sve::info(&i)?;
        if detail.extensions != 0
            || detail.options & I8MM != 0
            || i.code & 0xff20_0000 == 0x4420_0000
            || matches!(i.mnemonic, "cadd" | "sqcadd")
        {
            return None;
        }
    }
    Some(i)
}

fn inventory() -> Vec<u32> {
    let mut classes = BTreeMap::new();
    for w in candidates() {
        let bytes = w.to_le_bytes();
        let Some(i) = decode_one(&bytes) else {
            continue;
        };
        let words = classes.entry(i.code).or_insert([w; 3]);
        if w & 0x3ff == 0x41 || w & 0x3ff == 0x51 {
            words[1] = w
        }
        words[2] = w;
    }
    classes
        .into_values()
        .flatten()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

#[test]
fn roundtrip() {
    let mut counts = BTreeMap::<u64, (BTreeSet<_>, BTreeSet<_>, usize)>::new();
    let mut names = BTreeSet::new();
    for w in inventory() {
        let bytes = w.to_le_bytes();
        let i = decode_one(&bytes).unwrap();
        let meta = sve::info(&i).unwrap();
        let group = counts.entry(meta.options).or_default();
        group.0.insert(i.code);
        group.1.insert(i.mnemonic);
        group.2 += 1;
        names.insert(i.mnemonic);
        let op = sve::Op::of(&i).unwrap();
        let built = sve::assemble(FULL, 0x1000, op, i.operands())
            .unwrap_or_else(|e| panic!("{w:08x} {e} {i:?}"));
        assert_eq!(built.effects, i.effects);
        assert_eq!(sve::info(&built), Some(meta));
        let mut out = [0; 4];
        assert_eq!(encode(&built, 0x1234, &mut out), Ok(4));
        assert_eq!(out, bytes);
        let disabled = decode(A64, &bytes, 0, State::default(), true).unwrap().0;
        assert!(!disabled.available);
        assert_eq!(sve::info(&disabled), Some(meta));
        assert_eq!(encode(&disabled, 0, &mut []), Err(Error::Profile));
        let base = decode(A64.with_options(SVE), &bytes, 0, State::default(), true)
            .unwrap()
            .0;
        assert_eq!(base.available, meta.options == SVE);
    }
    assert_eq!(names.len(), 468);
    assert_eq!(counts.len(), 5);
    for (feature, (codes, ops, n)) in counts {
        let expected = match feature {
            SVE => (1348, 286, 3996),
            SVE2 => (608, 190, 1814),
            x if x == (SVE | BF16) => (9, 6, 27),
            x if x == (SVE | F32MM) || x == (SVE | F64MM) => (1, 1, 3),
            _ => unreachable!(),
        };
        assert_eq!((codes.len(), ops.len(), n), expected);
        println!(
            "feature {feature} codes {} mnemonics {} samples {n}",
            codes.len(),
            ops.len()
        );
    }
    println!("distinct mnemonics {}", names.len());
}

fn llvm(input: String, mode: &str, feature: &str) -> std::process::Output {
    let mut child = Command::new("llvm-mc")
        .args(["-triple=aarch64", feature, mode])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    output
}

fn listing(input: String, mode: &str) -> String {
    let output = llvm(input, mode, LLVM_FULL);
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(1600)])
    );
    String::from_utf8(output.stdout).unwrap()
}

fn encodings(out: &str) -> impl Iterator<Item = u32> + '_ {
    out.lines()
        .filter_map(|line| line.split_once("encoding: ["))
        .map(|(_, tail)| {
            let mut bytes = tail
                .split_once(']')
                .unwrap()
                .0
                .split(',')
                .map(|x| u8::from_str_radix(x.trim().trim_start_matches("0x"), 16).unwrap());
            let w = u32::from_le_bytes(core::array::from_fn(|_| bytes.next().unwrap()));
            assert!(bytes.next().is_none());
            w
        })
}

fn compact(line: &str) -> String {
    line.split_once("//")
        .map_or(line, |(left, _)| left)
        .split_whitespace()
        .collect()
}

fn compare(
    words: impl IntoIterator<Item = u32>,
    classes_expected: [usize; 2],
    texts_expected: usize,
) {
    let mut binary = String::new();
    let mut assembly = String::new();
    let mut texts = vec![];
    let mut expected = vec![];
    let mut classes = [String::new(), String::new()];
    let mut count = [0usize, 0];
    for w in words {
        let bytes = w.to_le_bytes();
        let i = decode_one(&bytes).unwrap_or_else(|| panic!("missing {w:08x}"));
        let rebuilt = sve::assemble(FULL, 0x1000, sve::Op::of(&i).unwrap(), i.operands()).unwrap();
        let mut out = [0; 4];
        assert_eq!(encode(&rebuilt, 0x1004, &mut out), Ok(4));
        assert_eq!(out, bytes);
        let line = bytes.map(|x| format!("0x{x:02x}")).join(" ");
        writeln!(binary, "{line}").unwrap();
        let class = usize::from(sve::info(&i).unwrap().options != SVE);
        writeln!(classes[class], "{line}").unwrap();
        count[class] += 1;
        let preferred = text(&i, false);
        let canonical = text(&i, true);
        writeln!(assembly, "{preferred}").unwrap();
        expected.push(w);
        if preferred != canonical {
            writeln!(assembly, "{canonical}").unwrap();
            expected.push(w);
        }
        texts.push((w, preferred));
    }
    let out = listing(binary, "-disassemble");
    let lines = out
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('.'))
        .collect::<Vec<_>>();
    assert_eq!(lines.len(), texts.len());
    let mut errors = 0;
    for ((w, ours), line) in texts.iter().zip(lines) {
        if compact(line) != compact(ours) {
            if errors < 24 {
                println!("{w:08x} LLVM {line}, Varcha {ours}");
            }
            errors += 1;
        }
    }
    assert_eq!(errors, 0);
    let out = listing(assembly, "-show-encoding");
    let actual = encodings(&out).collect::<Vec<_>>();
    assert_eq!(actual.len(), expected.len());
    for (word, reference) in expected.iter().zip(actual) {
        assert_eq!(*word, reference, "{word:08x} vs {reference:08x}")
    }
    for (class, input) in classes.into_iter().enumerate() {
        let out = llvm(input, "-disassemble", "-mattr=+sve");
        let err = String::from_utf8(out.stderr).unwrap();
        let invalid = err.matches("warning: invalid instruction").count();
        assert_eq!(
            invalid,
            if class == 1 { count[1] } else { 0 },
            "feature mismatch in class {class}"
        );
    }
    println!(
        "LLVM matched {} disassemblies and {} assemblies. Base SVE accepted {} and rejected {}.",
        texts.len(),
        expected.len(),
        count[0],
        count[1]
    );
    assert_eq!(count, classes_expected);
    assert_eq!(expected.len(), texts_expected);
}

#[test]
#[ignore = "Requires llvm-mc with AArch64 SVE2"]
fn llvm_selectors() {
    compare(inventory(), [3996, 1847], 6095);
}

fn rejected_lines(output: &std::process::Output, count: usize) -> Vec<bool> {
    assert!(output.status.success());
    let mut rejected = vec![false; count];
    for line in String::from_utf8_lossy(&output.stderr)
        .lines()
        .filter(|s| s.contains("warning: invalid instruction"))
    {
        let index = line.split(':').nth(1).unwrap().parse::<usize>().unwrap() - 1;
        assert!(!rejected[index]);
        rejected[index] = true;
    }
    rejected
}

// Keep both sides of the acceptance comparison. The top byte and low
// register fields are fixed in each block. LLVM's line numbers identify
// rejected words while its standard output contains only accepted forms.
fn decisions(top: u32, low: u32, features: &str, mut check: impl FnMut(u32, Option<&str>)) {
    let words = (0..1 << 14).map(|key| top << 24 | key << 10 | low);
    let mut input = String::new();
    for w in words.clone() {
        writeln!(
            input,
            "{}",
            w.to_le_bytes().map(|x| format!("0x{x:02x}")).join(" ")
        )
        .unwrap();
    }
    let output = llvm(input, "-disassemble", features);
    let rejected = rejected_lines(&output, words.len());
    let out = String::from_utf8(output.stdout).unwrap();
    let mut lines = out
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('.'));
    for (w, bad) in words.zip(rejected) {
        check(w, (!bad).then(|| lines.next().unwrap()));
    }
    assert!(lines.next().is_none());
}

#[test]
#[ignore = "Requires llvm-mc with AArch64 SVE2, BF16, F32MM and F64MM"]
fn llvm_fp_decisions() {
    let mut matched = 0;
    let mut errors = 0;
    let mut tested = 0;
    for top in [0x64u32, 0x65] {
        for low in [0, 0x21, 0x50, 0x3ff] {
            decisions(top, low, LLVM_FULL, |w, reference| {
                tested += 1;
                let bytes = w.to_le_bytes();
                let instruction = decode_one(&bytes);
                let ours = instruction.as_ref().map(|i| text(i, false));
                if reference.map(compact) != ours.as_deref().map(compact) {
                    if errors < 24 {
                        println!("{w:08x} LLVM {reference:?} Varcha {ours:?}")
                    }
                    errors += 1;
                }
                if let Some(i) = instruction {
                    matched += 1;
                    assert!(i.available);
                    let mut b = [0; 4];
                    assert_eq!(encode(&i, 0, &mut b), Ok(4));
                    assert_eq!(b, bytes);
                }
            });
        }
    }
    println!("FP selector decisions {tested}, accepted {matched}");
    assert_eq!(errors, 0);
    assert_eq!((tested, matched), (131072, 61016));
}

// Independently identify gather/scatter by checking for a Z register in
// the LLVM address and requiring an actual load or store. The surrounding
// encoding space also contains unrelated transfers and prefetch hints.
#[test]
#[ignore = "Requires llvm-mc with AArch64 SVE2"]
fn llvm_vector_addresses() {
    let mut matched = 0;
    let mut invalid = 0;
    let mut others = 0;
    for top in [0x84u32, 0x85, 0xc4, 0xc5, 0xe4, 0xe5] {
        for low in [0x41, 0x3ff] {
            decisions(top, low, "-mattr=+sve2", |w, reference| {
                let bytes = w.to_le_bytes();
                let i = decode_one(&bytes);
                let Some(line) = reference else {
                    invalid += 1;
                    assert!(i.is_none(), "unexpected {w:08x} {i:?}");
                    return;
                };
                let vector = (line.starts_with("ld") || line.starts_with("st"))
                    && line
                        .split_once('[')
                        .is_some_and(|(_, a)| a.starts_with('z') || a.contains(", z"));
                assert_eq!(
                    i.as_ref()
                        .and_then(sve::info)
                        .is_some_and(|f| f.address.noncontiguous()),
                    vector,
                    "{w:08x} {line}"
                );
                if !vector {
                    others += 1;
                    return;
                }
                matched += 1;
                let i = i.unwrap();
                assert_eq!(compact(&text(&i, false)), compact(line), "{w:08x}");
                let rebuilt =
                    sve::assemble(FULL, 0, sve::Op::of(&i).unwrap(), i.operands()).unwrap();
                assert_eq!(sve::info(&rebuilt), sve::info(&i));
                assert_eq!(rebuilt.effects, i.effects);
                let mut out = [0; 4];
                assert_eq!(encode(&rebuilt, 0x1000, &mut out), Ok(4));
                assert_eq!(out, bytes);
            });
        }
    }
    println!("LLVM gather/scatter {matched}, other families {others}, invalid {invalid}");
    assert_eq!((matched, others, invalid), (94720, 49216, 52672));
}

#[test]
#[ignore = "Requires llvm-mc with AArch64 SVE2, BF16, F32MM and F64MM"]
fn llvm_feature_matrix() {
    let words = inventory();
    let mut input = String::new();
    for w in &words {
        writeln!(
            input,
            "{}",
            w.to_le_bytes().map(|x| format!("0x{x:02x}")).join(" ")
        )
        .unwrap();
    }
    for (feature, flag) in [
        (SVE, "-mattr=+sve"),
        (SVE2, "-mattr=+sve2"),
        (SVE | BF16, "-mattr=+sve,+bf16"),
        (SVE | F32MM, "-mattr=+sve,+f32mm"),
        (SVE | F64MM, "-mattr=+sve,+f64mm"),
        (SVE2 | BF16, "-mattr=+sve2,+bf16"),
        (SVE2 | F32MM, "-mattr=+sve2,+f32mm"),
        (SVE2 | F64MM, "-mattr=+sve2,+f64mm"),
    ] {
        let output = llvm(input.clone(), "-disassemble", flag);
        let rejected = rejected_lines(&output, words.len());
        for (w, bad) in words.iter().zip(rejected) {
            let bytes = w.to_le_bytes();
            let i = decode(A64.with_options(feature), &bytes, 0, State::default(), true)
                .unwrap()
                .0;
            assert_eq!(i.available, !bad, "{w:08x} {flag}");
            assert_eq!(
                encode(&i, 0, &mut []),
                if bad {
                    Err(Error::Profile)
                } else {
                    Err(Error::Capacity(4))
                }
            );
        }
    }
}

#[test]
#[ignore = "Requires LLVM MC 21.1.0 with ssve-fexpa"]
fn llvm_ssve_fexpa() {
    // AARCHMRS 2026-03_rel build 751 fexpa_z_z_ has only size, Zn and Zd.
    let words =
        (0..4).flat_map(|size| (0..1024).map(move |regs| 0x0420_b800u32 | size << 22 | regs));
    let mut input = String::new();
    for word in words.clone() {
        writeln!(
            input,
            "{}",
            word.to_le_bytes().map(|b| format!("0x{b:02x}")).join(" ")
        )
        .unwrap();
    }
    for (options, extensions, flag, enabled) in [
        (0, 0, "-mattr=-sve", false),
        (SVE, 0, "-mattr=+sve", true),
        (SVE2, 0, "-mattr=+sve2", true),
        (SME, 0, "-mattr=+sme", false),
        (SME2, 0, "-mattr=+sme2", false),
        (SME2, ext::SME2P2, "-mattr=+sme2p2", false),
        (SME2, ext::SSVE_FEXPA, "-mattr=+sme2,+ssve-fexpa", true),
        (SME2, ext::SSVE_FEXPA, "-mattr=+ssve-fexpa,-sme2p1", true),
        (SME, ext::SSVE_FEXPA, "-mattr=+ssve-fexpa,-sme2", false),
    ] {
        let profile = A64.with_options(options).with_extensions(extensions);
        let output = llvm(input.clone(), "-disassemble", flag);
        let rejected = rejected_lines(&output, 4096);
        let text_out = String::from_utf8(output.stdout).unwrap();
        let mut lines = text_out
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('.'));
        let mut assembly = String::new();
        let mut expected = Vec::new();
        for (word, bad) in words.clone().zip(rejected) {
            let bytes = word.to_le_bytes();
            let decoded = decode(profile, &bytes, 0, State::default(), true);
            let size = word >> 22 & 3;
            assert_eq!(bad, size == 0 || !enabled, "{word:08x} {flag}");
            if size == 0 {
                assert_eq!(decoded, Err(Error::Unsupported), "{word:08x} {flag}");
                continue;
            }
            let i = decoded.unwrap().0;
            assert_eq!(i.available, !bad);
            assert_eq!(i.mnemonic, "fexpa");
            let info = sve::info(&i).unwrap();
            let bits = 8 << size;
            assert_eq!(info.element_bits, [bits, bits, 0, 0]);
            assert_eq!(info.vector_read, 1 << (word >> 5 & 31));
            assert_eq!(info.vector_written, 1 << (word & 31));
            assert_eq!((i.effects.reads, i.effects.writes), (2, 1));
            let op = [sve::Element::H, sve::Element::S, sve::Element::D][size as usize - 1]
                .fexpa()
                .unwrap();
            let built = sve::assemble(
                profile,
                0,
                op,
                &[
                    sve::z((word & 31) as u8).unwrap(),
                    sve::z((word >> 5 & 31) as u8).unwrap(),
                ],
            );
            let mut out = [0; 4];
            if bad {
                assert_eq!(built, Err(Error::Profile));
                assert_eq!(encode(&i, 0, &mut out), Err(Error::Profile));
                continue;
            }
            let source = text(&i, true);
            assert_eq!(compact(&source), compact(lines.next().unwrap()));
            writeln!(assembly, "{source}").unwrap();
            assert_eq!(encode(&i, 0, &mut out), Ok(4));
            assert_eq!(out, bytes);
            assert_eq!(encode(&built.unwrap(), 0, &mut out), Ok(4));
            assert_eq!(out, bytes);
            expected.push(word);
        }
        assert!(lines.next().is_none());
        if enabled {
            let output = llvm(assembly, "-show-encoding", flag);
            assert!(output.status.success() && output.stderr.is_empty());
            let text = String::from_utf8(output.stdout).unwrap();
            assert_eq!(expected.len(), 3072);
            assert!(encodings(&text).eq(expected));
        }
    }
}

#[test]
#[ignore = "Requires llvm-mc with AArch64 SVE"]
fn llvm_fp_immediates() {
    let words = [0x2539_c00au32, 0x051f_c01f].into_iter().flat_map(|base| {
        (1..=3).flat_map(move |size| (0..256).map(move |imm| base | size << 22 | imm << 5))
    });
    compare(words, [1536, 0], 3072);
}

#[test]
#[ignore = "Requires llvm-mc with AArch64 SVE2"]
fn llvm_mixed_operands() {
    let mut seed = 0x58a7_4fed_u32;
    let words = (0..65536).filter_map(|n| {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        let top = TOPS[n % TOPS.len()];
        let w = top << 24 | seed & 0x00ff_ffff;
        decode_one(&w.to_le_bytes()).map(|_| w)
    });
    compare(words, [30386, 4832], 35871);
}

// Independently selected assembly includes examples whose operands are
// unlikely to arise in a fixed-register selector sweep.
#[test]
#[ignore = "Requires llvm-mc with AArch64 SVE2"]
fn llvm_assembly() {
    let input = "
ptrue p15.s, vl128
ptrues p3.d, pow2
pfalse p12.b
whilelo p0.s, x0, x1
whilewr p13.d, x28, x29
whilegt p14.h, w2, w6
cntp x6, p15, p11.h
ptest p12, p3.b
pfirst p6.b, p11, p6.b
pnext p14.d, p10, p14.d
brka p6.b, p5/m, p2.b
brkpbs p15.b, p4/z, p5.b, p8.b
mov p5.b, p6.b
nots p1.b, p10/z, p2.b
and p4.b, p8/z, p10.b, p7.b
mov z0.s, p7/m, z4.s
incw x3, mul3, mul #16
sqdecd x6, w6, vl32, mul #4
index z1.d, #-16, x30
addvl sp, sp, #-32
addpl x8, sp, #31
rdvl x21, #-3
add z7.s, p5/m, z7.s, z10.s
subr z3.h, z3.h, #45, lsl #8
saddv d0, p4, z1.s
mad z17.h, p2/m, z24.h, z29.h
asr z4.d, p7/m, z4.d, #64
lsl z2.s, z3.s, #31
srshr z1.h, p4/m, z1.h, #8
compact z31.s, p5, z9.s
zip1 p8.s, p12.s, p14.s
trn2 z31.d, z16.d, z3.d
cmphs p15.s, p6/z, z7.s, #127
cmplt p3.b, p2/z, z17.b, #-16
cmplo p9.b, p7/z, z31.b, z9.d
sdot z30.d, z3.h, z6.h
saddlt z31.d, z2.s, z3.s
adclt z17.d, z2.d, z9.d
sqshrnt z3.h, z9.s, #16
sqrdcmlah z3.d, z2.d, z1.d, #270
sri z2.h, z31.h, #16
match p14.h, p3/z, z9.h, z11.h
xar z3.d, z3.d, z7.d, #33
histcnt z3.s, p2/z, z9.s, z5.s
ld1sw { z31.d }, p7/z, [sp, #-8, mul vl]
ldnt1d { z3.d }, p1/z, [x10, x22, lsl #3]
ldff1w { z31.d }, p7/z, [x12, x2, lsl #2]
ldnf1b { z1.s }, p3/z, [sp]
ld3h { z29.h - z31.h }, p6/z, [x9, #21, mul vl]
st4h { z30.h, z31.h, z0.h, z1.h }, p4, [x9, #-32, mul vl]
ldr p15, [sp, #-256, mul vl]
str z31, [x0, #255, mul vl]
setffr
rdffrs p1.b, p15/z
wrffr p12.b
";
    let out = listing(input.into(), "-show-encoding");
    let words = encodings(&out).collect::<Vec<_>>();
    assert_eq!(words.len(), input.trim().lines().count());
    compare(words, [44, 11], 59);
}

#[test]
#[ignore = "Requires llvm-mc with AArch64 SVE2"]
fn llvm_gather_scatter_assembly() {
    let input = "
ld1b {z31.s}, p6/z, [sp, z0.s, sxtw]
ld1h {z6.d}, p1/z, [x2, z3.d, uxtw #1]
ld1w {z1.s}, p2/z, [x3, z4.s, uxtw #2]
ld1d {z0.d}, p4/z, [sp, z31.d, lsl #3]
ld1sb {z31.s}, p7/z, [z31.s, #31]
ld1sh {z9.d}, p3/z, [x12, z10.d]
ld1sw {z17.d}, p7/z, [z20.d, #124]
ldff1d {z2.d}, p5/z, [z1.d, #248]
ldff1sb {z31.d}, p0/z, [sp, z1.d]
ldff1sh {z6.d}, p1/z, [x7, z8.d, sxtw #1]
ldff1sw {z0.d}, p7/z, [x10, z0.d, uxtw]
st1b {z2.s}, p3, [z5.s, #31]
st1h {z17.s}, p0, [x0, z16.s, sxtw]
st1w {z4.d}, p6, [sp, z29.d, uxtw #2]
st1d {z11.d}, p2, [x12, z3.d, lsl #3]
ldnt1w {z1.s}, p2/z, [z3.s, x4]
ldnt1sb {z7.d}, p5/z, [z31.d]
ldnt1sh {z6.s}, p1/z, [z2.s, x12]
ldnt1sw {z19.d}, p7/z, [z18.d, x0]
stnt1w {z5.s}, p2, [z4.s, x6]
stnt1d {z0.d}, p7, [z31.d]
";
    let out = listing(input.into(), "-show-encoding");
    let words = encodings(&out).collect::<Vec<_>>();
    assert_eq!(words.len(), input.trim().lines().count());
    compare(words, [15, 6], 21);
}

#[test]
#[ignore = "Requires llvm-mc with AArch64 SVE2, BF16, F32MM and F64MM"]
fn llvm_fp_assembly() {
    let input = "
fadd z7.s, p5/m, z7.s, z10.s
fsubr z3.h, p5/m, z3.h, #0.5
fmul z6.d, p4/m, z6.d, #2.0
fmaxnm z5.s, p2/m, z5.s, #0.0
ftsmul z2.h, z1.h, z7.h
ftssel z0.s, z2.s, z1.s
fexpa z12.d, z13.d
ftmad z23.s, z23.s, z4.s, #7
fadda d30, p7, d30, z31.d
fminnmv h13, p3, z22.h
fcmuo p15.s, p7/z, z7.s, z10.s
facgt p9.d, p6/z, z3.d, z8.d
fcmle p8.h, p0/z, z7.h, #0.0
fcvt z9.h, p1/m, z30.d
fcvtzu z14.d, p6/m, z17.h
scvtf z4.s, p2/m, z3.d
frintx z29.h, p7/m, z12.h
frecpe z15.d, z7.d
fmls z16.h, z4.h, z7.h[7]
fmul z19.d, z9.d, z15.d[1]
fnmsb z9.d, p6/m, z5.d, z13.d
fcmla z0.s, p7/m, z1.s, z2.s, #270
fcmla z1.h, z2.h, z7.h[3], #180
fcadd z14.s, p0/m, z14.s, z9.s, #90
fcpy z23.h, p15/m, #-0.125
fdup z1.s, #1.625
fmov z7.h, p15/m, #0.0
cpy z8.d, p9/z, #-7, lsl #8
faddp z8.d, p4/m, z8.d, z7.d
fcvtnt z18.s, p4/m, z4.d
fcvtlt z8.s, p6/m, z2.h
fcvtxnt z1.s, p7/m, z31.d
flogb z11.s, p3/m, z12.s
fmlalb z0.s, z30.h, z7.h[7]
fmlslt z6.s, z17.h, z23.h
bfcvtnt z3.h, p2/m, z7.s
bfdot z15.s, z17.h, z7.h[3]
bfmlalt z6.s, z3.h, z1.h[6]
bfmmla z16.s, z17.h, z18.h
fmmla z1.s, z2.s, z4.s
fmmla z1.d, z2.d, z4.d
";
    let out = listing(input.into(), "-show-encoding");
    let words = encodings(&out).collect::<Vec<_>>();
    assert_eq!(words.len(), input.trim().lines().count());
    compare(words, [28, 13], 45);
}

#[test]
#[ignore = "Requires llvm-mc with AArch64 SVE2"]
fn llvm_reserved() {
    // Missing shift size markers, invalid sizes, reserved predicate bits
    // and XZR scalar indices where the encoding excludes register 31.
    let mut input = String::new();
    let mut count = 0;
    for base in [
        0x0400_8000u32,
        0x0420_9000,
        0x4500_0000,
        0x4520_0000,
        0xa41f_4000,
        0xe41f_4000,
        0x8580_0010,
        0x2518_e010,
        0x0520_4010,
        0x04c0_2000,
        0x4404_0000, // Size 01 at 0x4444_0000 now selects SVE2.3 SDOT.
        0x45e0_8000,
        0xe480_e000,
        0x0521_8000,
    ] {
        for low in 0..16 {
            let bytes = (base | low).to_le_bytes();
            if let Ok((i, _)) = decode(FULL, &bytes, 0, State::default(), true) {
                assert!(!i.available);
                assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
            }
            writeln!(input, "{}", bytes.map(|x| format!("0x{x:02x}")).join(" ")).unwrap();
            count += 1;
        }
    }
    let output = llvm(input, "-disassemble", "-mattr=+sve2");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr)
            .matches("warning: invalid instruction")
            .count(),
        count
    );
    assert_eq!(count, 224);
}
