use super::*;

const EXTENDED: Profile = A64
    .with_options(FULL.options | FP8 | FAMINMAX)
    .with_extensions(ext::SME2P2 | ext::SME_LUTV2 | ext::SME_F8F16);
const LATEST: Profile = EXTENDED.with_extensions(EXTENDED.extensions | ext::SME2P3);

#[test]
#[ignore = "Requires LLVM MC 21.1 or later with SME2.2"]
fn llvm_sme_extended_decisions() {
    let flags = format!("{FEATURES},+sme2p2,+sme-lutv2,+sme-f8f16,+sme-f8f32,+fp8,+faminmax");
    let mut codes = BTreeSet::new();
    let mut expected = Vec::new();
    let mut assembly = String::new();
    // MOVAZ, MOVT, FAMAX, FAMIN and FSCALE have selectors below bit 10.
    let extra = [0x200, 0x3e0, 0x140, 0x141, 0x180];
    let totals = decisions(EXTENDED, &flags, &[0xc0, 0xc1], &extra, |w, i, line| {
        let meta = sme::info(i).unwrap();
        if meta.extensions == 0 && meta.feature & (FP8 | FAMINMAX) == 0 {
            return;
        }
        let (id, detail) = check(w, line);
        assert_eq!(meta, detail);
        codes.insert(id);
        expected.push(w);
        assembly.push_str(&text(i, false));
        assembly.push('\n');
    });
    assert_eq!(totals, (784, 588491, 218421, 675, 99));
    let out = llvm_with(&flags, "-show-encoding", assembly);
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rows = String::from_utf8(out.stdout).unwrap();
    let bytes = rows
        .lines()
        .filter_map(|s| s.split_once("encoding: ["))
        .map(|(_, b)| word(b.split_once(']').unwrap().0));
    assert!(bytes.eq(expected.iter().copied()));
    println!(
        "{} reassemblies, {} identities",
        expected.len(),
        codes.len()
    );
    assert_eq!((expected.len(), codes.len()), (30845, 125));
}

fn check(w: u32, asm: &str) -> (u32, sme::Info) {
    let bytes = w.to_le_bytes();
    let (i, _) = decode(LATEST, &bytes, 0x1000, State::default(), true)
        .unwrap_or_else(|e| panic!("{w:08x} {asm} {e}"));
    assert!(i.available, "{w:08x} {asm}");
    assert_eq!(compact(&text(&i, false)), compact(asm), "{w:08x}");
    assert_eq!(compact(&text(&i, true)), compact(asm), "{w:08x}");
    let m = sme::info(&i).unwrap();
    let op = sme::Op::of(&i).unwrap();
    let minimum = A64.with_options(m.feature).with_extensions(m.extensions);
    let built = sme::assemble(minimum, 0x2000, op, i.operands())
        .unwrap_or_else(|e| panic!("{w:08x} {asm} {e}"));
    assert_eq!(built.effects, i.effects);
    assert_eq!(built.advance, 4);
    assert_eq!(sme::info(&built), Some(m));
    let mut out = [0; 4];
    assert_eq!(encode(&built, 0x3000, &mut out), Ok(4));
    assert_eq!(out, bytes);
    assert_eq!(encode(&built, 0x2000, &mut []), Err(Error::Capacity(4)));
    assert_eq!(
        m.transition(m.state_required).unwrap().state,
        m.state_required
    );
    for flag in [sme::SM, sme::ZA_ENABLED] {
        if m.state_required & flag != 0 {
            assert_eq!(m.transition(m.state_required ^ flag), Err(Error::Context));
        }
    }
    for p in [FULL, A64.with_extensions(m.extensions)] {
        let (disabled, _) = decode(p, &bytes, 0, State::default(), true).unwrap();
        assert!(!disabled.available, "{w:08x} {asm}");
        assert_eq!(sme::info(&disabled), Some(m));
        assert_eq!(encode(&disabled, 0, &mut []), Err(Error::Profile));
        assert_eq!(
            sme::assemble(p, 0, op, i.operands()).unwrap_err(),
            Error::Profile
        );
    }
    (op.code(), m)
}

#[test]
#[ignore = "VARCHA_LLVM_AARCH64 with SME2p1, SME2p2, SME2p3 and FP8_SME2 MC files"]
fn llvm_arm_files_sme_late() {
    let root = PathBuf::from(std::env::var_os("VARCHA_LLVM_AARCH64").unwrap());
    let mut words = BTreeSet::new();
    let mut codes = BTreeSet::new();
    let mut rows = 0;
    for (name, expected) in [
        ("SME2p1/movaz", 168),
        ("SME2p1/zero", 62),
        ("SME2p1/luti2", 16),
        ("SME2p1/luti4", 12),
        ("SME2p2/fmul", 36),
        ("FP8_SME2/cvt", 24),
        ("FP8_SME2/dot", 56),
        ("FP8_SME2/faminmax", 24),
        ("FP8_SME2/fscale", 24),
        ("FP8_SME2/lut", 4),
        ("FP8_SME2/mla", 56),
        ("FP8_SME2/movt", 2),
        ("SME2p3/luti6", 74),
    ] {
        let path = root.join(format!("{name}.s"));
        let src =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{} {e}", path.display()));
        let mut last = None;
        let mut count = 0;
        for line in src.lines() {
            if let Some(asm) = line.strip_prefix("// CHECK-INST:") {
                assert!(last.replace(asm.trim()).is_none());
            }
            if let Some(bytes) = line.strip_prefix("// CHECK-ENCODING:") {
                let w = word(bytes.split_once('[').unwrap().1.split_once(']').unwrap().0);
                let (code, _) = check(w, last.take().unwrap());
                words.insert(w);
                codes.insert(code);
                count += 1;
            }
        }
        assert_eq!(count, expected, "{name}");
        rows += count;
    }
    println!(
        "{rows} rows, {} words, {} identities",
        words.len(),
        codes.len()
    );
    assert_eq!((rows, words.len(), codes.len()), (558, 483, 113));
}

// LLVM MC 21 does not have LUTI6. Use the newer backend's integrated
// assembler as a second reference for each of the five forms, including
// source combinations not present in the LLVM MC file. No object is emitted.
#[test]
#[ignore = "VARCHA_LLVM_ARM23 points to LLVM 23 llc with +sme2p3"]
fn llvm_arm23_sme_luti6() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let mut cases = Vec::new();
    for n in 0..32 {
        let d = 31 - n;
        cases.push(format!("luti6 z{d}.b, zt0, z{n}"));
        let start = n % 8;
        let end = start + 2;
        let m = (17 * n + 3) % 32;
        let tab = format!("{{ z{n}.h, z{}.h }}", (n + 1) % 32);
        let idx = format!("{{ z{m}, z{} }}[{}]", (m + 1) % 32, n % 2);
        for stride in [1, 4] {
            let first = if stride == 1 { 4 * start } else { n & 19 };
            let dest = |s| {
                if stride == 1 {
                    format!("{{ z{first}.{s} - z{}.{s} }}", first + 3)
                } else {
                    format!(
                        "{{ z{first}.{s}, z{}.{s}, z{}.{s}, z{}.{s} }}",
                        first + 4,
                        first + 8,
                        first + 12
                    )
                }
            };
            cases.push(format!("luti6 {}, zt0, {{ z{start} - z{end} }}", dest("b")));
            cases.push(format!("luti6 {}, {tab}, {idx}", dest("h")));
        }
    }
    let input = cases
        .iter()
        .map(|s| format!("module asm \"{s}\"\n"))
        .collect::<String>();
    let mut proc = Command::new(std::env::var_os("VARCHA_LLVM_ARM23").unwrap())
        .args([
            "-mtriple=aarch64-unknown-linux-gnu",
            "-mattr=+sme2p3",
            "-filetype=asm",
            "--show-mc-encoding",
            "-o",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut pipe = proc.stdin.take().unwrap();
    let writer = std::thread::spawn(move || pipe.write_all(input.as_bytes()));
    let output = proc.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let out = String::from_utf8(output.stdout).unwrap();
    let mut rows = out.lines().filter_map(|s| s.split_once("// encoding: ["));
    let mut words = BTreeSet::new();
    let mut codes = BTreeSet::new();
    for asm in cases {
        let (canonical, b) = rows.next().unwrap();
        assert_eq!(compact(canonical), compact(&asm));
        let w = word(b.split_once(']').unwrap().0);
        let (code, m) = check(w, canonical);
        assert_eq!(m.extensions, ext::SME2P3);
        assert_eq!(m.zt0_read, asm.contains("zt0"));
        assert_eq!(m.state_required, if m.zt0_read { 3 } else { 1 });
        codes.insert(code);
        words.insert(w);
    }
    assert!(rows.next().is_none());
    assert_eq!((words.len(), codes.len()), (120, 5));
}
