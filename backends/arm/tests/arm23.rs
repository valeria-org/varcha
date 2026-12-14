//! Optional LLVM 23 AArch64 assembly oracle. Only text is assembled.
#![cfg(all(feature = "asm", feature = "format"))]
use std::{
    io::Write,
    process::{Command, Stdio},
};
use varcha_arm::*;
use varcha_core::{Error, Instruction, Profile, State, printing::Options};

#[derive(Default)]
struct Cases {
    input: Vec<u8>,
    expected: Vec<(u32, String)>,
}

fn printed(i: &Instruction<'_>, no_aliases: bool) -> String {
    let mut s = String::new();
    let opts = Options {
        no_aliases,
        ..Default::default()
    };
    render(
        i,
        &mut varcha_core::printing::Printer::new(&mut s, opts, None, None),
    )
    .unwrap();
    s
}

fn normalized(s: &str) -> String {
    s.split_ascii_whitespace().collect::<Vec<_>>().join(" ")
}

impl Cases {
    fn add(&mut self, word: u32, i: &Instruction<'_>, no_aliases: bool) {
        let line = printed(i, no_aliases);
        writeln!(self.input, "module asm \"{line}\"").unwrap();
        self.expected.push((word, printed(i, false)));
    }
    fn check(self, attrs: &str, count: usize) {
        assert_eq!(self.expected.len(), count);
        let mut child = Command::new(std::env::var_os("VARCHA_LLVM_ARM23").expect("path to llc"))
            .args([
                "-mtriple=aarch64-unknown-linux-gnu",
                "-filetype=asm",
                "--show-mc-encoding",
                "-o",
                "-",
            ])
            .arg(format!("-mattr={attrs}"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let data = self.input;
        let writer = std::thread::spawn(move || stdin.write_all(&data));
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success() && out.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&out.stderr[..out.stderr.len().min(900)])
        );
        writer.join().unwrap().unwrap();
        let listing = String::from_utf8(out.stdout).unwrap();
        let mut rows = listing
            .lines()
            .filter_map(|s| s.split_once("// encoding: ["));
        for (word, expected) in self.expected {
            let (line, tail) = rows.next().unwrap();
            let wire = word.to_le_bytes().map(|b| format!("0x{b:02x}")).join(",");
            assert_eq!(tail.trim_end_matches(']'), wire, "{line}");
            assert_eq!(normalized(line), normalized(&expected), "{word:08x}");
        }
        assert_eq!(rows.next(), None);
    }
}

fn read(p: Profile, bytes: &[u8]) -> Instruction<'_> {
    decode(p, bytes, 0, State::default(), true).unwrap().0
}

#[test]
#[ignore = "VARCHA_LLVM_ARM23 for FEAT_LSCP"]
fn llvm_arm23_lscp() {
    let mut cases = Cases::default();
    let mut constrained = 0;
    for code in [0xd900_5800u32, 0xd940_5800, 0xd940_7800] {
        let f = ordered::Form::from_code(code).unwrap();
        assert_eq!(f.extensions(), ext::LSCP);
        let p = A64.with_extensions(ext::LSCP);
        for regs in 0..32768 {
            let w = code | (regs & 1023) | (regs >> 10 << 16);
            let bytes = w.to_le_bytes();
            let i = read(p, &bytes);
            assert_eq!(ordered::Form::of(&i), Some(f));
            assert!(!read(A64.with_extensions(ext::LRCPC3), &bytes).available);
            let conflict = code & 0x0040_0000 != 0 && regs & 31 == regs >> 10;
            assert_eq!(i.available, !conflict);
            let base = 1u32 << (regs >> 5 & 31);
            let pair = ((1u32 << (regs & 31)) | (1u32 << (regs >> 10))) & 0x7fff_ffff;
            let is_load = code != 0xd900_5800;
            assert_eq!(
                load::effects(&i),
                Some(load::Effects {
                    gpr_read: if is_load { base } else { base | pair },
                    gpr_written: if is_load { pair } else { 0 },
                    read_bytes: if is_load { 16 } else { 0 },
                    written_bytes: if is_load { 0 } else { 16 },
                    constrained: conflict,
                    prefetch: false,
                })
            );
            assert_eq!(
                load::resolve_address(&i, Some(1234), None),
                if conflict {
                    Err(Error::Profile)
                } else {
                    Ok(load::ResolvedAddress {
                        address: 1234,
                        writeback: None,
                    })
                }
            );
            let built = f.assemble(p, 0, i.operands());
            if conflict {
                constrained += 1;
                assert_eq!(built, Err(Error::Operand));
            } else {
                let mut out = [0; 4];
                encode(&built.unwrap(), 0, &mut out).unwrap();
                assert_eq!(out, bytes);
            }
            cases.add(w, &i, false);
        }
    }
    assert_eq!(constrained, 2048);
    cases.check("+lscp", 98_304);
}

#[test]
#[ignore = "VARCHA_LLVM_ARM23 for Armv9.7 HINT spellings"]
fn llvm_arm23_hints() {
    let mut cases = Cases::default();
    for k in 48..=52 {
        let i = system::Hint::from_immediate(k)
            .unwrap()
            .assemble(A64, 0)
            .unwrap();
        for explicit in [false, true] {
            cases.add(0xd503_201f | u32::from(k) << 5, &i, explicit);
        }
    }
    cases.check("+all", 10);
}

#[test]
#[ignore = "VARCHA_LLVM_ARM23 for FEAT_MOPS_GO"]
fn llvm_arm23_setgo() {
    let mut cases = Cases::default();
    let p = A64.with_options(MTE).with_extensions(ext::MOPS_GO);
    for f in mops::forms().filter(|f| f.extensions() == ext::MOPS_GO) {
        for destination in 0..31 {
            for count in 0..31 {
                let regs = mops::Registers {
                    destination,
                    count,
                    source: None,
                };
                let built = f.build(p, 0, regs);
                if destination == count {
                    assert_eq!(built, Err(Error::Operand));
                    continue;
                }
                let mut out = [0; 4];
                encode(&built.unwrap(), 0, &mut out).unwrap();
                let i = read(p, &out);
                assert_eq!(mops::Form::of(&i), Some(f));
                assert_eq!(mops::info(&i).unwrap().registers, regs);
                cases.add(u32::from_le_bytes(out), &i, false);
            }
        }
    }
    cases.check("+mops,+mte,+mops-go", 11_160);
}

#[test]
#[ignore = "VARCHA_LLVM_ARM23 for FEAT_TEV and FEAT_S1POE2"]
fn llvm_arm23_tindex() {
    let mut cases = Cases::default();
    let mut add = |code: u32, ext, fields: u32| {
        let w = code | fields;
        let bytes = w.to_le_bytes();
        let p = A64.with_extensions(ext);
        let i = read(p, &bytes);
        let f = system::Form::of(&i).unwrap();
        assert_eq!((f.code(), f.extensions()), (code, ext));
        assert!(i.available);
        let j = f.assemble(p, 0, i.operands()).unwrap();
        let mut out = [0; 4];
        encode(&j, 0, &mut out).unwrap();
        assert_eq!(out, bytes);
        cases.add(w, &i, false);
    };
    for nb in 0..=1 {
        add(0xd6ff_03e0, ext::TEV, nb << 10);
        for n in 0..128 {
            let fields = nb << 17 | n << 5;
            add(0xd4e0_0000, ext::TEV, fields);
            for d in 0..32 {
                for dir in [0, 1 << 18] {
                    add(0xd590_0000 | dir, ext::S1POE2, fields | d);
                    if n < 32 {
                        add(0xd580_0000 | dir, ext::S1POE2, fields | d);
                    }
                }
            }
        }
    }
    cases.check("+poe2,+tev", 20_738);
}

#[test]
#[ignore = "VARCHA_LLVM_ARM23 for half-precision dot and matrix operations"]
fn llvm_arm23_half_simd() {
    use simd::mixed::{Form, Registers};
    for (code, extension) in [
        (0x0e80_fc00u32, ext::F16F32DOT),
        (0x4e80_fc00, ext::F16F32DOT),
        (0x0f40_9000, ext::F16F32DOT),
        (0x4f40_9000, ext::F16F32DOT),
        (0x4ec0_ec00, ext::F16MM),
        (0x4e40_ec00, ext::F16F32MM),
    ] {
        let p = A64.with_extensions(extension);
        let f = Form::from_code(code).unwrap();
        assert_eq!(f.extensions(), extension);
        assert!(f.uses_fpcr() && !f.uses_fpmr());
        let indexed = code >> 24 & 1 != 0;
        for lane in 0..if indexed { 4u8 } else { 1 } {
            let mut cases = Cases::default();
            let base = code | u32::from(lane & 1) << 21 | u32::from(lane >> 1) << 11;
            for d in 0..32 {
                for n in 0..32 {
                    for m in 0..32 {
                        let regs = if indexed {
                            Registers::Indexed { d, n, m, lane }
                        } else {
                            Registers::Three { d, n, m }
                        };
                        let built = f.assemble(p, 0, regs).unwrap();
                        let w = base | u32::from(d) | u32::from(n) << 5 | u32::from(m) << 16;
                        let mut out = [0; 4];
                        encode(&built, 0, &mut out).unwrap();
                        assert_eq!(out, w.to_le_bytes());
                        let i = read(p, &out);
                        assert_eq!(i.operands, built.operands);
                        let c = simd::fp_controls(&i).unwrap();
                        assert!(c.available);
                        assert_eq!(c.fpmr_read, 0);
                        assert_eq!(
                            c.fpsr_may_set,
                            Some(if extension == ext::F16MM { 0x1d } else { 0x9d })
                        );
                        assert_eq!(simd::fp_controls(&built), Some(c));
                        let e = simd::effects(&i).unwrap();
                        assert_eq!(e.vector_read, (1 << d) | (1 << n) | (1 << m));
                        assert_eq!(e.vector_written, 1 << d);
                        cases.add(w, &i, false);
                    }
                }
            }
            cases.check("+f16f32dot,+f16mm,+f16f32mm", 32_768);
        }
    }
}

#[test]
#[ignore = "VARCHA_LLVM_ARM23 for SVE2.3 and CPA"]
fn llvm_arm23_sve_arithmetic() {
    let mut cases = Cases::default();
    for op in sve::extra::forms().filter(|op| op.code() >> 24 != 0x45) {
        let e = op.example().unwrap();
        for (d, n, m) in [(0u32, 1u32, 0u32), (31, 31, 31), (6, 2, 5), (21, 30, 15)] {
            let code = op.code();
            let bits = match code >> 24 {
                0x25 if code & 0x8000 == 0 => n << 5 | m << 16,
                0x25 if matches!(e.mnemonic, "firstp" | "lastp") => {
                    d | (n & 15) << 5 | (m & 15) << 10
                }
                0x25 => d | (n & 15) << 5,
                _ if code & 0xff20_0000 == 0x0400_0000 || e.mnemonic == "subp" => {
                    d | n << 5 | (m & 7) << 10
                }
                _ => d | n << 5 | m << 16,
            };
            let word = code | bits;
            let b = word.to_le_bytes();
            let i = read(e.profile, &b);
            assert!(i.available);
            assert_eq!(sve::Op::of(&i), Some(op));
            cases.add(word, &i, false);
        }
    }
    cases.check("+all", 480);
}

#[test]
#[ignore = "VARCHA_LLVM_ARM23 for unary catalog"]
fn llvm_arm23_sve_unary() {
    let mut cases = Cases::default();
    for op in sve::unary::forms() {
        let p = op.example().unwrap().profile;
        for (d, g, n) in [(0u8, 0u8, 0u8), (31, 7, 31), (6, 2, 5), (21, 4, 30)] {
            let i = op.assemble(p, 0, d, g, n).unwrap();
            let word = op.code() | u32::from(d) | u32::from(g) << 10 | u32::from(n) << 5;
            cases.add(word, &i, false);
        }
    }
    cases.check("+all", 1204);
}
