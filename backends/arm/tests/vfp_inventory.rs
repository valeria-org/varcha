//! Independent assembly first, then decode, typed reconstruction and reassembly.
//! The instruction bytes and edited operands are only ever data.
#![cfg(all(feature = "asm", feature = "format"))]
use std::collections::BTreeSet;
use std::io::Write;
use std::process::{Command, Stdio};
use varcha_arm::{
    vfp::{self, Op},
    *,
};
use varcha_core::{Profile, State};

const FULL: u64 = FP16 | BF16 | JSCVT;
fn llvm(triple: &str, features: &str, lines: &[String]) -> Vec<Vec<u8>> {
    let mut child = Command::new("llvm-mc")
        .args([
            "--show-encoding",
            "--triple",
            triple,
            &format!("-mattr={features}"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let text = format!(".syntax unified\n{}\n", lines.join("\n"));
    let writer = std::thread::spawn(move || stdin.write_all(text.as_bytes()));
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{triple} {}",
        String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(1600)])
    );
    let out: Vec<Vec<u8>> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| {
            let bytes = line.split_once("encoding: [")?.1.split_once(']')?.0;
            Some(
                bytes
                    .split(',')
                    .map(|b| u8::from_str_radix(&b[2..], 16).unwrap())
                    .collect(),
            )
        })
        .collect();
    assert_eq!(out.len(), lines.len());
    out
}

fn scalar(bits: u8, a: u8, b: u8, c: u8) -> Vec<String> {
    let r = if bits == 64 { 'd' } else { 's' };
    let mut cases = Vec::new();
    for name in [
        "vmla", "vmls", "vnmla", "vnmls", "vmul", "vnmul", "vadd", "vsub", "vdiv", "vfnma",
        "vfnms", "vfma", "vfms", "vseleq", "vselvs", "vselge", "vselgt", "vmaxnm", "vminnm",
    ] {
        cases.push(format!("{name}.f{bits} {r}{a}, {r}{b}, {r}{c}"));
    }
    for name in [
        "vabs", "vneg", "vsqrt", "vcmp", "vcmpe", "vrinta", "vrintn", "vrintp", "vrintm", "vrintx",
        "vrintr", "vrintz",
    ] {
        cases.push(format!("{name}.f{bits} {r}{a}, {r}{b}"));
    }
    for name in ["vcmp", "vcmpe"] {
        cases.push(format!("{name}.f{bits} {r}{a}, #0"));
    }
    for s in ["s", "u"] {
        for name in ["vcvt", "vcvtr", "vcvta", "vcvtn", "vcvtp", "vcvtm"] {
            cases.push(format!("{name}.{s}32.f{bits} s{a}, {r}{b}"));
        }
        cases.push(format!("vcvt.f{bits}.{s}32 {r}{a}, s{b}"));
        for size in [16, 32] {
            let fixed = format!("{s}{size}");
            let fp = format!("f{bits}");
            for (dst, src) in [(&fixed, &fp), (&fp, &fixed)] {
                for frac in [1, 11, size] {
                    cases.push(format!("vcvt.{dst}.{src} {r}{a}, {r}{a}, #{frac}"));
                }
            }
        }
    }
    for imm in ["-3.875", "0.125", "1.0", "31.0"] {
        cases.push(format!("vmov.f{bits} {r}{a}, #{imm}"));
    }
    if bits != 16 {
        for name in ["vcvtt", "vcvtb"] {
            cases.push(format!("{name}.f16.f{bits} s{a}, {r}{b}"));
            cases.push(format!("{name}.f{bits}.f16 {r}{a}, s{b}"));
        }
        cases.push(format!("vmov.f{bits} {r}{a}, {r}{b}"));
    }
    cases
}

fn all_a() -> Vec<String> {
    let mut cases = Vec::new();
    for (a, b, c) in [(0, 1, 2), (15, 17, 14), (31, 28, 29)] {
        for size in [16, 32, 64] {
            cases.extend(scalar(size, a, b, c));
        }
        for name in ["vmovx.f16", "vins.f16", "vcvtb.bf16.f32", "vcvtt.bf16.f32"] {
            cases.push(format!("{name} s{a}, s{b}"));
        }
        cases.push(format!("vcvt.f32.f64 s{a}, d{b}"));
        cases.push(format!("vcvt.f64.f32 d{a}, s{b}"));
        cases.push(format!("vjcvt.s32.f64 s{a}, d{b}"));
        for (reg, suffix, unit) in [('s', ".16", 2), ('s', "", 4), ('d', "", 4)] {
            for d in [-255, -1, 0, 1, 255] {
                for name in ["vldr", "vstr"] {
                    cases.push(format!("{name}{suffix} {reg}{a}, [r4, #{}]", d * unit));
                }
                cases.push(format!("vldr{suffix} {reg}{a}, [pc, #{}]", d * unit));
            }
        }
        for suffix in [".f16", ""] {
            cases.push(format!("vmov{suffix} r3, s{a}"));
            cases.push(format!("vmov{suffix} s{a}, r3"));
        }
        cases.push(format!("vmov r7, r8, d{a}"));
        cases.push(format!("vmov d{a}, r7, r8"));
        for size in [8, 16, 32] {
            for n in 0..64 / size {
                cases.push(format!("vmov.{size} d{a}[{n}], r8"));
                if size == 32 {
                    cases.push(format!("vmov.32 r8, d{a}[{n}]"));
                } else {
                    for s in ["u", "s"] {
                        cases.push(format!("vmov.{s}{size} r8, d{a}[{n}]"));
                    }
                }
            }
            cases.push(format!("vdup.{size} d{a}, r4"));
            cases.push(format!("vdup.{size} q{}, r4", a / 2));
        }
    }
    for s in [0, 1, 15, 30] {
        cases.push(format!("vmov r2, r3, s{s}, s{}", s + 1));
        cases.push(format!("vmov s{s}, s{}, r2, r3", s + 1));
    }
    for reg in ["fpsid", "fpscr", "fpexc", "mvfr0", "mvfr1", "mvfr2"] {
        cases.push(format!("vmrs r2, {reg}"));
        if !reg.starts_with("mvfr") {
            cases.push(format!("vmsr {reg}, r2"));
        }
    }
    cases.push("vmrs apsr_nzcv, fpscr".into());
    for (family, list) in [
        ("v", "{s0-s31}"),
        ("v", "{s3-s11}"),
        ("v", "{d16-d31}"),
        ("v", "{d3-d11}"),
        ("f", "{d0-d15}"),
        ("f", "{d3-d11}"),
    ] {
        for op in ["ldm", "stm"] {
            for (mode, writeback) in [("ia", ""), ("ia", "!"), ("db", "!")] {
                let suffix = if family == "f" { "x" } else { "" };
                cases.push(format!("{family}{op}{mode}{suffix} r7{writeback}, {list}"));
            }
        }
    }
    cases.extend(
        [
            "vpush {d8-d15}",
            "vpop {d8-d15}",
            "vpush {s3-s20}",
            "vpop {s3-s20}",
        ]
        .map(String::from),
    );
    cases
}
fn verify(p: Profile, triple: &str, features: &str, lines: &[String]) -> (usize, usize) {
    let raw = llvm(triple, features, lines);
    let mut source = Vec::new();
    let mut forms = BTreeSet::new();
    let mut state = State::default();
    let mut count = 0;
    let mut ip = 0u64;
    for (word, s) in raw.iter().zip(lines) {
        let (i, next) = decode(p, word, ip, state, true)
            .unwrap_or_else(|e| panic!("{triple} {s} {word:02x?} {e:?}"));
        assert!(i.available, "{triple} {s} {i:?}");
        let mut line = String::new();
        format(&i, Default::default(), &mut line).unwrap();
        source.push(line);
        let mut out = [0; 4];
        let n = encode(&i, ip, &mut out).unwrap();
        assert_eq!(&out[..n], word, "{triple} {s}");
        if word.len() == 4 {
            let op = Op::of(&i).unwrap();
            assert_eq!(Op::from_code(i.code), Some(op));
            let rebuilt = if p.mode == 16 {
                vfp::assemble_thumb(p, ip, state, op, i.operands())
            } else {
                vfp::assemble(
                    p,
                    ip,
                    if condition(&i).is_some() {
                        Condition32::Ne
                    } else {
                        Condition32::Al
                    },
                    op,
                    i.operands(),
                )
            }
            .unwrap_or_else(|e| panic!("{triple} {s} {e:?}"));
            assert_eq!(rebuilt.effects, i.effects);
            assert_eq!(rebuilt.operands, i.operands);
            assert_eq!(rebuilt.modifiers, i.modifiers);
            assert_eq!(encode(&rebuilt, ip, &mut out), Ok(4));
            assert_eq!(&out, word.as_slice(), "{triple} {s}");
            assert!(simd::effects(&i).is_some());
            forms.insert(i.code);
            count += 1;
        }
        ip += word.len() as u64;
        state = next;
    }
    assert_eq!(state, State::default());
    let rebuilt = llvm(triple, features, &source);
    for (((a, b), input), rendered) in raw.iter().zip(&rebuilt).zip(lines).zip(&source) {
        assert_eq!(a, b, "{triple} {input} printed as {rendered}");
    }
    println!(
        "{triple} {features} {count} words in {} forms with {} IT prefixes",
        forms.len(),
        lines.len() - count
    );
    (count, forms.len())
}

#[test]
#[ignore = "Requires LLVM MC for A-profile with full FP16 and BF16"]
fn llvm_vfp() {
    for (p, triple) in [
        (A32, "armv8.9a"),
        (A32.with_options(BIG_ENDIAN), "armebv8.9a"),
        (THUMB, "thumbv8.9a"),
        (THUMB.with_options(BIG_ENDIAN), "thumbebv8.9a"),
    ] {
        let mut lines = all_a();
        for s in [
            "vaddne.f32 s1,s2,s3",
            "vnegne.f64 d0,d15",
            "vcmpne.f64 d3,#0",
            "vldrne s2,[r4,#32]",
            "vmsrne fpscr,r2",
            "vmlane.f64 d2,d4,d16",
            "vpushne {d2,d3}",
            "vpopne {s2,s3}",
            "vcvtbne.f16.f32 s1,s3",
        ] {
            if p.mode == 16 {
                lines.push("it ne".into());
            }
            lines.push(s.into());
        }
        assert_eq!(
            verify(
                p.with_options(p.options | FULL),
                triple,
                "+neon,+fullfp16,+bf16",
                &lines
            ),
            (1084, 240)
        );
    }
}

#[test]
#[ignore = "Requires LLVM MC for Thumb Mainline and MVE"]
fn llvm_vfp_m() {
    for (endian, triple) in [
        (0, "thumbv8.1m.main-none-eabi"),
        (BIG_ENDIAN, "thumbebv8.1m.main-none-eabi"),
    ] {
        for (options, attrs) in [
            (M_FP, "+fp-armv8sp"),
            (M_FP64, "+fp-armv8"),
            (MVE, "+mve"),
            (MVE | M_FP | FP16, "+mve.fp"),
            (MVE | M_FP64 | FP16, "+mve.fp,+fp64"),
        ] {
            let mut cases = Vec::new();
            if options & (M_FP | M_FP64) != 0 {
                cases.extend(scalar(32, 3, 7, 9));
            }
            if options & M_FP64 != 0 {
                cases.extend(scalar(64, 3, 7, 9));
            }
            if options & FP16 != 0 {
                cases.extend(scalar(16, 3, 7, 9));
            }
            for s in [
                "vmov s1,r2",
                "vmov r7,s5",
                "vmrs r1,fpscr",
                "vmrs apsr_nzcv,fpscr",
                "vmsr fpscr,r2",
                "vldr d7,[r2,#32]",
                "vstr s30,[r4,#-16]",
                "vpush {d8-d15}",
                "vpop {d8-d15}",
                "vldmia r5!,{s0-s31}",
                "fldmiax r0, {d0}",
                "fldmiax r4!, {d2-d5}",
                "fldmdbx r0!, {d0}",
                "fstmiax r0, {d0}",
                "fstmiax r8!, {d15}",
                "fstmdbx r9!, {d0-d15}",
                "vmov r2,r3,d15",
                "vmov s1,s2,r3,r5",
            ] {
                cases.push(s.into());
            }
            if options & MVE != 0 {
                for s in [
                    "vmov.f16 s3,r2",
                    "vmov.f16 r2,s3",
                    "vmov.f32 s1,s2",
                    "vmov.f64 d3,d4",
                    "vldr.16 s7,[pc,#-22]",
                    "vstr.16 s31,[r2,#510]",
                ] {
                    cases.push(s.into());
                }
                for size in [8, 16, 32] {
                    cases.push(format!("vdup.{size} q7, r2"));
                    for n in 0..128 / size {
                        cases.push(format!("vmov.{size} q7[{n}], r8"));
                        if size == 32 {
                            cases.push(format!("vmov.32 r8, q7[{n}]"));
                        } else {
                            for s in ["u", "s"] {
                                cases.push(format!("vmov.{s}{size} r8, q7[{n}]"));
                            }
                        }
                    }
                }
            } else {
                cases.extend(["vmov.32 d3[1],r4", "vmov.32 r3,d1[0]"].map(String::from));
            }
            let expected = match options {
                M_FP => (100, 80),
                M_FP64 => (180, 141),
                MVE => (107, 34),
                _ if options & M_FP64 == 0 => (262, 150),
                _ => (342, 210),
            };
            assert_eq!(
                verify(
                    THUMB.with_options(endian | M_PROFILE | options),
                    triple,
                    attrs,
                    &cases
                ),
                expected
            );
        }
    }
}
