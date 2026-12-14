//! Independent LLVM MC parser, encoder and round trips for additional EVEX families.
#![cfg(all(feature = "encode", feature = "format"))]
mod llvm;
use std::collections::BTreeSet;
use varcha_core::Syntax;
use varcha_x86::*;

fn inputs() -> Vec<String> {
    let mut cases = Vec::new();
    for (r, wide, mem, short_mem, vl) in [
        ("xmm", "xmm", "xmmword", "qword", 16),
        ("ymm", "xmm", "ymmword", "xmmword", 32),
        ("zmm", "ymm", "zmmword", "ymmword", 64),
    ] {
        for ext in ["dd", "dq", "qd", "qq", "dps", "dpd", "qps", "qpd"] {
            let qword = ext.ends_with('q') || ext.ends_with("pd");
            let index64 = ext.starts_with('q');
            let idx = if !index64 && qword { wide } else { r };
            let data = if index64 && !qword { wide } else { r };
            let op = if ext.len() == 2 { "vp" } else { "v" };
            let m = if qword { "qword" } else { "dword" };
            let disp = if qword { 1016 } else { 508 };
            for index in [4, 12, 20, 28] {
                cases.push(format!(
                    "{op}gather{ext} {data}30{{k3}},{m} ptr [r13+{idx}{index}*4+{disp}]"
                ));
                cases.push(format!(
                    "{op}scatter{ext} {m} ptr [r13+{idx}{index}*4-{}]{{k7}},{data}30",
                    disp + if qword { 8 } else { 4 }
                ));
            }
        }
        for ext in ["aesenc", "aesenclast", "aesdec", "aesdeclast", "gf2p8mulb"] {
            cases.push(format!("v{ext} {r}19,{r}22,{r}28"));
            cases.push(format!("v{ext} {r}19,{r}22,{mem} ptr [r14+{}]", 127 * vl));
        }
        for ext in ["d", "q"] {
            cases.push(format!("vp2intersect{ext} k6,{r}30,{r}21"));
            cases.push(format!(
                "vp2intersect{ext} k6,{r}30,{mem} ptr [r13+{}]",
                127 * vl
            ));
        }
        for op in [
            "psrlw", "psraw", "psllw", "prord", "prorq", "prold", "prolq", "psrld", "psrad",
            "psraq", "pslld", "psrlq", "psrldq", "psllq", "pslldq",
        ] {
            let mask = if op.ends_with("dq") { "" } else { "{k3}{z}" };
            cases.push(format!("v{op} {r}26{mask},{r}19,0xf1"));
            cases.push(format!(
                "v{op} {r}26{mask},{mem} ptr [r12-{}],0x81",
                128 * vl
            ));
            if !op.ends_with("dq") && !op.ends_with('w') {
                let (m, k) = if op.ends_with('q') {
                    ("qword", 8)
                } else {
                    ("dword", 4)
                };
                cases.push(format!(
                    "v{op} {r}26{mask},{m} ptr [r14+{}]{{1to{}}},0xff",
                    127 * k,
                    vl / k
                ));
            }
        }
        for ext in ["ps", "pd"] {
            cases.push(format!("vcmp{ext} k3{{k2}},{r}30,{r}21,17"));
            cases.push(format!("vshuf{ext} {r}19{{k2}},{r}22,{r}28,23"));
        }
        for op in [
            "cvttps2udq",
            "cvttpd2udq",
            "cvttps2uqq",
            "cvttpd2uqq",
            "cvtps2udq",
            "cvtpd2udq",
            "cvtps2uqq",
            "cvtpd2uqq",
            "cvttps2qq",
            "cvttpd2qq",
            "cvtudq2pd",
            "cvtuqq2pd",
            "cvtudq2ps",
            "cvtuqq2ps",
            "cvtps2qq",
            "cvtpd2qq",
        ] {
            let narrow = op.contains("pd2udq") || op == "cvtuqq2ps";
            let widen = op.contains("ps2uqq") || op.contains("ps2qq") || op == "cvtudq2pd";
            let dst = if narrow { wide } else { r };
            let src = if widen { wide } else { r };
            let width = if widen { short_mem } else { mem };
            let b = if op.contains("pd2") || op.contains("uqq2") {
                8
            } else {
                4
            };
            let m = if b == 4 { "dword" } else { "qword" };
            let tuple = if widen { vl / 2 } else { vl };
            cases.push(format!("v{op} {dst}17{{k1}},{src}22"));
            cases.push(format!(
                "v{op} {dst}17{{k1}}{{z}},{width} ptr [r13+{}]",
                tuple * 127
            ));
            cases.push(format!(
                "v{op} {dst}17{{k1}},{m} ptr [r13-{}]{{1to{}}}",
                128 * b,
                tuple / b
            ));
        }
        for op in ["movsldup", "movshdup", "movddup"] {
            cases.push(format!("v{op} {r}28{{k2}}, {r}21"));
        }
        for op in ["movntps", "movntpd", "movntdq"] {
            cases.push(format!("v{op} {mem} ptr [r12-{}], {r}21", 128 * vl));
        }
    }
    for op in [
        "vp4dpwssd",
        "vp4dpwssds",
        "v4fmaddps",
        "v4fnmaddps",
        "v4fmaddss",
        "v4fnmaddss",
    ] {
        let r = if op.ends_with("ss") { "xmm" } else { "zmm" };
        cases.push(format!(
            "{op} {r}22{{k7}}{{z}},{r}16,xmmword ptr [r14+2032]"
        ));
    }
    for op in [
        "exp2ps",
        "exp2pd",
        "rcp28ps",
        "rcp28pd",
        "rsqrt28ps",
        "rsqrt28pd",
    ] {
        cases.push(format!("v{op} zmm22{{k4}},zmm16,{{sae}}"));
        cases.push(format!("v{op} zmm22{{k4}},zmmword ptr [r13+8128]"));
    }
    for op in ["rcp28ss", "rcp28sd", "rsqrt28ss", "rsqrt28sd"] {
        cases.push(format!("v{op} xmm25{{k3}},xmm21,xmm19,{{sae}}"));
    }
    for op in ["movlps", "movhps", "movlpd", "movhpd"] {
        cases.push(format!("v{op} xmm30,xmm17,qword ptr [r14+1016]"));
        cases.push(format!("v{op} qword ptr [r14+1016],xmm30"));
    }
    for ext in ["ss", "sd"] {
        cases.push(format!("vcmp{ext} k3{{k2}},xmm30,xmm21,{{sae}},17"));
        for x in ["si", "usi"] {
            for (reg, m) in [("r15d", "dword"), ("r15", "qword")] {
                cases.push(format!("vcvt{x}2{ext} xmm23,xmm25,{m} ptr [r12+56]"));
                if ext == "ss" || reg == "r15" {
                    cases.push(format!("vcvt{x}2{ext} xmm23,xmm25,{{ru-sae}},{reg}"));
                }
                cases.push(format!("vcvt{ext}2{x} {reg},xmm25,{{rz-sae}}"));
                cases.push(format!("vcvtt{ext}2{x} {reg},xmm25,{{sae}}"));
            }
        }
    }
    for line in [
        "vmovhlps xmm31,xmm19,xmm28",
        "vmovlhps xmm31,xmm19,xmm28",
        "vpinsrw xmm19,xmm28,r14d,3",
        "vpextrw r14d,xmm19,3",
        "vmovq xmm19,r14",
        "vmovd xmm19,r14d",
        "vmovq r14,xmm19",
        "vmovd r14d,xmm19",
        "vmovq xmm17,xmm31",
        "vmovq qword ptr [r13+1016],xmm22",
        "vcmpps k3{k2},zmm30,zmm21,{sae},17",
        "vcmppd k3{k2},zmm30,zmm21,{sae},17",
    ] {
        cases.push(line.into());
    }
    cases
}
fn round_trip(lines: &[String], expected: &[Vec<u8>], syntax: Syntax) -> usize {
    let mut forms = BTreeSet::new();
    let mut printed = Vec::new();
    for (src, b) in lines.iter().zip(expected) {
        let (i, _) = decode_fields(DEFAULT, b, 0, true).unwrap_or_else(|e| panic!("{src}: {e:?}"));
        assert_eq!(i.bytes, b, "{src}");
        assert!(evex_options(&i).is_some(), "{src}");
        forms.insert(i.code);
        let mut out = [0; 15];
        let n = encode(&i, 0, &mut out).unwrap();
        assert_eq!(&out[..n], b, "{src}");
        let mut text = String::new();
        format(&i, syntax, &mut text).unwrap();
        printed.push(text);
    }
    for (n, result) in llvm::assemble(&printed, syntax).iter().enumerate() {
        assert_eq!(
            result, &expected[n],
            "{} printed as {}",
            lines[n], printed[n]
        );
    }
    println!(
        "{} lines across {} IDs matched LLVM MC for {syntax:?}",
        lines.len(),
        forms.len()
    );
    forms.len()
}

#[test]
#[ignore = "Requires llvm-mc on PATH with AVX-512"]
fn llvm_evex_inventory() {
    let lines = inputs();
    assert_eq!(lines.len(), 602);
    let expected = llvm::assemble(&lines, Syntax::Intel);
    for syntax in [Syntax::Intel, Syntax::Gas] {
        assert_eq!(round_trip(&lines, &expected, syntax), 252);
    }
    // LLVM 21.1 accepts the AVX512PF syntax only in AT&T mode.
    let mut prefetch = Vec::new();
    for op in ["gather", "scatter"] {
        for group in [0, 1] {
            for ext in ["dps", "dpd", "qps", "qpd"] {
                let idx = if ext == "dpd" { "ymm" } else { "zmm" };
                prefetch.push(format!("v{op}pf{group}{ext} 504(%r14,%{idx}20,8){{%k5}}"));
            }
        }
    }
    let expected = llvm::assemble(&prefetch, Syntax::Gas);
    assert_eq!(round_trip(&prefetch, &expected, Syntax::Gas), 16);
    // Keep these inside an Intel file with a one-instruction mode switch.
    // A following Intel sentinel verifies restoration after each line.
    let mut mixed = Vec::new();
    let mut target = Vec::new();
    for raw in expected {
        let i = decode_fields(DEFAULT, &raw, 0, true).unwrap().0;
        let mut att = String::new();
        format(&i, Syntax::Gas, &mut att).unwrap();
        mixed.push(format!(".att_syntax\n{att}\n.intel_syntax noprefix"));
        target.push(raw);
        mixed.push("mov eax, ebx".into());
        target.push(vec![0x89, 0xd8]);
    }
    assert_eq!(llvm::assemble(&mixed, Syntax::Intel), target);
}
