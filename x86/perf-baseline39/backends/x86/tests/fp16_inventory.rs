//! LLVM MC byte comparison and independent text parsing.
#![cfg(all(feature = "encode", feature = "format"))]
mod llvm;
use varcha_core::{
    Syntax,
    printing::{Options, Printer},
};
use varcha_x86::*;

fn inputs() -> Vec<String> {
    let mut cases = Vec::new();
    for (r, vl) in [("xmm", 16), ("ymm", 32), ("zmm", 64)] {
        let half = if r == "zmm" { "ymm" } else { "xmm" };
        for (op, ratio) in [
            ("cvtph2psx", 2),
            ("cvtph2dq", 2),
            ("cvttph2dq", 2),
            ("cvtph2udq", 2),
            ("cvttph2udq", 2),
            ("cvtph2pd", 4),
            ("cvtph2qq", 4),
            ("cvttph2qq", 4),
            ("cvtph2uqq", 4),
            ("cvttph2uqq", 4),
            ("cvtps2phx", -2),
            ("cvtdq2ph", -2),
            ("cvtudq2ph", -2),
            ("cvtpd2ph", -4),
            ("cvtqq2ph", -4),
            ("cvtuqq2ph", -4),
        ] {
            let (dst, src, size, n, element) = match ratio {
                2 => (r, half, vl / 2, 2, "word"),
                4 => (r, "xmm", vl / 4, 2, "word"),
                -2 => (half, r, vl, 4, "dword"),
                _ => ("xmm", r, vl, 8, "qword"),
            };
            let mem = match size {
                4 => "dword",
                8 => "qword",
                16 => "xmmword",
                32 => "ymmword",
                _ => "zmmword",
            };
            let args = format!("v{op} {dst}30{{k3}}{{z}}");
            cases.push(format!("{args},{src}27"));
            if r == "zmm" {
                let rc = if op.starts_with("cvtt") || matches!(op, "cvtph2pd" | "cvtph2psx") {
                    "sae"
                } else {
                    "rd-sae"
                };
                cases.push(format!("{args},{src}27,{{{rc}}}"));
            }
            for d in [-129, -128, 127, 128] {
                cases.push(format!("{args},{mem} ptr [r13+r11*2{:+}]", d * size));
                cases.push(format!(
                    "{args},{element} ptr [r13{:+}]{{1to{}}}",
                    d * n,
                    size / n
                ));
            }
        }
        let mut ops = vec![
            "add",
            "sub",
            "mul",
            "div",
            "max",
            "min",
            "scalef",
            "sqrt",
            "getexp",
            "rcp",
            "rsqrt",
            "fmaddc",
            "fcmaddc",
            "fmulc",
            "fcmulc",
            "cvtph2w",
            "cvtph2uw",
            "cvttph2w",
            "cvttph2uw",
            "cvtw2ph",
            "cvtuw2ph",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
        for order in ["132", "213", "231"] {
            for kind in ["fmadd", "fmsub", "fnmadd", "fnmsub", "fmaddsub", "fmsubadd"] {
                ops.push(format!("{kind}{order}"));
            }
        }
        for op in ops {
            for scalar in [false, true] {
                let conversion = op.starts_with("cvt");
                if scalar
                    && (r != "xmm" || conversion || op.contains("addsub") || op.contains("subadd"))
                {
                    continue;
                }
                let suffix = if conversion {
                    ""
                } else if scalar {
                    "sh"
                } else {
                    "ph"
                };
                let mut args = format!("v{op}{suffix} {r}28{{k2}}{{z}}");
                if !conversion
                    && (scalar || !matches!(op.as_str(), "sqrt" | "getexp" | "rcp" | "rsqrt"))
                {
                    args.push_str(&format!(",{r}24"));
                }
                cases.push(format!("{args},{r}17"));
                if (r == "zmm" || scalar) && !matches!(op.as_str(), "rcp" | "rsqrt") {
                    if op.starts_with("cvtt") || matches!(op.as_str(), "min" | "max" | "getexp") {
                        cases.push(format!("{args},{r}26,{{sae}}"));
                    } else {
                        for rc in ["rn", "rd", "ru", "rz"] {
                            cases.push(format!("{args},{r}26,{{{rc}-sae}}"));
                        }
                    }
                }
                let (n, elem) = if op.ends_with('c') {
                    (4, "dword")
                } else {
                    (2, "word")
                };
                let (size, mem) = if scalar {
                    (n, elem.to_owned())
                } else {
                    (vl, format!("{r}word"))
                };
                for d in [-128, 127, 128] {
                    cases.push(format!("{args},{mem} ptr [r13+r11*2{:+}]", size * d));
                    if !scalar {
                        cases.push(format!(
                            "{args},{elem} ptr [r13{:+}]{{1to{}}}",
                            n * d,
                            vl / n
                        ));
                    }
                }
            }
        }
    }
    for (op, mem, rc) in [
        ("cvtss2sh", "dword", "rn-sae"),
        ("cvtsd2sh", "qword", "rz-sae"),
        ("cvtsh2ss", "word", "sae"),
        ("cvtsh2sd", "word", "sae"),
    ] {
        cases.push(format!("v{op} xmm17{{k1}},xmm29,xmm28,{{{rc}}}"));
        cases.push(format!("v{op} xmm17{{k3}}{{z}},xmm29,{mem} ptr [r13+64]"));
    }
    for (reg, mem) in [("r13d", "dword"), ("r12", "qword")] {
        cases.push(format!("vmovw {reg}, xmm21"));
        cases.push(format!("vmovw xmm21, {reg}"));
        for op in ["cvtsi2sh", "cvtusi2sh"] {
            cases.push(format!("v{op} xmm17,xmm31,{{ru-sae}},{reg}"));
            cases.push(format!("v{op} xmm17,xmm31,{mem} ptr [r14+56]"));
        }
        for op in ["cvtsh2si", "cvtsh2usi", "cvttsh2si", "cvttsh2usi"] {
            let rc = if op.starts_with("cvtt") {
                "sae"
            } else {
                "rn-sae"
            };
            cases.push(format!("v{op} {reg},xmm24,{{{rc}}}"));
            cases.push(format!("v{op} {reg},word ptr [r14-256]"));
        }
    }
    for op in ["vcomish", "vucomish"] {
        cases.push(format!("{op} xmm22,xmm27,{{sae}}"));
        cases.push(format!("{op} xmm22,word ptr [r14+254]"));
    }
    for line in [
        "vmovsh xmm30{k4},xmm11,xmm19",
        "vmovsh xmm30{k4},word ptr [r13-256]",
        "vmovsh word ptr [r12+254]{k2},xmm28",
        "vmovw xmm17,word ptr [r13-256]",
        "vmovw word ptr [r14+254],xmm22",
    ] {
        cases.push(line.into());
    }
    cases
}

#[test]
#[ignore = "Requires llvm-mc on PATH with AVX-512 FP16"]
fn llvm_fp16_inventory() {
    let lines = inputs();
    assert_eq!(lines.len(), 1644);
    let expected = llvm::assemble(&lines, Syntax::Intel);
    let mut forms = std::collections::BTreeSet::new();
    for syntax in [Syntax::Intel, Syntax::Gas] {
        let mut printed = Vec::new();
        let mut literal = Vec::new();
        let mut canonical = expected.clone();
        for (src, b) in lines.iter().zip(&expected) {
            let (i, _) =
                decode_fields(DEFAULT, b, 0, true).unwrap_or_else(|e| panic!("{src}: {e:?}"));
            assert_eq!(i.bytes, b, "{src}");
            assert_eq!(i.code >> 30, 3, "{src}");
            forms.insert(i.code);
            let mut out = [0; 15];
            let n = encode(&i, 0, &mut out).unwrap();
            assert_eq!(&out[..n], b, "{src}");
            let mut text = String::new();
            format(&i, syntax, &mut text).unwrap();
            if i.mnemonic == "vmovw" && b[2] & 0x80 != 0 {
                // LLVM accepts a register spelling that preserves W=1.
                // GNU as needs the architectural GPR32 spelling (W=0).
                let mut exact = String::new();
                let opts = Options {
                    syntax,
                    no_aliases: true,
                    ..Options::default()
                };
                render(&i, &mut Printer::new(&mut exact, opts, None, None)).unwrap();
                literal.push((exact, b.clone()));
                canonical[printed.len()][2] &= 0x7f;
            }
            printed.push(text);
        }
        assert_eq!(literal.len(), 2);
        let (source, bytes): (Vec<_>, Vec<_>) = literal.into_iter().unzip();
        assert_eq!(llvm::assemble(&source, syntax), bytes);
        for (n, result) in llvm::assemble(&printed, syntax).iter().enumerate() {
            assert_eq!(
                result, &canonical[n],
                "{} printed as {}",
                lines[n], printed[n]
            );
        }
        assert_eq!(forms.len(), 217); // LLVM selects MOVSH 10 for all-register operands.
        println!(
            "{} lines across {} IDs matched LLVM MC for {syntax:?}",
            lines.len(),
            forms.len()
        );
    }
}
