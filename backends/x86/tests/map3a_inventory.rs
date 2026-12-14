//! LLVM MC supplies independent encodings and checks both formatted syntaxes.
#![cfg(all(feature = "encode", feature = "format"))]
mod llvm;
use varcha_core::Syntax;
use varcha_x86::{DEFAULT, decode_fields, encode, format};

fn inputs() -> Vec<String> {
    let mut cases = Vec::new();
    for op in [
        "palignr",
        "roundps",
        "roundpd",
        "roundss",
        "roundsd",
        "blendps",
        "blendpd",
        "pblendw",
        "insertps",
        "dpps",
        "dppd",
        "mpsadbw",
        "pclmulqdq",
        "gf2p8affineqb",
        "gf2p8affineinvqb",
        "pcmpestrm",
        "pcmpestri",
        "pcmpistrm",
        "pcmpistri",
        "aeskeygenassist",
    ] {
        cases.push(format!("{op} xmm12,xmm9,163"));
        let size = match op {
            "roundss" | "insertps" => "dword",
            "roundsd" => "qword",
            _ => "xmmword",
        };
        cases.push(format!("{op} xmm10,{size} ptr [r13+rax*8+32],237"));
        for r in ["xmm", "ymm"] {
            if r == "ymm"
                && matches!(
                    op,
                    "roundss"
                        | "roundsd"
                        | "insertps"
                        | "dppd"
                        | "pcmpestrm"
                        | "pcmpestri"
                        | "pcmpistrm"
                        | "pcmpistri"
                        | "aeskeygenassist"
                )
            {
                continue;
            }
            let unary = matches!(
                op,
                "roundps"
                    | "roundpd"
                    | "pcmpestrm"
                    | "pcmpestri"
                    | "pcmpistrm"
                    | "pcmpistri"
                    | "aeskeygenassist"
            );
            let args = if unary {
                format!("{r}11")
            } else {
                format!("{r}13,{r}15")
            };
            let size = if r == "ymm" { "ymmword" } else { size };
            cases.push(format!("v{op} {args},{r}9,163"));
            cases.push(format!("v{op} {args},{size} ptr [r14+rax*4-128],5"));
        }
    }
    for op in ["shiftr", "shiftl"] {
        for bits in ["b", "w", "d", "q"] {
            cases.push(format!("k{op}{bits} k7,k2,35"));
        }
    }
    for op in [
        "sha1rnds4 xmm10,xmm9,5",
        "palignr mm1,mm5,7",
        "palignr mm3,qword ptr [r11],99",
        "hreset 1",
        "rorx r13,r10,5",
        "rorx r9d,dword ptr [r13+4],31",
        "vsm3rnds2 xmm10,xmm12,xmm7,31",
        "vperm2f128 ymm14,ymm9,ymm3,145",
        "vperm2i128 ymm13,ymm14,ymmword ptr [r15],124",
    ] {
        cases.push(op.into());
    }
    for (pre, reg) in [("", "xmm10"), ("v", "xmm11"), ("v", "xmm26")] {
        for (suffix, src, size) in [
            ("b", "r14d", "byte"),
            ("d", "r13d", "dword"),
            ("q", "r13", "qword"),
        ] {
            let args = if pre.is_empty() {
                reg.to_owned()
            } else {
                format!("{reg},xmm9")
            };
            cases.push(format!("{pre}pinsr{suffix} {args},{src},3"));
            cases.push(format!("{pre}pinsr{suffix} {args},{size} ptr [r12-128],3"));
            cases.push(format!("{pre}pextr{suffix} {src},{reg},3"));
            cases.push(format!("{pre}pextr{suffix} {size} ptr [r12-128],{reg},3"));
        }
        cases.push(format!("{pre}pextrw word ptr [r13-256],{reg},2"));
        cases.push(format!("{pre}extractps dword ptr [r13-512],{reg},2"));
    }
    for r in ["xmm", "ymm"] {
        for op in ["vblendvps", "vblendvpd", "vpblendvb"] {
            cases.push(format!("{op} {r}8,{r}13,{r}12,{r}9"));
            cases.push(format!("{op} {r}8,{r}13,{r}word ptr [r12-8],{r}9"));
        }
        for op in ["vpermil2ps", "vpermil2pd"] {
            cases.push(format!("{op} {r}8,{r}13,{r}12,{r}9,7"));
            cases.push(format!("{op} {r}8,{r}13,{r}word ptr [r12-8],{r}9,3"));
            cases.push(format!("{op} {r}8,{r}13,{r}10,{r}word ptr [r12-8],1"));
        }
        for op in ["fmadd", "fmsub", "fnmadd", "fnmsub", "fmaddsub", "fmsubadd"] {
            for shape in ["ps", "pd", "ss", "sd"] {
                let size = match shape {
                    "ss" | "sd" if r == "ymm" || op.len() > 7 => continue,
                    "ss" => "dword",
                    "sd" => "qword",
                    _ if r == "ymm" => "ymmword",
                    _ => "xmmword",
                };
                cases.push(format!("v{op}{shape} {r}10,{r}11,{r}12,{r}13"));
                cases.push(format!("v{op}{shape} {r}10,{r}11,{size} ptr [r13+8],{r}12"));
                cases.push(format!("v{op}{shape} {r}10,{r}11,{r}12,{size} ptr [r13+8]"));
            }
        }
        cases.push(format!("vpermilps {r}10,{r}11,91"));
        cases.push(format!("vpermilpd {r}10,{r}11,91"));
        cases.push(format!("vpblendd {r}10,{r}11,{r}12,91"));
        cases.push(format!("vcvtps2ph xmm9,{r}11,3"));
    }
    for kind in ["i", "f"] {
        cases.push(format!("vinsert{kind}128 ymm11,ymm10,xmm12,1"));
        cases.push(format!("vextract{kind}128 xmm11,ymm12,1"));
        for (s, r, sub, scale) in [
            ("32x4", "ymm", "xmm", 16),
            ("64x2", "ymm", "xmm", 16),
            ("32x4", "zmm", "xmm", 16),
            ("64x2", "zmm", "xmm", 16),
            ("32x8", "zmm", "ymm", 32),
            ("64x4", "zmm", "ymm", 32),
        ] {
            cases.push(format!(
                "vinsert{kind}{s} {r}20{{k2}}{{z}}, {r}18,{sub}27,1"
            ));
            cases.push(format!("vextract{kind}{s} {sub}20{{k3}}, {r}27,1"));
            for disp in [-129, -128, 127, 128] {
                cases.push(format!(
                    "vinsert{kind}{s} {r}21{{k1}},{r}17,{sub}word ptr [r13{:+}],3",
                    scale * disp
                ));
                cases.push(format!(
                    "vextract{kind}{s} {sub}word ptr [r13{:+}]{{k5}},{r}21,1",
                    scale * disp
                ));
            }
        }
    }
    for (r, vl) in [("xmm", 16), ("ymm", 32), ("zmm", 64)] {
        let half = if r == "zmm" { "ymm" } else { "xmm" };
        let size = match r {
            "xmm" => "qword",
            "ymm" => "xmmword",
            _ => "ymmword",
        };
        cases.push(format!("vcvtps2ph {half}23{{k3}}{{z}},{r}31,4"));
        cases.push(format!(
            "vcvtps2ph {size} ptr [r13-{}]{{k3}},{r}31,4",
            vl * 64
        ));
        cases.push(format!("vpclmulqdq {r}19,{r}20,{r}27,1"));
        for op in ["vpalignr", "vdbpsadbw", "vpshldw", "vpshrdw"] {
            cases.push(format!("{op} {r}19{{k4}}, {r}31,{r}24,12"));
        }
        for op in ["vpcmpb", "vpcmpub", "vpcmpw", "vpcmpuw"] {
            cases.push(format!("{op} k7{{k3}}, {r}23, {r}18,2"));
        }
        for (op, bytes) in [
            ("valignd", 4),
            ("valignq", 8),
            ("vpermilps", 4),
            ("vpermilpd", 8),
            ("vpermq", 8),
            ("vpermpd", 8),
            ("vshuff32x4", 4),
            ("vshuff64x2", 8),
            ("vshufi32x4", 4),
            ("vshufi64x2", 8),
            ("vpternlogd", 4),
            ("vpternlogq", 8),
            ("vpcmpd", 4),
            ("vpcmpud", 4),
            ("vpcmpq", 8),
            ("vpcmpuq", 8),
            ("vpshldd", 4),
            ("vpshldq", 8),
            ("vpshrdd", 4),
            ("vpshrdq", 8),
            ("vgf2p8affineqb", 8),
            ("vgf2p8affineinvqb", 8),
        ] {
            if r == "xmm" && (op.starts_with("vshuf") || matches!(op, "vpermq" | "vpermpd")) {
                continue;
            }
            if r == "ymm" && matches!(op, "vpermq" | "vpermpd") {
                cases.push(format!("{op} ymm9,ymm10,91"));
            }
            let args = if op.starts_with("vpcmp") {
                format!("k4{{k6}},{r}20")
            } else if op.starts_with("vperm") {
                format!("{r}22{{k3}}")
            } else {
                format!("{r}22{{k3}}{{z}},{r}19")
            };
            let element = if bytes == 4 { "dword" } else { "qword" };
            cases.push(format!("{op} {args},{r}30,7"));
            for d in [-129, -128, 127, 128] {
                cases.push(format!("{op} {args},{r}word ptr [r13+r11*2{:+}],5", d * vl));
                cases.push(format!(
                    "{op} {args},{element} ptr [r13+r11*2{:+}]{{1to{}}},5",
                    d * bytes,
                    vl / bytes
                ));
            }
        }
        for op in [
            "rndscale", "getmant", "fixupimm", "range", "reduce", "fpclass", "cmp",
        ] {
            for (s, elem, n) in [
                ("ps", "dword", 4),
                ("pd", "qword", 8),
                ("ph", "word", 2),
                ("ss", "dword", 4),
                ("sd", "qword", 8),
                ("sh", "word", 2),
            ] {
                let scalar = s.starts_with('s');
                if scalar && r != "xmm"
                    || n == 2 && matches!(op, "fixupimm" | "range")
                    || n != 2 && op == "cmp"
                {
                    continue;
                }
                let mut args = if matches!(op, "fpclass" | "cmp") {
                    "k5{k4}".to_owned()
                } else {
                    format!("{r}18{{k3}}{{z}}")
                };
                if matches!(op, "fixupimm" | "range" | "cmp") || scalar && op != "fpclass" {
                    args.push_str(&format!(",{r}22"));
                }
                let instruction = format!("v{op}{s} {args}");
                cases.push(format!("{instruction},{r}31,13"));
                if (r == "zmm" || scalar) && op != "fpclass" {
                    cases.push(format!("{instruction},{r}30,{{sae}},11"));
                }
                let (size, scale) = if scalar {
                    (elem.to_owned(), n)
                } else {
                    (format!("{r}word"), vl)
                };
                for d in [-128, 127, 128] {
                    cases.push(format!("{instruction},{size} ptr [r13{:+}],11", d * scale));
                    if !scalar {
                        cases.push(format!(
                            "{instruction},{elem} ptr [r13{:+}]{{1to{}}},11",
                            d * n,
                            vl / n
                        ));
                    }
                }
            }
        }
    }
    cases.push("vcvtps2ph ymm22{k4},zmm20,{sae},56".into());
    cases.push("vinsertps xmm26,xmm22,xmm29,33".into());
    cases
}

#[test]
#[ignore = "Requires llvm-mc on PATH with AVX-512 FP16, FMA4 and SM3"]
fn llvm_map3a_inventory() {
    let lines = inputs();
    assert_eq!(lines.len(), 1443);
    let expected = llvm::assemble(&lines, Syntax::Intel);
    let mut forms = std::collections::BTreeSet::new();
    for syntax in [Syntax::Intel, Syntax::Gas] {
        let mut printed = Vec::new();
        for (src, b) in lines.iter().zip(&expected) {
            let (i, _) =
                decode_fields(DEFAULT, b, 0, true).unwrap_or_else(|e| panic!("{src}: {e:?}"));
            assert_eq!(i.bytes, b, "{src}");
            assert_eq!(i.code >> 30, 2, "{src}");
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
        assert_eq!(forms.len(), 366);
        println!(
            "{} lines across {} IDs matched LLVM MC for {syntax:?}",
            lines.len(),
            forms.len()
        );
    }
}
