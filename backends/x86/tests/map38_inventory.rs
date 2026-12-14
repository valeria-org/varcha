//! LLVM MC supplies both encodings and an independent parser of our text.
#![cfg(all(feature = "encode", feature = "format"))]
mod llvm;
use varcha_core::Syntax;
use varcha_x86::{DEFAULT, decode_fields, encode, format};

fn inputs() -> Vec<String> {
    let mut cases = Vec::new();
    for op in ["pblendvb", "blendvps", "blendvpd"] {
        cases.push(format!("{op} xmm10,xmm11"));
        cases.push(format!("{op} xmm10,xmmword ptr [r13-128]"));
    }
    for op in [
        "pshufb",
        "phaddw",
        "phaddd",
        "phaddsw",
        "pmaddubsw",
        "phsubw",
        "phsubd",
        "phsubsw",
        "psignb",
        "psignw",
        "psignd",
        "pmulhrsw",
        "pmuldq",
        "pcmpeqq",
        "packusdw",
        "pcmpgtq",
        "pminsb",
        "pminsd",
        "pminuw",
        "pminud",
        "pmaxsb",
        "pmaxsd",
        "pmaxuw",
        "pmaxud",
        "pmulld",
    ] {
        cases.push(format!("{op} xmm10, xmm13"));
        cases.push(format!("{op} xmm10, xmmword ptr [r14+rax*8+32]"));
        for reg in ["xmm", "ymm"] {
            cases.push(format!("v{op} {reg}10, {reg}7, {reg}15"));
            cases.push(format!(
                "v{op} {reg}5, {reg}9, {reg}word ptr [r14+rcx*4+32]"
            ));
        }
    }
    for op in ["pabsb", "pabsw", "pabsd", "ptest", "phminposuw"] {
        cases.push(format!("{op} xmm12, xmm9"));
        cases.push(format!("v{op} xmm15, xmm9"));
    }
    for op in ["vtestps", "vtestpd"] {
        cases.push(format!("{op} ymm13, ymm9"));
        cases.push(format!("{op} xmm10, xmmword ptr [r14-4]"));
    }
    for op in ["vmaskmovps", "vmaskmovpd", "vpmaskmovd", "vpmaskmovq"] {
        for r in ["xmm", "ymm"] {
            cases.push(format!("{op} {r}10, {r}9, {r}word ptr [r14+r13*4-64]"));
            cases.push(format!("{op} {r}word ptr [r14+r13*4-64], {r}9, {r}10"));
        }
    }
    for order in ["132", "213", "231"] {
        for op in ["fmadd", "fmsub", "fnmadd", "fnmsub", "fmaddsub", "fmsubadd"] {
            for (kind, mem, bytes) in [
                ("ps", "dword", 4),
                ("pd", "qword", 8),
                ("ss", "dword", 4),
                ("sd", "qword", 8),
            ] {
                let scalar = kind.starts_with('s');
                if scalar && op.len() > 7 {
                    continue;
                }
                let mnemonic = format!("v{op}{order}{kind}");
                for (reg, vl) in [("xmm", 16), ("ymm", 32), ("zmm", 64)] {
                    if scalar && vl != 16 {
                        continue;
                    }
                    if vl != 64 {
                        cases.push(format!("{mnemonic} {reg}12, {reg}11, {reg}13"));
                        let size = if scalar {
                            mem.to_owned()
                        } else {
                            format!("{reg}word")
                        };
                        cases.push(format!("{mnemonic} {reg}8, {reg}10, {size} ptr [r13-128]"));
                    }
                    cases.push(format!("{mnemonic} {reg}31{{k1}}{{z}}, {reg}28, {reg}17"));
                    for disp in [-128, -1, 1, 127, 128] {
                        let factor = if scalar { bytes } else { vl };
                        let size = if scalar {
                            mem.to_owned()
                        } else {
                            format!("{reg}word")
                        };
                        cases.push(format!(
                            "{mnemonic} {reg}20{{k5}}, {reg}19, {size} ptr [r13+r11*4{:+}]",
                            factor * disp
                        ));
                        if !scalar {
                            cases.push(format!("{mnemonic} {reg}20{{k5}}, {reg}19, {mem} ptr [r13+r11*4{:+}]{{1to{}}}",bytes*disp,vl/bytes));
                        }
                    }
                    if scalar || vl == 64 {
                        for rc in ["rn", "rd", "ru", "rz"] {
                            cases.push(format!(
                                "{mnemonic} {reg}31{{k7}}{{z}}, {reg}18, {reg}30, {{{rc}-sae}}"
                            ));
                        }
                    }
                }
            }
        }
    }
    for (r, bytes) in [("xmm", 16), ("ymm", 32), ("zmm", 64)] {
        for op in [
            "vpshufb",
            "vpmaddubsw",
            "vpmulhrsw",
            "vpermilps",
            "vpermilpd",
            "vpsrlvw",
            "vpsravw",
            "vpsllvw",
            "vprorvd",
            "vprorvq",
            "vprolvd",
            "vprolvq",
            "vpmuldq",
            "vpackusdw",
            "vscalefps",
            "vscalefpd",
            "vpminsb",
            "vpminsd",
            "vpminsq",
            "vpminuw",
            "vpminud",
            "vpminuq",
            "vpmaxsb",
            "vpmaxsd",
            "vpmaxsq",
            "vpmaxuw",
            "vpmaxud",
            "vpmaxuq",
            "vpmulld",
            "vpmullq",
            "vpsrlvd",
            "vpsrlvq",
            "vpsravd",
            "vpsravq",
            "vpsllvd",
            "vpsllvq",
            "vpdpbusd",
            "vpdpbusds",
            "vpdpwssd",
            "vpdpwssds",
            "vdpbf16ps",
            "vpblendmd",
            "vpblendmq",
            "vblendmps",
            "vblendmpd",
            "vpblendmb",
            "vpblendmw",
            "vpshldvw",
            "vpshldvd",
            "vpshldvq",
            "vpshrdvw",
            "vpshrdvd",
            "vpshrdvq",
            "vcvtne2ps2bf16",
            "vpermi2b",
            "vpermi2w",
            "vpermi2d",
            "vpermi2q",
            "vpermi2ps",
            "vpermi2pd",
            "vpermt2b",
            "vpermt2w",
            "vpermt2d",
            "vpermt2q",
            "vpermt2ps",
            "vpermt2pd",
            "vpmultishiftqb",
            "vpermb",
            "vpermw",
            "vpmadd52luq",
            "vpmadd52huq",
            "vpermps",
            "vpermpd",
            "vpermd",
            "vpermq",
        ] {
            if bytes == 16 && matches!(op, "vpermps" | "vpermpd" | "vpermd" | "vpermq") {
                continue;
            }
            cases.push(format!("{op} {r}28{{k2}}{{z}}, {r}16, {r}30"));
            cases.push(format!(
                "{op} {r}6{{k1}}, {r}24, {r}word ptr [r12+r15*2-512]"
            ));
        }
        for op in [
            "vpcmpeqq",
            "vpcmpgtq",
            "vptestmb",
            "vptestmw",
            "vptestmd",
            "vptestmq",
            "vptestnmb",
            "vptestnmw",
            "vptestnmd",
            "vptestnmq",
            "vpshufbitqmb",
        ] {
            cases.push(format!("{op} k4{{k3}}, {r}23, {r}31"));
            cases.push(format!("{op} k2, {r}28, {r}word ptr [r13+r12*4+64]"));
        }
        for op in [
            "vpabsb",
            "vpabsw",
            "vpabsd",
            "vpabsq",
            "vgetexpps",
            "vgetexppd",
            "vplzcntd",
            "vplzcntq",
            "vrcp14ps",
            "vrcp14pd",
            "vrsqrt14ps",
            "vrsqrt14pd",
            "vpopcntb",
            "vpopcntw",
            "vpopcntd",
            "vpopcntq",
            "vpconflictd",
            "vpconflictq",
        ] {
            cases.push(format!("{op} {r}28{{k5}}{{z}}, {r}31"));
            cases.push(format!("{op} {r}6{{k2}}, {r}word ptr [r13-512]"));
        }
        for (pair, fraction) in [
            ("bw", 2),
            ("bd", 4),
            ("bq", 8),
            ("wd", 2),
            ("wq", 4),
            ("dq", 2),
        ] {
            let n = bytes / fraction;
            let source = if n == 32 { "ymm" } else { "xmm" };
            let mem = match n {
                2 => "word",
                4 => "dword",
                8 => "qword",
                16 => "xmmword",
                32 => "ymmword",
                _ => unreachable!(),
            };
            for op in ["vpmovsx", "vpmovzx"] {
                cases.push(format!("{op}{pair} {r}29{{k1}}, {source}23"));
                cases.push(format!(
                    "{op}{pair} {r}29{{k1}}{{z}}, {mem} ptr [r13-{}]",
                    128 * n
                ));
            }
            let reverse = pair.chars().rev().collect::<String>();
            for op in ["vpmov", "vpmovs", "vpmovus"] {
                cases.push(format!("{op}{reverse} {source}23{{k1}}{{z}}, {r}29"));
                cases.push(format!(
                    "{op}{reverse} {mem} ptr [r13+{}]{{k3}}, {r}29",
                    127 * n
                ));
            }
        }
        for (suffix, n) in [("b", 1), ("w", 2), ("d", 4), ("q", 8)] {
            let gpr = if n == 8 { "r13" } else { "r13d" };
            cases.push(format!("vpbroadcast{suffix} {r}28{{k3}}, {gpr}"));
            cases.push(format!("vpmovm2{suffix} {r}28, k6"));
            cases.push(format!("vpmov{suffix}2m k6, {r}28"));
            for disp in [-128, 127, 128] {
                cases.push(format!(
                    "vpcompress{suffix} {r}word ptr [r14{:+}]{{k5}}, {r}26",
                    n * disp
                ));
                cases.push(format!(
                    "vpexpand{suffix} {r}26{{k5}}{{z}}, {r}word ptr [r14{:+}]",
                    n * disp
                ));
            }
        }
    }
    cases
}

#[test]
#[ignore = "Requires llvm-mc on PATH with AVX-512 support"]
fn llvm_map38_inventory() {
    let lines = inputs();
    assert_eq!(lines.len(), 2854);
    let expected = llvm::assemble(&lines, Syntax::Intel);
    for syntax in [Syntax::Intel, Syntax::Gas] {
        let mut printed = Vec::new();
        for (src, b) in lines.iter().zip(&expected) {
            let (i, _) =
                decode_fields(DEFAULT, b, 0, true).unwrap_or_else(|e| panic!("{src}: {e:?}"));
            assert_eq!(i.bytes, b, "{src}");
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
        println!("{} cases matched LLVM MC for {syntax:?}", lines.len());
    }
}
