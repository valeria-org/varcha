//! Optional LLVM MC 21.1 checks for APX arithmetic, conditional moves,
//! extended addressing and inherited feature groups.
#![cfg(all(feature = "encode", feature = "format"))]
mod llvm;
use varcha_core::Syntax;
use varcha_x86::*;

fn cases() -> Vec<String> {
    let mut list = Vec::new();
    for cc in [
        "o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g",
    ] {
        for dst in ["r22b", "byte ptr [r24+r25*4+77]"] {
            list.push(format!("setzu{cc} {dst}"));
            list.push(format!("{{evex}} set{cc} {dst}"));
        }
        for (s, m) in [("w", "word"), ("d", "dword"), ("", "qword")] {
            let mem = format!("{m} ptr [r24+r25*2-48]");
            if s != "w" {
                list.push(format!("cmp{cc}xadd {mem},r18{s},r23{s}"));
            }
            for src in [format!("r31{s}"), mem.clone()] {
                list.push(format!("cfcmov{cc} r22{s},{src}"));
                list.push(format!("cfcmov{cc} r22{s},r18{s},{src}"));
                list.push(format!("cmov{cc} r22{s},r18{s},{src}"));
            }
            list.push(format!("cfcmov{cc} {mem},r18{s}"));
        }
    }
    for (s, m) in [("b", "byte"), ("w", "word"), ("d", "dword"), ("", "qword")] {
        let k = if s.is_empty() { "q" } else { s };
        let d = if s.is_empty() { "r19" } else { "r19d" };
        list.push(format!("kmov{k} k3,{d}"));
        list.push(format!("kmov{k} {d},k3"));
        list.push(format!("kmov{k} k5,{m} ptr [r24+r25*2+77]"));
        list.push(format!("kmov{k} {m} ptr [r24+r25*2+77],k5"));
        list.push(format!("{{evex}} kmov{k} k4,k5"));
        for x in [format!("r19{s}"), format!("{m} ptr [r24+r25*4+67]")] {
            if matches!(s, "d" | "") {
                for pre in ["", "{nf} "] {
                    for op in ["blsi", "blsr", "blsmsk"] {
                        list.push(format!("{pre}{op} r17{s},{x}"));
                    }
                    for op in ["bextr", "bzhi"] {
                        list.push(format!("{pre}{op} r17{s},{x},r20{s}"));
                    }
                    list.push(format!("{pre}andn r17{s},r20{s},{x}"));
                }
                for op in ["mulx", "pext", "pdep"] {
                    list.push(format!("{op} r17{s},r20{s},{x}"));
                }
                for op in ["shrx", "sarx", "shlx"] {
                    list.push(format!("{op} r17{s},{x},r20{s}"));
                }
                list.push(format!("rorx r17{s},{x},197"));
            }
            for op in ["not", "neg", "inc", "dec"] {
                list.push(format!("{op} r21{s},{x}"));
                if op != "not" {
                    list.push(format!("{{nf}} {op} r21{s},{x}"));
                    list.push(format!("{{nf}} {op} {x}"));
                }
            }
            for op in ["mul", "imul", "div", "idiv"] {
                list.push(format!("{{nf}} {op} {x}"));
            }
            for op in ["shl", "shr", "sar", "rol", "ror", "rcl", "rcr"] {
                for count in ["cl", "1", "9"] {
                    list.push(format!("{op} r21{s},{x},{count}"));
                    if !matches!(op, "rcl" | "rcr") {
                        list.push(format!("{{nf}} {op} r21{s},{x},{count}"));
                        list.push(format!("{{nf}} {op} {x},{count}"));
                    }
                }
            }
            if s == "b" {
                continue;
            }
            for op in ["shld", "shrd"] {
                for count in ["cl", "7"] {
                    list.push(format!("{op} r21{s},{x},r20{s},{count}"));
                    list.push(format!("{{nf}} {op} r21{s},{x},r20{s},{count}"));
                    list.push(format!("{{nf}} {op} {x},r20{s},{count}"));
                }
            }
            for op in ["popcnt", "lzcnt", "tzcnt"] {
                list.push(format!("{{nf}} {op} r21{s},{x}"));
                list.push(format!("{{evex}} {op} r21{s},{x}"));
            }
            for op in ["imul", "{nf} imul"] {
                list.push(format!("{op} r21{s},r20{s},{x}"));
            }
            for imm in [5, 128, -129] {
                list.push(format!("imulzu r21{s},{x},{imm}"));
                list.push(format!("{{nf}} imul r21{s},{x},{imm}"));
            }
            list.push(format!("movbe r21{s},{x}"));
            if s != "w" {
                for op in ["adcx", "adox"] {
                    list.push(format!("{op} r21{s},r20{s},{x}"));
                    list.push(format!("{{evex}} {op} r21{s},{x}"));
                }
            }
        }
        list.push(format!("movrs r21{s},{m} ptr [r24+r25*4+64]"));
        let dst = if s.is_empty() { "r17" } else { "r17d" };
        list.push(format!("crc32 {dst},r19{s}"));
        list.push(format!("crc32 {dst},{m} ptr [r24+r25*8]"));
    }
    for line in [
        "crc32 r23,r24b",
        "jmpabs 0x123456789abc",
        "movdiri qword ptr [r21],r20",
        "movdiri dword ptr [r21],r20d",
        "movdir64b r17d,zmmword ptr [r20d]",
        "movdir64b r17,zmmword ptr [r20]",
        "enqcmd r17,zmmword ptr [r20]",
        "enqcmds r17,zmmword ptr [r20]",
        "wrssd dword ptr [r24],r17d",
        "wrssq qword ptr [r24],r17",
        "wrussd dword ptr [r24],r17d",
        "wrussq qword ptr [r24],r17",
        "invept r17,xmmword ptr [r21]",
        "invvpid r17,xmmword ptr [r21]",
        "invpcid r17,xmmword ptr [r21]",
        "addpd xmm3,xmmword ptr [r23+r17]",
        "vaddps zmm19,zmm17,zmmword ptr [r24+r25*2+128]",
        "vcvttsh2si r19,xmm3",
        "vcvtsi2sh xmm25,xmm23,r17",
        "vpbroadcastq zmm31,r22",
        "vpinsrb xmm20,xmm16,r17d,1",
        "vpgatherdd zmm30{k3},dword ptr [r21+zmm20*4+508]",
        "vpscatterqd dword ptr [r21+zmm20*4-512]{k2},ymm30",
    ] {
        list.push(line.into());
    }
    list
}

#[test]
#[ignore = "Requires llvm-mc on PATH with x86 APX support"]
fn apx_promoted() {
    let lines = cases();
    assert_eq!(lines.len(), 1261);
    let expected = llvm::assemble(&lines, Syntax::Intel);
    for syntax in [Syntax::Intel, Syntax::Gas] {
        let mut printed = Vec::new();
        let mut forms = std::collections::BTreeSet::new();
        for (src, b) in lines.iter().zip(&expected) {
            let (i, _) = decode_fields(DEFAULT, b, 0, true)
                .unwrap_or_else(|e| panic!("{src} {b:02x?}: {e:?}"));
            assert_eq!(i.bytes, b, "{src}");
            assert!(i.available);
            let (unsupported, _) =
                decode_fields(DEFAULT.with_options(ALL_FEATURES & !APX), b, 0, true).unwrap();
            assert!(!unsupported.available, "APX missing on {src}");
            assert_eq!(
                encode(&unsupported, 0, &mut []),
                Err(varcha_core::Error::Profile)
            );
            forms.insert(i.code);
            let mut out = [0; 15];
            let j = from_code(i.profile, i.code, i.modifiers, i.operands())
                .unwrap_or_else(|e| panic!("{src} {b:02x?}: {e:?}"));
            assert_eq!(j.mnemonic, i.mnemonic);
            assert_eq!(j.effects, i.effects);
            let n = encode(&j, 0, &mut out).unwrap();
            #[cfg(feature = "asm")]
            if !src.starts_with("{evex}") && !src.starts_with("addpd") && !src.starts_with('v') {
                let op = Mnemonic::named(i.mnemonic).unwrap();
                let mods = if i.modifiers & NF != 0 {
                    Modifiers::NF
                } else {
                    Modifiers::NONE
                };
                let selected = select(DEFAULT, op, i.operands(), mods)
                    .unwrap_or_else(|e| panic!("selector {src}: {e:?}"));
                assert_eq!(
                    (selected.code, selected.effects),
                    (i.code, i.effects),
                    "{src}"
                );
            }
            // LLVM 21.1 uses disp32 on this SETcc form, since it tries
            // N=16 for ND=0. APX 3.1.2.3 mandates an unscaled disp8.
            if src.starts_with("{evex} set") && src.contains("byte ptr") {
                assert_eq!(&b[5..], &[0x84, 0x88, 77, 0, 0, 0]);
                assert_eq!(&out[..5], &b[..5]);
                assert_eq!(&out[5..n], &[0x44, 0x88, 77]);
            } else {
                assert_eq!(&out[..n], b, "{src}");
            }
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
        assert_eq!(forms.len(), 691);
        println!(
            "{} cases and {} APX forms matched LLVM MC in {syntax:?}",
            lines.len(),
            forms.len()
        );
    }
}
