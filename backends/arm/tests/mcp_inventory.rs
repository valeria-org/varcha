//! Offline cross-check of literal transfer text and selector fields using
//! LLVM MC. Only assembly and disassembly, never execution.
#![cfg(all(feature = "asm", feature = "format"))]
#[path = "common/cp_mc.rs"]
mod cp_mc;
use std::collections::BTreeSet;
use varcha_arm::*;
use varcha_core::{State, Syntax};

#[derive(Default)]
struct Survey {
    words: BTreeSet<u32>,
    codes: BTreeSet<u32>,
}

impl Survey {
    fn verify(&mut self, lines: Vec<String>) {
        let bytes = cp_mc::assemble(&lines, false, false);
        let big = cp_mc::assemble(&lines, true, false);
        let mut input = String::new();
        let mut formatted = Vec::new();
        for ((expected, &le), &be) in lines.iter().zip(&bytes).zip(&big) {
            assert_eq!(be, [le[1], le[0], le[3], le[2]]);
            assert!(self.words.insert(u32::from_be_bytes(be)), "{expected}");
            input.push_str(&le.map(|v| format!("0x{v:02x}")).join(" "));
            input.push('\n');
            for (endian, raw) in [(0, le), (BIG_ENDIAN, be)] {
                let p = THUMB.with_options(M_PROFILE | MVE | endian);
                let (i, state) = decode(p, &raw, 2, State::default(), true).unwrap();
                self.codes.insert(i.code);
                let x = mcp::info(&i).unwrap();
                assert!(i.available && !x.constrained && !x.reserved_cp);
                assert_eq!(state, State::default());
                let mut s = String::new();
                format(&i, Syntax::Default, &mut s).unwrap();
                assert_eq!(&s, expected, "{raw:02x?}");
                if endian == 0 {
                    formatted.push(s)
                }
                let mut out = [0; 4];
                encode(&i, 2, &mut out).unwrap();
                assert_eq!(out, raw);
                let (built, next) = x.op.assemble(p, 2, state, i.operands()).unwrap();
                assert_eq!(
                    (next, built.effects, mcp::info(&built)),
                    (state, i.effects, Some(x))
                );
                // A typed byte-free zero displacement has no negative sign.
                encode(&built, 2, &mut out).unwrap();
                let mut canonical = be;
                if expected.contains("#-0") {
                    canonical[1] |= 0x80;
                }
                assert_eq!(
                    if endian == 0 {
                        [out[1], out[0], out[3], out[2]]
                    } else {
                        out
                    },
                    canonical
                );
            }
        }
        let reference = cp_mc::mc(input, false, true, false);
        let mut dis = reference
            .lines()
            .map(str::trim)
            .filter(|s| !s.starts_with('.') && !s.is_empty());
        let norm = |s: &str| s.split_ascii_whitespace().collect::<String>();
        for s in &formatted {
            assert_eq!(norm(dis.next().unwrap()), norm(s), "{s}")
        }
        assert!(dis.next().is_none());
        assert_eq!(cp_mc::assemble(&formatted, false, false), bytes);
    }
}

fn gpr(r: usize) -> String {
    match r {
        13 => "sp".into(),
        14 => "lr".into(),
        15 => "pc".into(),
        _ => format!("r{r}"),
    }
}

#[test]
#[ignore = "uses llvm-mc for both byte orders and disassembly of Armv8.1-M generic coprocessors"]
fn llvm_generic_coprocessors() {
    let mut s = Survey::default();
    let rt = |r: usize| gpr(if r == 13 { 14 } else { r });
    for suffix in ["", "2"] {
        // All CRn:CRm and opc1:opc2 combinations. Rotate CP, Rt and CRd.
        for (name, limit) in [("cdp", 16), ("mcr", 8), ("mrc", 8)] {
            for a in 0..limit {
                let mut lines = Vec::new();
                for b in 0..8 {
                    for nm in 0..256 {
                        let (n, m) = (nm >> 4, nm & 15);
                        let cp = (n + m + a + b) % 8;
                        let d = match name {
                            "cdp" => format!("c{}", (n + a + b) % 16),
                            "mrc" if nm % 15 == 14 => "apsr_nzcv".into(),
                            "mrc" => rt(nm % 15),
                            _ => rt(nm % 14),
                        };
                        lines.push(format!("{name}{suffix} p{cp}, #{a}, {d}, c{n}, c{m}, #{b}"));
                    }
                }
                s.verify(lines);
            }
        }
        for name in ["mcrr", "mrrc"] {
            let mut lines = Vec::new();
            for t in 0..14 {
                for u in 0..14 {
                    if t == u && name == "mrrc" {
                        continue;
                    }
                    for a in 0..16 {
                        let m = (t + u + a) % 16;
                        let cp = (t + a) % 8;
                        lines.push(format!(
                            "{name}{suffix} p{cp}, #{a}, {}, {}, c{m}",
                            rt(t),
                            rt(u)
                        ));
                    }
                }
            }
            s.verify(lines);
        }
        for name in ["ldc", "stc"] {
            for long in ["", "l"] {
                let mut lines = Vec::new();
                for v in 0..256 {
                    let n = gpr(v % 15);
                    let head = format!("{name}{suffix}{long} p{}, c{}, ", v % 8, (v >> 4) & 15);
                    lines.push(format!("{head}[{n}], {{{v}}}"));
                    for sign in ["", "-"] {
                        let disp = format!("#{sign}{}", v * 4);
                        let off = if sign.is_empty() && v == 0 {
                            String::new()
                        } else {
                            format!(", {disp}")
                        };
                        lines.push(format!("{head}[{n}{off}]"));
                        lines.push(format!("{head}[{n}, {disp}]!"));
                        lines.push(format!("{head}[{n}], {disp}"));
                        if name == "ldc" {
                            lines.push(format!("{head}[pc{off}]"))
                        }
                    }
                }
                s.verify(lines);
            }
        }
    }
    assert_eq!(s.codes.len(), 46);
    assert_eq!(
        s.words.len(),
        131072 + 2 * 16 * (196 + 182) + 8 * 7 * 256 + 4 * 2 * 256
    );
    println!(
        "{} distinct words, {} form IDs checked against LLVM",
        s.words.len(),
        s.codes.len()
    );
}

#[test]
#[ignore = "uses llvm-mc for all generic coprocessor IT spellings"]
fn llvm_generic_it() {
    for be in [false, true] {
        let p = THUMB.with_options(M_PROFILE | if be { BIG_ENDIAN } else { 0 });
        let mut source = String::new();
        let mut expected = Vec::new();
        for op in mcp::forms() {
            let example = op.example().unwrap();
            let it = if be { [0xbf, 0x18] } else { [0x18, 0xbf] };
            let (i, state) = decode(p, &it, 0, State::default(), true).unwrap();
            let (slot, next) = op.assemble(p, 2, state, example.operands()).unwrap();
            assert_eq!(next, State::default());
            let mut raw = [0; 6];
            encode_group(&[i, slot], 0, &mut raw).unwrap();
            source.push_str("it ne\n");
            format(&slot, Syntax::Default, &mut source).unwrap();
            source.push('\n');
            expected.extend(raw);
        }
        let output = cp_mc::mc(source, be, false, false);
        let reference: Vec<u8> = output
            .lines()
            .filter_map(|s| s.split_once("encoding: ["))
            .flat_map(|(_, s)| s.split_once(']').unwrap().0.split(','))
            .map(|s| u8::from_str_radix(s.trim().trim_start_matches("0x"), 16).unwrap())
            .collect();
        assert_eq!(reference, expected);
    }
}
