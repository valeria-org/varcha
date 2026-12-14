//! A64 literal loads bound to labels through the typed block assembler:
//! LDR to W, X, S, D and Q, LDRSW and PRFM. The literal field is a signed
//! 19-bit word offset, so a datum must be word aligned within 1 MiB. Beyond
//! that, layout expands a general-purpose load under the direct and A64
//! veneer policies to ADRP into the destination and the unsigned-offset
//! load, and a SIMD&FP load or PRFM under a veneer policy through X16 or
//! X17. When the low twelve address bits are not a multiple of the datum
//! size, ADD applies them and the load uses offset zero. The ignored tests
//! compare the bytes with LLVM MC 21 objects extracted by llvm-objcopy and,
//! with `VARCHA_LLD` set, with the same relocations linked by LLD.
#![cfg(all(feature = "arm", feature = "asm", feature = "alloc"))]
use varcha::arm::{A64, Assembler, FpView, simd::reg};
use varcha::{
    BranchPolicy, CodeBlock, Error, Expansion, FieldKind, Label, Operand,
    Operand::{Imm, Reg},
    Options, Record, Symbol, layout_record_count, relocate_owned_with,
};

/// Name, destination, LLVM spelling of the destination, datum bytes, and
/// whether the destination is a general-purpose register.
fn forms() -> Vec<(&'static str, Operand<'static>, &'static str, u64, bool)> {
    let fp = |view, n| reg(view, n).unwrap();
    vec![
        ("ldr", Reg(1), "w1", 4, true),
        ("ldr", Reg(32 + 2), "x2", 8, true),
        ("ldrsw", Reg(32 + 3), "x3", 4, true),
        ("ldr", fp(FpView::S, 4), "s4", 4, false),
        ("ldr", fp(FpView::D, 5), "d5", 8, false),
        ("ldr", fp(FpView::Q, 6), "q6", 16, false),
        ("prfm", Imm(0), "pldl1keep", 8, false),
        ("prfm", Imm(16), "pstl1keep", 8, false),
    ]
}

/// Above 4 GiB, so that the page reach extends 4 GiB in both directions.
const BASE: u64 = 0x1_0040_0000;

/// One load, `gap` bytes of padding, then the datum label.
fn layout(
    name: &str,
    rt: Operand<'_>,
    gap: usize,
    backward: bool,
    symbol: Option<u64>,
    branches: BranchPolicy,
) -> Result<varcha::arm::Assembled, Error> {
    let padding = vec![0u8; gap];
    let mut asm = Assembler::new(A64).unwrap();
    let l = asm.label().unwrap();
    if backward {
        asm.bind(l).unwrap();
        asm.data(&padding).unwrap();
    }
    asm.literal(name, rt, l).map_err(|f| f.reason)?;
    if !backward {
        asm.data(&padding).unwrap();
        if symbol.is_none() {
            asm.bind(l).unwrap();
        }
    }
    let symbols = symbol.map(|address| [Symbol { label: l, address }]);
    let options = Options {
        branches,
        symbols: symbols.as_ref().map_or(&[], |s| &s[..]),
    };
    asm.assemble_with(BASE, options).map_err(|f| f.reason)
}

fn load_word(out: &varcha::arm::Assembled, backward: bool, gap: usize) -> u32 {
    let at = if backward { gap } else { 0 };
    u32::from_le_bytes(out.bytes[at..at + 4].try_into().unwrap())
}

/// The literal statement's output words, mapping and records.
fn sequence(out: &varcha::arm::Assembled) -> (Vec<u32>, varcha::Mapping, Vec<Record>) {
    let n = out
        .map
        .iter()
        .position(|m| m.len != 0 && m.expansion != Expansion::None);
    let m = out.map[n.unwrap()];
    let words = out.bytes[m.offset..m.offset + m.len]
        .chunks(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    let records = out
        .records
        .iter()
        .filter(|r| match r {
            Record::Part(p) => p.statement == m.index,
            Record::Fixup(f) => f.statement == m.index,
        })
        .copied()
        .collect();
    (words, m, records)
}

#[test]
fn literal_loads_bind_labels_at_both_range_limits() {
    for (name, rt, text, _, _) in forms() {
        // Forward by 1 MiB - 4 and backward by 1 MiB reach the limits.
        for (gap, backward) in [(0, false), ((1 << 20) - 8, false), (1 << 20, true)] {
            let out = layout(name, rt, gap, backward, None, BranchPolicy::Widen)
                .unwrap_or_else(|e| panic!("{text} {e:?}"));
            let w = load_word(&out, backward, gap);
            let delta = if backward {
                -(1i64 << 20)
            } else {
                gap as i64 + 4
            };
            assert_eq!(
                i64::from(((w as i32) << 8) >> 13) * 4,
                delta,
                "{text} {w:08x}"
            );
            let fixups: Vec<_> = out
                .records
                .iter()
                .filter_map(|r| match r {
                    Record::Fixup(f) => Some(*f),
                    _ => None,
                })
                .collect();
            assert_eq!(fixups.len(), 1, "{text}");
            assert_eq!(
                fixups[0].target,
                (BASE as i64 + if backward { 0 } else { delta }) as u64
            );
            assert!(fixups[0].label.is_some());
            assert!(out.map.iter().all(|m| m.expansion == Expansion::None));
        }
        // One word further in either direction is out of range for the
        // policies that do not expand literal loads.
        for policy in [
            BranchPolicy::Exact,
            BranchPolicy::Widen,
            BranchPolicy::Relax,
        ] {
            assert_eq!(
                layout(name, rt, (1 << 20) - 4, false, None, policy).unwrap_err(),
                Error::Range,
                "{text}"
            );
            assert_eq!(
                layout(name, rt, (1 << 20) + 4, true, None, policy).unwrap_err(),
                Error::Range,
                "{text}"
            );
        }
        // A misaligned external datum is refused, near or far.
        for (target, policy) in [
            (BASE + 6, BranchPolicy::Widen),
            (BASE + (1 << 21) + 6, BranchPolicy::A64VeneerIp0),
        ] {
            assert_eq!(
                layout(name, rt, 0, false, Some(target), policy).unwrap_err(),
                Error::Alignment,
                "{text}"
            );
        }
        let far = layout(name, rt, 0, false, Some(BASE + 0x1234), BranchPolicy::Widen).unwrap();
        assert_eq!(
            load_word(&far, false, 0) >> 5 & 0x7ffff,
            0x1234 / 4,
            "{text}"
        );
    }
}

/// Decode an expansion into its base register, page address and offset.
fn read(words: &[u32], ip: u64) -> (u32, u64, u64) {
    let adrp = words[0];
    assert_eq!(adrp & 0x9f00_0000, 0x9000_0000, "{adrp:08x}");
    let pages = i64::from((((adrp >> 5 & 0x7ffff) << 2 | adrp >> 29 & 3) << 11) as i32 >> 11);
    let page = (ip & !4095).wrapping_add_signed(pages << 12);
    let base = adrp & 31;
    if words.len() == 3 {
        // ADD Xb, Xb, #lo12, then the load at offset zero.
        let add = words[1];
        assert_eq!(
            add & !0x3f_fc00,
            0x9100_0000 | base << 5 | base,
            "{add:08x}"
        );
        assert_eq!(words[2] >> 10 & 0xfff, 0);
        assert_eq!(words[2] >> 5 & 31, base);
        (base, page, u64::from(add >> 10 & 0xfff))
    } else {
        let load = words[1];
        assert_eq!(load >> 5 & 31, base);
        // The size field scales the offset, except for LDR Q (V and opc<1>).
        let scale = if load >> 26 & 1 == 1 && load >> 23 & 1 == 1 {
            4
        } else {
            load >> 30
        };
        (base, page, u64::from(load >> 10 & 0xfff) << scale)
    }
}

#[test]
fn literal_loads_expand_beyond_one_mebibyte() {
    use BranchPolicy::*;
    for (name, rt, text, size, gpr) in forms() {
        for policy in [
            Direct,
            Indirect,
            RelaxDirect,
            A64VeneerIp0,
            A64VeneerIp1,
            A64BtiIp1,
        ] {
            let scratch = policy.a64_scratch();
            // Forward and backward just beyond the literal reach, a datum
            // aligned only to four bytes and the limits of the page reach.
            let mut targets = vec![
                BASE + (1 << 20) + 4,
                BASE - (1 << 20) - 4,
                BASE + (1 << 24) + 4,
                (BASE & !4095) + (1 << 32) - 4096,
                (BASE & !4095) - (1 << 32),
            ];
            targets.push(BASE + (1 << 21) + 4096 - size);
            for target in targets {
                let result = layout(name, rt, 0, false, Some(target), policy);
                if !gpr && scratch.is_none() {
                    assert_eq!(result.unwrap_err(), Error::Range, "{text} {policy:?}");
                    continue;
                }
                let out = result.unwrap_or_else(|e| panic!("{text} {policy:?} {target:#x}: {e:?}"));
                let (words, m, records) = sequence(&out);
                let expected = match (gpr, scratch) {
                    (true, _) => Expansion::A64LiteralPage,
                    (false, Some(16)) => Expansion::A64LiteralIp0,
                    _ => Expansion::A64LiteralIp1,
                };
                assert_eq!(m.expansion, expected, "{text} {policy:?}");
                assert_eq!(m.ip, BASE);
                let aligned = target % size == 0;
                assert_eq!(
                    words.len(),
                    if aligned { 2 } else { 3 },
                    "{text} {target:#x}"
                );
                let (base, page, offset) = read(&words, BASE);
                assert_eq!(page + offset, target, "{text} {words:08x?}");
                let destination = words.last().unwrap() & 31;
                match expected {
                    Expansion::A64LiteralPage => assert_eq!(base, destination),
                    Expansion::A64LiteralIp0 => assert_eq!(base, 16),
                    _ => assert_eq!(base, 17),
                }
                // A part and a field for ADRP and the first low field.
                let fixups: Vec<_> = records
                    .iter()
                    .filter_map(|r| match r {
                        Record::Fixup(f) => Some(*f),
                        _ => None,
                    })
                    .collect();
                assert_eq!(records.len() - fixups.len(), words.len());
                assert_eq!(fixups.len(), 2);
                assert_eq!(fixups[0].base, BASE & !4095);
                assert_eq!(fixups[1].base, target & !4095);
                for f in &fixups {
                    assert_eq!(
                        (f.kind, f.len, f.target),
                        (FieldKind::Instruction, 4, target)
                    );
                    assert!(f.label.is_some());
                }
            }
            // The page reach is 4 GiB in each direction.
            for target in [
                (BASE & !4095) + (1 << 32),
                (BASE & !4095) - (1 << 32) - 4096,
            ] {
                assert_eq!(
                    layout(name, rt, 0, false, Some(target), policy).unwrap_err(),
                    Error::Range,
                    "{text} {policy:?}"
                );
            }
        }
    }
}

#[test]
fn zero_register_literal_needs_a_scratch_register() {
    // LDR XZR, label: the destination cannot hold the page.
    let mut asm = Assembler::new(A64).unwrap();
    let l = asm.label().unwrap();
    asm.literal("ldr", Reg(63), l).unwrap();
    let options = |branches| Options {
        branches,
        symbols: &[],
    };
    let far = [Symbol {
        label: l,
        address: BASE + (1 << 22),
    }];
    let direct = Options {
        symbols: &far,
        ..options(BranchPolicy::Direct)
    };
    assert_eq!(
        asm.assemble_with(BASE, direct).unwrap_err().reason,
        Error::Range
    );
    let veneer = Options {
        symbols: &far,
        ..options(BranchPolicy::A64VeneerIp1)
    };
    let out = asm.assemble_with(BASE, veneer).unwrap();
    assert_eq!(out.map[0].expansion, Expansion::A64LiteralIp1);
    assert_eq!(layout_record_count(&[asm.block(BASE)], &out.map), Ok(4));
    assert_eq!(out.records.len(), 4);
    let (words, _, _) = sequence(&out);
    assert_eq!(words.len(), 2);
    assert_eq!(words[0] & 31, 17);
    assert_eq!(words[1], 0xf940_0000 | 17 << 5 | 31);
}

#[test]
fn record_counts_follow_the_sequence_length() {
    for (target, words) in [(BASE + (1 << 22), 2), (BASE + (1 << 22) + 4, 3)] {
        let mut asm = Assembler::new(A64).unwrap();
        let l = asm.label().unwrap();
        asm.literal("ldr", Reg(32 + 9), l).unwrap();
        let symbols = [Symbol {
            label: l,
            address: target,
        }];
        let options = Options {
            branches: BranchPolicy::Direct,
            symbols: &symbols,
        };
        let out = asm.assemble_with(BASE, options).unwrap();
        assert_eq!(out.map[0].len, 4 * words);
        let count = layout_record_count(&[asm.block(BASE)], &out.map).unwrap();
        assert_eq!((count, out.records.len()), (words + 2, words + 2));
    }
}

#[test]
fn moved_literal_loads_keep_their_datum() {
    // LDR X5, .+8 and LDR Q7, .+16 move 16 MiB away from their data.
    let words: [u32; 2] = [0x5800_0045, 0x9c00_0087];
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let input = CodeBlock {
        profile: A64,
        bytes: &bytes,
        ip: 0x1000,
        base: 0x100_0000,
    };
    assert_eq!(
        relocate_owned_with(&[input], Options::default())
            .unwrap_err()
            .reason,
        Error::Range
    );
    let direct = Options {
        branches: BranchPolicy::Direct,
        symbols: &[],
    };
    let failure = relocate_owned_with(&[input], direct).unwrap_err();
    assert_eq!((failure.statement, failure.reason), (1, Error::Range));
    let veneer = Options {
        branches: BranchPolicy::A64VeneerIp0,
        symbols: &[],
    };
    let (out, map) = relocate_owned_with(&[input], veneer).unwrap();
    assert_eq!(map[0].expansion, Expansion::A64LiteralPage);
    assert_eq!(map[1].expansion, Expansion::A64LiteralIp0);
    // 0x1008 is 8-byte aligned. 0x1014 is not 16-byte aligned, so Q7 uses ADD.
    assert_eq!((map[0].len, map[1].len), (8, 12));
    let w: Vec<u32> = out
        .chunks(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    let (base, page, offset) = read(&w[..2], 0x100_0000);
    assert_eq!((base, page + offset), (5, 0x1008));
    let (base, page, offset) = read(&w[2..], 0x100_0008);
    assert_eq!((base, page + offset), (16, 0x1014));
    assert_eq!(w[4] & 31, 7);
    assert_eq!(map[0].source, Some((0x1000, 4)));
    assert_eq!(map[1].source, Some((0x1004, 4)));
}

#[test]
fn literal_requires_a_literal_form() {
    let mut asm = Assembler::new(A64).unwrap();
    let l = asm.label().unwrap();
    // STR and the unscaled loads have no PC-relative form.
    assert!(asm.literal("str", Reg(32), l).is_err());
    assert!(asm.literal("ldur", Reg(32), l).is_err());
    assert!(asm.literal("ldrsw", Reg(1), l).is_err());
    assert!(asm.is_empty());
    let _ = Label(0);
}

mod support;

/// Assemble `source` with LLVM MC and return the .text bytes.
fn llvm_text(source: String) -> Vec<u8> {
    let object = support::llvm(
        "llvm-mc",
        &["-triple=aarch64", "-filetype=obj", "-o", "-"],
        source.into_bytes(),
    );
    support::llvm(
        "llvm-objcopy",
        &["-O", "binary", "--only-section=.text", "-", "-"],
        object,
    )
}

#[test]
#[ignore = "requires llvm-mc and llvm-objcopy 21"]
fn llvm_literal_loads() {
    for (name, rt, text, _, _) in forms() {
        for (gap, backward) in [
            (0usize, false),
            (4096, false),
            ((1 << 20) - 8, false),
            (1 << 20, true),
            (12, true),
        ] {
            let load = format!("{name} {text}, 1f");
            let source = if backward {
                format!("1:\n.space {gap}\n{}\n", load.replace("1f", "1b"))
            } else {
                format!("{load}\n.space {gap}\n1:\n")
            };
            let bytes = llvm_text(source);
            let at = if backward { gap } else { 0 };
            let expected = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
            let out = layout(name, rt, gap, backward, None, BranchPolicy::Widen).unwrap();
            assert_eq!(load_word(&out, backward, gap), expected, "{load} gap {gap}");
        }
    }
}

/// Expanded literal loads against LLVM MC with numeric page and offset
/// operands and, with `VARCHA_LLD`, against ADRP and LO12 relocations to the
/// same datum linked by LLD without relaxation.
#[test]
#[ignore = "requires llvm-mc and llvm-objcopy 21, plus ld.lld when VARCHA_LLD is set"]
fn llvm_expanded_literal_loads() {
    use std::{fmt::Write, fs, process::Command};
    let mut sequences = 0;
    for (name, rt, text, size, gpr) in forms() {
        for policy in [
            BranchPolicy::Direct,
            BranchPolicy::A64VeneerIp0,
            BranchPolicy::A64VeneerIp1,
        ] {
            if !gpr && policy == BranchPolicy::Direct {
                continue;
            }
            let base_reg = match (gpr, policy) {
                (true, _) => format!("x{}", &text[1..]),
                (false, BranchPolicy::A64VeneerIp0) => "x16".into(),
                _ => "x17".into(),
            };
            for target in [
                BASE + (1 << 20) + 16,
                BASE - (1 << 20) - 16,
                BASE + (1 << 31) + 0x7f0,
                BASE + (1 << 22) + 4096 - size,
                (BASE & !4095) - (1 << 32) + 0xff4,
                BASE + (1 << 21) + 4,
            ] {
                let out = layout(name, rt, 0, false, Some(target), policy).unwrap();
                let (words, _, _) = sequence(&out);
                let aligned = target % size == 0;
                let delta = (target & !4095) as i64 - (BASE & !4095) as i64;
                let low = target & 4095;
                let (mut numeric, mut relocatable) = (String::new(), String::new());
                writeln!(numeric, "adrp {base_reg}, #{delta}").unwrap();
                writeln!(
                    relocatable,
                    ".text\n.global entry\nentry:\nadrp {base_reg}, sym"
                )
                .unwrap();
                if aligned {
                    writeln!(numeric, "{name} {text}, [{base_reg}, #{low}]").unwrap();
                    writeln!(relocatable, "{name} {text}, [{base_reg}, :lo12:sym]").unwrap();
                } else {
                    writeln!(numeric, "add {base_reg}, {base_reg}, #{low}").unwrap();
                    writeln!(numeric, "{name} {text}, [{base_reg}]").unwrap();
                    writeln!(relocatable, "add {base_reg}, {base_reg}, :lo12:sym").unwrap();
                    writeln!(relocatable, "{name} {text}, [{base_reg}]").unwrap();
                }
                let expected = llvm_text(numeric);
                let actual: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
                assert_eq!(actual, expected, "{text} {policy:?} {target:#x}");
                if let Some(linker) = std::env::var_os("VARCHA_LLD") {
                    let object = support::llvm(
                        "llvm-mc",
                        &["-triple=aarch64", "-filetype=obj", "-o", "-"],
                        relocatable.into_bytes(),
                    );
                    // LLD needs a named input. The binary output is data.
                    let path = std::env::current_exe()
                        .unwrap()
                        .with_extension(format!("{}.o", std::process::id()));
                    fs::write(&path, &object).unwrap();
                    let linked = Command::new(linker)
                        .args([
                            "--no-relax",
                            "--image-base=0",
                            "-e",
                            "entry",
                            "--oformat=binary",
                            "-o",
                            "-",
                        ])
                        .arg(format!("-Ttext={BASE:#x}"))
                        .arg(format!("--defsym=sym={target:#x}"))
                        .arg(&path)
                        .output();
                    fs::remove_file(&path).unwrap();
                    let linked = linked.unwrap();
                    assert!(
                        linked.status.success(),
                        "{}",
                        String::from_utf8_lossy(&linked.stderr)
                    );
                    assert_eq!(linked.stdout, actual, "{text} {policy:?} {target:#x} LLD");
                }
                sequences += 1;
            }
        }
    }
    // Three GPR forms with three policies, five other forms with two.
    assert_eq!(sequences, (3 * 3 + 5 * 2) * 6);
}
