//! Sweep the primary and extended selectors independently of the handwritten
//! recipes. The external test feeds canonical text to LLVM and checks bytes.
#![cfg(all(feature = "encode", feature = "format"))]
mod support;
use std::collections::BTreeMap;
use support::llvm;
use varcha_core::{Error, State};
use varcha_power::{vector::*, *};

fn inventory() -> BTreeMap<u32, u32> {
    let mut opcodes = BTreeMap::new();
    for primary in [4, 6, 31, 57, 60, 61] {
        let selectors = match primary {
            4 | 60 => 32,
            _ => 1,
        };
        let suffixes = match primary {
            4 | 31 | 60 => 2048,
            _ => 16,
        };
        for a in 0..selectors {
            for low in 0..suffixes {
                let mut word: u32 = primary << 26 | a << 16 | low;
                if primary == 60 && a == 31 && low & !1 == 0x2d0 {
                    word |= 1 << 11
                }
                let b = word.to_be_bytes();
                if let Ok((i, _)) =
                    decode(PPC64.with_options(POWER10), &b, 0, State::default(), true)
                    // MMA has a separate selector and accumulator sweep.
                    && mma::info(&i).is_none()
                    && let Some(e) = encoding(&i)
                {
                    assert_eq!(i.code, word & e.fixed_mask);
                    assert_eq!(
                        e.operand_masks.iter().fold(0, |bits, m| {
                            assert_eq!(bits & m, 0);
                            bits | m
                        }),
                        !e.fixed_mask
                    );
                    opcodes.insert(i.code, !e.fixed_mask);
                }
            }
        }
    }
    assert_eq!(opcodes.len(), 662);
    opcodes
}

fn prefixed_inventory() -> BTreeMap<u32, Encoding> {
    let mut opcodes = BTreeMap::new();
    for prefix in [0x0400_0000u32, 0x0410_0000, 0x0500_0000] {
        for op in 0u32..64 {
            for sub in 0..4 {
                let suffix = op << 26 | sub << if op == 32 { 17 } else { 4 };
                let b = [prefix.to_be_bytes(), suffix.to_be_bytes()].concat();
                if let Ok((i, _)) =
                    decode(PPC64.with_options(POWER10), &b, 0, State::default(), true)
                    && let Some(e) = encoding(&i)
                {
                    assert_eq!(e.fixed_bits, suffix & e.fixed_mask);
                    assert_eq!(e.prefix_fixed_bits, prefix & e.prefix_fixed_mask);
                    opcodes.insert(i.code, e);
                }
            }
        }
    }
    assert_eq!(opcodes.len(), 25);
    opcodes
}

fn prefixed_samples(order: u64) -> Vec<Vec<u8>> {
    let pack = |v: u32| {
        if order == 0 {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let mut samples = Vec::new();
    for (_, e) in prefixed_inventory() {
        for (high, low) in [
            (0x1234, 0x00a1_3850),
            (0x3787, 0x07e3_b20f),
            (0x0081, 0x0482_90ba),
        ] {
            let prefix = e.prefix_fixed_bits | high & !e.prefix_fixed_mask;
            let mut suffix = e.fixed_bits | low & !e.fixed_mask;
            if prefix & 1 << 20 != 0 {
                suffix &= !(31 << 16)
            }
            samples.push([pack(prefix), pack(suffix)].concat());
        }
    }
    samples
}

#[test]
fn all_prefix_forms() {
    for order in [0, LITTLE_ENDIAN] {
        for bytes in prefixed_samples(order) {
            let p = PPC64.with_options(POWER10 | order);
            let i = decode(p, &bytes, 0, State::default(), true).unwrap().0;
            assert_eq!(required(&i), Some(Level::Power10));
            let mut out = [0; 8];
            assert_eq!(encode(&i, 0, &mut out), Ok(8));
            assert_eq!(out.as_slice(), bytes);
            assert_eq!(encode(&i, 60, &mut out), Err(Error::Alignment));
            assert_eq!(
                decode(p, &bytes[..7], 0, State::default(), false).unwrap_err(),
                Error::NeedMore(1)
            );
            #[cfg(feature = "asm")]
            {
                let other = assemble(p, 0, Op::from_code(i.code).unwrap(), i.operands()).unwrap();
                assert_eq!(other.modifiers, i.modifiers);
                assert_eq!(other.effects, i.effects);
            }
        }
    }
}

#[test]
fn exact_reconstruction_and_facilities() {
    let mut counts = [0usize; 5];
    for (code, fields) in inventory() {
        let full = PPC64.with_options(POWER10);
        let b = (code | if code == 0xf01f_02d0 { 1 << 11 } else { 0 }).to_be_bytes();
        let base = decode(full, &b, 0, State::default(), true).unwrap().0;
        let level = required(&base).unwrap() as usize;
        counts[level] += 1;
        for (n, facility) in [0, VMX, VSX, POWER8, POWER9, POWER10]
            .into_iter()
            .enumerate()
        {
            let result = decode(PPC64.with_options(facility), &b, 0, State::default(), true);
            if n > level {
                assert_eq!(result.unwrap().0.code, code)
            } else {
                assert_eq!(result.unwrap_err(), Error::Unsupported)
            }
        }
        // Probe every operand bit in isolation, extremes and mixed values.
        let bits = (0..32).map(|bit| 1 << bit).filter(|bit| fields & bit != 0);
        for value in bits.chain([0, fields, 0x01a4_7965 & fields, 0x023b_a829 & fields]) {
            let w = code | value;
            let bytes = w.to_be_bytes();
            let result = decode(full, &bytes, 0, State::default(), true);
            if (base.mnemonic == "lxvkq" && !matches!(w>>11&31,1..=9|16..=24))
                || (base.mnemonic.starts_with("xxgenpcv") && w >> 16 & 31 > 3)
            {
                assert_eq!(result.unwrap_err(), Error::Invalid);
                continue;
            }
            let (i, _) = result.unwrap_or_else(|e| panic!("{w:08x} {e:?}"));
            assert_eq!(
                i.code, code,
                "{:08x} {} became {}",
                w, base.mnemonic, i.mnemonic
            );
            let mut out = [0; 4];
            assert_eq!(encode(&i, 0, &mut out), Ok(4), "{i:?}");
            assert_eq!(out, bytes);
            let status = effects(&i).unwrap();
            assert_eq!(i.modifiers & READ_FPSCR != 0, status.fpscr_read != 0);
            assert_eq!(i.modifiers & WRITE_FPSCR != 0, status.fpscr_written != 0);
            assert_eq!(i.modifiers & READ_VSCR != 0, status.vscr_read != 0);
            assert_eq!(i.modifiers & WRITE_VSCR != 0, status.vscr_written != 0);
            #[cfg(feature = "asm")]
            {
                let other = assemble(full, 0, Op::from_code(code).unwrap(), i.operands()).unwrap();
                assert_eq!(other.modifiers, i.modifiers);
                assert_eq!(other.effects, i.effects);
                assert_eq!(other.mnemonic, i.mnemonic);
            }
        }
    }
    println!("forms by earliest facility {counts:?}");
    assert_eq!(counts, [169, 142, 97, 129, 125]);
}

#[test]
#[ignore = "uses LLVM_BIN with PowerPC llc and llvm-objcopy"]
fn llvm_vector() {
    let forms = inventory();
    for (order, triple) in [
        (0, "-mtriple=powerpc64"),
        (LITTLE_ENDIAN, "-mtriple=powerpc64le"),
    ] {
        let mut source = String::from("module asm \"");
        let mut samples = Vec::new();
        let p = PPC64.with_options(POWER10 | order);
        let mut words = Vec::new();
        for (&code, &fields) in &forms {
            for value in [0x00a1_3850, 0x03e3_b20f, 0x0182_90ba] {
                let w = code | value & fields;
                let bytes = if order == 0 {
                    w.to_be_bytes()
                } else {
                    w.to_le_bytes()
                };
                words.push(bytes.to_vec());
            }
        }
        words.extend(prefixed_samples(order));
        for bytes in words {
            let (i, _) = decode(p, &bytes, 0, State::default(), true).unwrap();
            let mut text = String::new();
            format_aliases(&i, false, &mut text).unwrap();
            if let varcha_core::Operand::Mem(m) = i.operands[1]
                && let Some(target) = m.target
            {
                text = text.replace(&format!("0x{target:x}(pc)"), &format!("{target}(0)"));
            }
            let (mnemonic, operands) = text.split_once(' ').unwrap();
            let numbers = operands.replace("vs", "").replace(['r', 'v'], "");
            source.push_str(mnemonic);
            source.push(' ');
            source.push_str(&numbers);
            source.push_str("\\0A");
            samples.push((text, bytes));
        }
        source.push_str("\"\n");
        let obj = llvm(
            "llc",
            &[triple, "-mcpu=pwr10", "-filetype=obj", "-o", "-"],
            source.into_bytes(),
        );
        let data = llvm(
            "llvm-objcopy",
            &["-O", "binary", "--only-section=.text", "-", "-"],
            obj,
        );
        let mut remaining = data.as_slice();
        for (text, bytes) in &samples {
            let (actual, rest) = remaining.split_at(bytes.len());
            assert_eq!(actual, bytes, "{triple} {text}");
            remaining = rest;
        }
        assert!(remaining.is_empty());
        println!(
            "{triple} compared {} forms in {} samples",
            forms.len() + prefixed_inventory().len(),
            samples.len()
        );
    }
}
