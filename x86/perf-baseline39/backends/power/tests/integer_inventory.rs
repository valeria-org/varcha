//! Sweep independent opcode selectors and all MD/MDS shift/mask combinations.
#![cfg(all(feature = "encode", feature = "format"))]
mod support;
use std::collections::{BTreeMap, BTreeSet};
use varcha_core::{Profile, State};
use varcha_power::*;

fn pack(p: Profile, w: u32) -> [u8; 4] {
    if p.options & LITTLE_ENDIAN == 0 {
        w.to_be_bytes()
    } else {
        w.to_le_bytes()
    }
}

fn profiles() -> [(Profile, &'static str); 4] {
    [
        (PPC32, "powerpc"),
        (PPC32.with_options(LITTLE_ENDIAN), "powerpcle"),
        (PPC64.with_options(POWER10), "powerpc64"),
        (PPC64.with_options(POWER10 | LITTLE_ENDIAN), "powerpc64le"),
    ]
}

fn inventory(p: Profile) -> BTreeMap<u32, u32> {
    let mut ids = BTreeMap::new();
    for op in [19, 30, 31, 46, 47, 56, 62] {
        let count = match op {
            19 | 31 => 2048,
            30 => 32,
            62 => 4,
            _ => 1,
        };
        for low in 0..count {
            for high in [0, 0x0143_3000, 0x0158_0000, 0x014c_4000, 0x0210_1000] {
                let wire = pack(p, op << 26 | high | low);
                if let Ok((i, _)) = decode(p, &wire, 0, State::default(), true)
                    && let Some(e) = integer::encoding(&i)
                {
                    // This historical selector set includes 20 earlier
                    // compute rows. The ALU suite checks all of them plus
                    // the later additions, including ADDPCIS relocation.
                    if integer::alu::Op::of(&i).is_some()
                        && !(op == 31
                            && matches!(
                                i.code >> 1 & 1023,
                                26 | 58
                                    | 59
                                    | 122
                                    | 155
                                    | 187
                                    | 219
                                    | 378
                                    | 506
                                    | 508
                                    | 538
                                    | 570
                                    | 571
                                    | 794
                                    | 824
                                    | 826
                                    | 890
                                    | 922
                                    | 954
                                    | 986
                            ))
                    {
                        continue;
                    }
                    assert_eq!(e.fixed_bits, i.code);
                    assert_eq!(e.fixed_mask & (op << 26 | high | low), i.code);
                    ids.insert(i.code, !e.fixed_mask);
                }
            }
        }
    }
    ids
}

fn samples(p: Profile) -> Vec<([u8; 4], String)> {
    let ids = inventory(p);
    let mut words = BTreeSet::new();
    for (&code, &mask) in &ids {
        if matches!(code, 0x7c00_048c | 0x7c00_04cc | 0x7c00_058c | 0x7c00_05cc) {
            // All FC values, RT/RS values and three base register choices.
            for fc in 0..32 {
                for t in 0..32 {
                    for a in [0, t, 31] {
                        words.insert(code | t << 21 | a << 16 | fc << 11);
                    }
                }
            }
        } else if code >> 26 == 30 {
            for sh in 0..if code & 16 == 0 { 64 } else { 32 } {
                for m in 0..64 {
                    let fields = (sh & 31) << 11 | (sh & 32) >> 4 | (m & 31) << 6 | m & 32;
                    words.insert(code | 0x0083_0000 | fields);
                }
            }
        } else {
            for fields in [
                0,
                mask,
                0x0143_b28d,
                0x003e_7853,
                0x03c0_ffff,
                0x014c_4000,
                0x014d_4000,
            ] {
                words.insert(code | fields & mask);
            }
            // Exercise every encoded operand bit, including one-hot FXM.
            for bit in 0..32 {
                if mask & 1 << bit != 0 {
                    words.insert(code | 1 << bit);
                }
            }
        }
    }
    for (l, sc) in [
        (0, 0),
        (1, 0),
        (2, 0),
        (4, 0),
        (5, 0),
        (1, 1),
        (0, 2),
        (0, 3),
    ] {
        words.insert(0x7c00_04ac | l << 21 | sc << 16);
    }
    let mut all = BTreeSet::new();
    let mut matched = BTreeSet::new();
    let mut samples = Vec::new();
    for w in words {
        let bytes = pack(p, w);
        let Ok((i, _)) = decode(p, &bytes, 0, State::default(), true) else {
            // Single-bit probes include illegal updates and unsupported levels.
            continue;
        };
        let e = integer::encoding(&i).unwrap();
        assert_eq!(e.fixed_bits, w & e.fixed_mask);
        all.insert(i.code);
        let mut out = [0; 4];
        if !i.available {
            assert_ne!(i.modifiers & ATOMIC_MEMORY, 0);
            assert!(encode(&i, 0, &mut out).is_err());
            continue;
        }
        assert_eq!(encode(&i, 0x1000, &mut out), Ok(4), "{i:?}");
        assert_eq!(out, bytes);
        #[cfg(feature = "asm")]
        {
            let copy = integer::from_code(p, 0, i.code, i.operands()).unwrap();
            assert_eq!(copy, varcha_core::Instruction { bytes: &[], ..i });
        }
        // LLVM uses the MFSPR alias for MFTB and does not provide LSWX/STSWX.
        // It also restricts LAT to even destinations. Book II p. 1009
        // explicitly allows RT=31 and wrapped sources.
        if matches!(i.mnemonic, "lwat" | "ldat") && w & (1 << 21) != 0 {
            continue;
        }
        if matches!(i.mnemonic, "mftb" | "lswx" | "stswx") {
            continue;
        }
        // LLVM requires one-hot FXM. Retain the ISA-defined encodings with
        // undefined results in the offline reconstruction checks above.
        if matches!(i.mnemonic, "mfocrf" | "mtocrf") && !(w >> 12 & 255).is_power_of_two() {
            continue;
        }
        let mut text = String::new();
        format_aliases(&i, false, &mut text).unwrap();
        matched.insert(i.code);
        samples.push((bytes, text));
    }
    assert_eq!(all.len(), ids.len());
    let expected = match (p.mode, p.options & LITTLE_ENDIAN != 0) {
        (32, false) => (66, 63, 1154),
        (32, true) => (60, 59, 1081),
        (64, false) => (126, 123, 45841),
        (64, true) => (120, 119, 45768),
        _ => unreachable!(),
    };
    assert_eq!((all.len(), matched.len(), samples.len()), expected);
    println!(
        "{p:?} {} scanned IDs, {} assembled IDs, {} samples",
        all.len(),
        matched.len(),
        samples.len()
    );
    samples
}

#[test]
fn integer_sweep() {
    for (p, _) in profiles() {
        samples(p);
    }
}

#[test]
#[ignore = "uses PowerPC-enabled llc and llvm-objcopy from LLVM_BIN"]
fn llvm_integer() {
    for (p, triple) in profiles() {
        let samples = samples(p);
        let mut source = String::from("module asm \"");
        for (_, text) in &samples {
            // The integrated assembler expects numbers in place of rN.
            if let Some((mnemonic, ops)) = text.split_once(' ') {
                source.push_str(mnemonic);
                source.push(' ');
                source.push_str(&ops.replace('r', ""));
            } else {
                source.push_str(text)
            }
            source.push_str("\\0A");
        }
        source.push_str("\"\n");
        let object = support::llvm(
            "llc",
            &[
                &format!("-mtriple={triple}"),
                "-mcpu=pwr10",
                "-filetype=obj",
                "-o",
                "-",
            ],
            source.into_bytes(),
        );
        let data = support::llvm(
            "llvm-objcopy",
            &["-O", "binary", "--only-section=.text", "-", "-"],
            object,
        );
        assert_eq!(data.len(), 4 * samples.len());
        for ((bytes, text), actual) in samples.iter().zip(data.as_chunks::<4>().0) {
            assert_eq!(actual, bytes, "{triple} {text}");
        }
    }
}
