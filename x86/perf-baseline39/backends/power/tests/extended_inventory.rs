//! Compare all canonical spellings with LLVM's PowerPC assembler, except
//! BCTAR[L] and PNOP, which this LLVM build cannot assemble.
#![cfg(all(feature = "asm", feature = "format"))]
mod support;

use std::collections::BTreeSet;
use varcha_core::{Error, Instruction, Profile, State};
use varcha_power::{
    extended::{self, Op},
    *,
};

fn profiles() -> [(Profile, &'static str); 4] {
    [
        (PPC32, "powerpc"),
        (PPC32.with_options(LITTLE_ENDIAN), "powerpcle"),
        (PPC64.with_options(POWER10), "powerpc64"),
        (PPC64.with_options(POWER10 | LITTLE_ENDIAN), "powerpc64le"),
    ]
}

fn cases(p: Profile) -> Vec<([u8; 4], String)> {
    let pack = |w: u32| {
        if p.options & LITTLE_ENDIAN != 0 {
            w.to_le_bytes()
        } else {
            w.to_be_bytes()
        }
    };
    let mut ids = BTreeSet::new();
    let mut spellings = Vec::new();
    let mut skipped = 0;
    let mut reserved = 0;
    let mut invalid = 0;
    for op in extended::forms() {
        let template = op.example().unwrap();
        if template.profile.mode > p.mode {
            continue;
        }
        let enc = op.encoding();
        let mask = !enc.fixed_mask;
        assert_eq!(
            mask,
            enc.operand_masks.iter().fold(0, |bits, k| {
                assert_eq!(bits & k, 0);
                bits | k
            })
        );
        let mut fields = BTreeSet::new();
        for sample in [
            0,
            u32::MAX,
            0x0143_3000,
            0x0210_4000,
            0x0382_0000,
            0x03e0_ffff,
            0x005c_3001,
            0x0160_5555,
            0x03de_f000,
            0x02c4_e611,
        ] {
            fields.insert(sample & mask);
        }
        for j in 0..32 {
            if mask & 1 << j != 0 {
                fields.insert(1 << j);
            }
        }
        // All six UIM bits, including the bit misprinted in E.1.
        if matches!(template.mnemonic, "dtstsfi" | "dtstsfiq") {
            for uim in 0..64 {
                fields.insert((3 << 23) | (uim << 16) | (12 << 11));
            }
        }
        for sample in fields {
            let word = enc.fixed_bits | sample;
            let mut raw = [0; 8];
            let len = template.advance as usize;
            raw[..4].copy_from_slice(&pack(op.code()));
            raw[len - 4..len].copy_from_slice(&pack(word));
            let i = match decode(p, &raw[..len], 0, State::default(), true) {
                Ok((i, _)) => i,
                Err(Error::Invalid) => {
                    // A zero address register or an odd FP pair selector.
                    if matches!(template.mnemonic, "hashst" | "hashchk") {
                        assert_eq!(word >> 16 & 31, 0);
                    } else {
                        let m = extended::info(&template).unwrap();
                        assert!(
                            enc.operand_masks
                                .iter()
                                .enumerate()
                                .any(|(n, b)| m.pair_operands & 1 << n != 0
                                    && word & (b & b.wrapping_neg()) != 0)
                        );
                    }
                    invalid += 1;
                    continue;
                }
                other => panic!("{word:08x} {other:?}"),
            };
            assert_eq!(i.code, op.code());
            if !i.available {
                assert!(matches!(
                    i.mnemonic,
                    "sc" | "pnop" | "xsrqpi" | "xsrqpix" | "xsrqpxp"
                ));
                assert_eq!(extended::info(&i), None);
                assert_eq!(encode(&i, 0, &mut []), Err(Error::Invalid));
                reserved += 1;
                continue;
            }
            ids.insert(i.code);
            let fresh = op.assemble(p, 0, i.operands()).unwrap();
            assert_eq!(fresh, Instruction { bytes: &[], ..i });
            assert_eq!(extended::info(&i), extended::info(&fresh));
            let mut out = [0; 8];
            assert_eq!(encode(&fresh, 0x1234, &mut out), Ok(len));
            assert_eq!(out, raw);
            if matches!(i.mnemonic, "pnop" | "bctar" | "bctarl") {
                skipped += 1;
                continue;
            }
            let mut text = String::new();
            format_aliases(&i, false, &mut text).unwrap();
            spellings.push((pack(word), text));
        }
    }
    println!(
        "{} ids, {} spellings, {skipped} table only, {reserved} reserved, {invalid} invalid ({p:?})",
        ids.len(),
        spellings.len()
    );
    let expected = if p.mode == 32 {
        (91, 1896, 0, 8, 216)
    } else {
        (156, 3335, 84, 19, 252)
    };
    assert_eq!(
        (ids.len(), spellings.len(), skipped, reserved, invalid),
        expected
    );
    spellings
}

#[test]
fn catalog() {
    let mut names = BTreeSet::new();
    for op in extended::forms() {
        let i = op.example().unwrap();
        assert_eq!(i.code, op.code());
        assert_eq!(Op::select(i.mnemonic), Some(op));
        assert!(i.available && names.insert(i.mnemonic));
        let mut raw = [0; 8];
        let n = encode(&i, 0, &mut raw).unwrap();
        let j = decode(i.profile, &raw[..n], 0, State::default(), true)
            .unwrap()
            .0;
        assert_eq!(Instruction { bytes: &[], ..j }, i);
    }
    assert_eq!(names.len(), 156);
    for (p, _) in profiles() {
        cases(p);
    }
}

#[test]
#[ignore = "uses PowerPC-enabled llc and llvm-objcopy from LLVM_BIN"]
fn llvm_extended() {
    for (p, triple) in profiles() {
        let samples = cases(p);
        let mut source = String::from("module asm \"");
        for (_, text) in &samples {
            if let Some((name, args)) = text.split_once(' ') {
                source.push_str(name);
                source.push(' ');
                let args = args.replace(['r', 'v', 'f'], "");
                // Parentheses keep LLVM from treating '-' on the first
                // operand as a branch hint attached to the mnemonic.
                if let Some((a, b)) = args.split_once(',')
                    && a.starts_with('-')
                {
                    source.push_str(&format!("({a}),{b}"));
                } else {
                    source.push_str(&args);
                }
            } else {
                source.push_str(text);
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
        let bytes = support::llvm(
            "llvm-objcopy",
            &["-O", "binary", "--only-section=.text", "-", "-"],
            object,
        );
        assert_eq!(bytes.len(), 4 * samples.len());
        for ((expected, name), value) in samples.iter().zip(bytes.as_chunks::<4>().0) {
            assert_eq!(value, expected, "{triple} {name}");
        }
    }
}
