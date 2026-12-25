//! Canonical mnemonic and field checks. External assembly is optional.
//! The unsupported LLVM spellings are checked against the ISA separately.
#![cfg(all(feature = "asm", feature = "format"))]
mod support;

use std::collections::BTreeSet;
use varcha_core::{
    Error, Instruction,
    Operand::{Imm, Reg},
    Profile, State,
};
use varcha_power::{
    system::{self, Op},
    *,
};

fn samples(op: Op) -> BTreeSet<u32> {
    let enc = op.encoding();
    assert_eq!(enc.fixed_bits, op.code());
    let bits = enc.operand_masks.into_iter().fold(0, |mask, x| {
        assert_eq!(mask & x, 0);
        mask | x
    });
    assert_eq!(bits, !enc.fixed_mask);
    let insert = |w: u32| op.code() | (w & bits);
    let mut result = BTreeSet::new();
    if matches!(op.mnemonic(), "mfspr" | "mtspr") {
        // Every numeric selector in each direction. Rotate the GPR to
        // detect overlap or wrong placement in the split XFX field.
        for n in 0..1024_u32 {
            result.insert(insert(
                (n & 31) << 16 | (n >> 5) << 11 | (n.wrapping_mul(7) & 31) << 21,
            ));
        }
    } else {
        for v in [
            0,
            u32::MAX,
            0x0160_0000,
            0x0020_f800,
            0x03a5_3800,
            0x0023_2001,
            0x01a4_6000,
            0x0344_b000,
        ] {
            result.insert(insert(v));
        }
        for j in 0..32 {
            result.insert(insert(1 << j));
        }
        for v in 0..32 {
            result.insert(insert(v << 21 | 0x0003_2000));
        }
        for v in 0..16 {
            result.insert(insert(v << 16 | 0x0020_2000));
        }
    }
    result
}

fn compatible(i: &Instruction<'_>) -> Option<String> {
    let mut base = String::new();
    // This assembler build only implements the abbreviated versions
    // of these four instructions. Preserve all nonzero fields.
    let alias = match (i.mnemonic, i.operands()) {
        (
            "rfscv" | "urfid" | "msgsndu" | "msgclru" | "msgsnd" | "msgclr" | "msgclrp" | "slbiag",
            _,
        ) => return None,
        ("slbia", [Imm(0)])
        | ("slbmfee" | "slbmfev", [_, _, Imm(0)])
        | ("tlbiel", [_, Reg(0), Imm(0), Imm(0), Imm(0)]) => true,
        ("tlbiel" | "slbia" | "slbmfee" | "slbmfev", _) => return None,
        _ => false,
    };
    format_aliases(i, alias, &mut base).unwrap();
    if let Some((name, args)) = base.split_once(' ') {
        Some(format!("{name} {}", args.replace('r', "")))
    } else {
        Some(base)
    }
}

fn run(profile: Profile) -> Vec<([u8; 4], String)> {
    let pack = |v: u32| {
        if profile.options & LITTLE_ENDIAN == 0 {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let mut assembly = vec![];
    let mut names = BTreeSet::new();
    let mut counts = [0usize; 3];
    for op in system::forms() {
        let template = op.example().unwrap();
        if template.profile.mode > profile.mode
            || profile.mode == 32 && template.profile.options != 0
        {
            continue;
        }
        for w in samples(op) {
            let raw = pack(w);
            let i = match decode(profile, &raw, 0, State::default(), true) {
                Ok((i, _)) => i,
                Err(Error::Unsupported)
                    if profile.mode == 32 && matches!(op.mnemonic(), "dcbf" | "wait") =>
                {
                    continue;
                }
                Err(Error::Invalid) => {
                    match op.mnemonic() {
                        "tlbiel" => assert_eq!(w >> 18 & 3, 3),
                        "tlbie" => assert_eq!(w >> 17 & 7, 7),
                        "hashstp" | "hashchkp" => assert_eq!(w >> 16 & 31, 0),
                        _ => panic!("invalid {op:?} {w:08x}"),
                    }
                    counts[0] += 1;
                    continue;
                }
                other => panic!("{w:08x} {other:?}"),
            };
            assert_eq!(Op::of(&i), Some(op), "{w:08x}");
            assert_eq!(i.advance, 4);
            let mut out = [0; 4];
            if !i.available {
                assert!(matches!(
                    i.mnemonic,
                    "mfspr" | "mtspr" | "dcbf" | "wait" | "slbia"
                ));
                assert!(system::info(&i).is_none());
                assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
                assert_eq!(op.assemble(profile, 0, i.operands()), Err(Error::Invalid));
                counts[1] += 1;
                continue;
            }
            assert!(system::info(&i).is_some());
            let j = op.assemble(profile, 0, i.operands()).unwrap();
            assert_eq!(j, Instruction { bytes: &[], ..i });
            assert_eq!(encode(&j, 0x1000, &mut out), Ok(4));
            assert_eq!(out, raw);
            if let Some(text) = compatible(&i) {
                names.insert(i.mnemonic);
                assembly.push((raw, text));
            } else {
                counts[2] += 1;
            }
        }
    }
    println!(
        "{} selectors, {} LLVM samples, {} invalid, {} unavailable, {} ISA only ({profile:?})",
        names.len(),
        assembly.len(),
        counts[0],
        counts[1],
        counts[2]
    );
    let expected = if profile.mode == 32 {
        (12, 563, [0, 1831, 0])
    } else {
        (34, 1121, [38, 1832, 226])
    };
    assert_eq!((names.len(), assembly.len(), counts), expected);
    assembly
}

fn profiles() -> [(Profile, &'static str); 4] {
    [
        (PPC32, "powerpc"),
        (PPC32.with_options(LITTLE_ENDIAN), "powerpcle"),
        (PPC64.with_options(POWER10), "powerpc64"),
        (PPC64.with_options(POWER10 | LITTLE_ENDIAN), "powerpc64le"),
    ]
}

#[test]
fn catalog() {
    let mut ids = BTreeSet::new();
    for op in system::forms() {
        let i = op.example().unwrap();
        assert_eq!(Op::of(&i), Some(op));
        assert_eq!(Op::select(&i.mnemonic.to_uppercase()), Some(op));
        assert!(ids.insert(i.code) && i.available);
    }
    assert_eq!(ids.len(), 42);
    for (p, _) in profiles() {
        run(p);
    }
}

#[test]
#[ignore = "uses PowerPC-enabled llc and llvm-objcopy from LLVM_BIN"]
fn llvm_system() {
    for (p, triple) in profiles() {
        let samples = run(p);
        let mut source = String::from("module asm \"");
        for (_, text) in &samples {
            source.push_str(text);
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
