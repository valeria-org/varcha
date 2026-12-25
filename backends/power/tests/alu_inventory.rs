//! Arithmetic and bit operations. Reassemble Varcha's base spellings using
//! LLVM's independent PowerPC assembler, in both byte orders.
#![cfg(all(feature = "asm", feature = "format"))]
mod support;

use std::collections::BTreeSet;
use varcha_core::{Error, Profile, State};
use varcha_power::{
    integer::{self, alu},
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
    let mut ids = BTreeSet::new();
    let mut spellings = Vec::new();
    let mut invalid = 0;
    let mut parity = 0;
    for op in alu::forms() {
        let template = op.example().unwrap();
        assert_eq!(alu::Op::select(template.mnemonic), Some(op));
        let encoding = integer::encoding(&template).unwrap();
        let mask = !encoding.fixed_mask;
        assert_eq!(encoding.fixed_bits, op.code());
        assert_eq!(
            mask,
            encoding.operand_masks.iter().fold(0, |bits, k| bits | k)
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
        ] {
            fields.insert(sample & mask);
        }
        for j in 0..32 {
            if mask & 1 << j != 0 {
                fields.insert(1 << j);
            }
        }
        for sample in fields {
            let word = op.code() | sample;
            let bytes = if p.options & LITTLE_ENDIAN != 0 {
                word.to_le_bytes()
            } else {
                word.to_be_bytes()
            };
            let i = match decode(p, &bytes, 0, State::default(), true) {
                Ok((i, _)) => i,
                Err(Error::Unsupported) if p.mode == 32 && template.profile.mode == 64 => continue,
                other => panic!("{word:08x} {other:?}"),
            };
            assert_eq!(i.code, op.code());
            if !i.available {
                assert!(matches!(i.mnemonic, "darn" | "addex"));
                assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
                invalid += 1;
                continue;
            }
            ids.insert(i.code);
            let fresh = op.assemble(p, 0, i.operands()).unwrap();
            assert_eq!(fresh, varcha_core::Instruction { bytes: &[], ..i });
            assert_eq!(alu::info(&i), alu::info(&fresh));
            let mut out = [0; 4];
            encode(&fresh, 0, &mut out).unwrap();
            assert_eq!(out, bytes);
            if matches!(i.mnemonic, "prtyw" | "prtyd") {
                parity += 1;
                continue;
            }
            let mut text = String::new();
            format_aliases(&i, false, &mut text).unwrap();
            spellings.push((bytes, text));
        }
    }
    println!(
        "{} ids, {} spellings, {} reserved ({p:?})",
        ids.len(),
        spellings.len(),
        invalid
    );
    let expected = if p.mode == 32 {
        (117, 2650, 0)
    } else {
        (180, 4026, 7)
    };
    assert_eq!((ids.len(), spellings.len(), invalid), expected);
    assert_eq!(parity, if p.mode == 32 { 18 } else { 36 });
    spellings
}

#[test]
fn catalog() {
    let mut names = BTreeSet::new();
    for op in alu::forms() {
        let i = op.example().unwrap();
        assert_eq!(i.code, op.code());
        assert!(names.insert(i.mnemonic));
        let mut raw = [0; 4];
        encode(&i, 0, &mut raw).unwrap();
        assert_eq!(raw, op.code().to_be_bytes());
    }
    for (p, _) in profiles() {
        cases(p);
    }
}

#[test]
#[ignore = "uses PowerPC-enabled llc and llvm-objcopy from LLVM_BIN"]
fn llvm_alu() {
    for (p, triple) in profiles() {
        let samples = cases(p);
        let mut source = String::from("module asm \"");
        for (_, text) in &samples {
            let (name, args) = text.split_once(' ').unwrap();
            source.push_str(name);
            source.push(' ');
            source.push_str(&args.replace('r', ""));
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
