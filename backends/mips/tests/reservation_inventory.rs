//! Exhaustive register combinations for the paired selectors. LLVM lacks
//! their mnemonics, so the optional assembler check covers LLE and SCE.
#![cfg(all(feature = "encode", feature = "format"))]
mod support;
use support::llvm;
use varcha_core::{
    Error, Memory,
    Operand::{Mem, Reg},
    Profile, State, Syntax,
};
use varcha_mips::*;

fn bytes(p: Profile, word: u32) -> [u8; 4] {
    if p.options & BIG_ENDIAN != 0 {
        word.to_be_bytes()
    } else if p.options & MICROMIPS != 0 {
        word.rotate_left(16).to_le_bytes()
    } else {
        word.to_le_bytes()
    }
}

#[test]
fn all_paired_fields() {
    let mut total = 0;
    let mut unpredictable = 0;
    for base in [MIPS32, MIPS64] {
        for mode in [0, MICROMIPS] {
            for endian in [0, BIG_ENDIAN] {
                let p = base.with_options(mode | endian | R6 | EVA);
                // Standard SPECIAL3 bits 5..0, POOL32C bits 15..9 and
                // total transfer size from the individual ISA diagrams.
                for (name, function, pool, width) in [
                    ("llwp", 0b110110, 0b0001000, 64),
                    ("scwp", 0b100110, 0b1001000, 64),
                    ("lldp", 0b110111, 0b0101000, 128),
                    ("scdp", 0b100111, 0b1101000, 128),
                    ("llwpe", 0b101110, 0b0110010, 64),
                    ("scwpe", 0b011110, 0b1010000, 64),
                ] {
                    if width == 128 && p.mode != 64 {
                        continue;
                    }
                    for fields in 0u32..1 << 15 {
                        let rt = fields & 31;
                        let rd = fields >> 5 & 31;
                        let address = fields >> 10;
                        let word = if mode == 0 {
                            31 << 26 | address << 21 | rt << 16 | rd << 11 | 1 << 6 | function
                        } else {
                            24 << 26 | rt << 21 | address << 16 | pool << 9 | rd << 4
                        };
                        let wire = bytes(p, word);
                        let i = decode(p, &wire, 0, State::default(), true).unwrap().0;
                        let memory = Mem(Memory {
                            base: address as u16,
                            width,
                            ..Default::default()
                        });
                        assert!(i.available);
                        assert_eq!(i.mnemonic, name, "{p:?} {word:08x}");
                        assert_eq!(i.operands(), &[Reg(rt as u16), Reg(rd as u16), memory]);
                        let store = name.starts_with('s');
                        assert_eq!(
                            (i.effects.reads, i.effects.writes),
                            if store { (3, 5) } else { (4, 3) }
                        );
                        let mut out = [0; 4];
                        let constrained = !store && rt == rd && rt != 0;
                        assert_eq!(i.modifiers & PAIR_UNPREDICTABLE != 0, constrained);
                        if constrained {
                            assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
                            unpredictable += 1;
                        } else {
                            assert_eq!(encode(&i, 0, &mut out), Ok(4));
                            assert_eq!(out, wire);
                        }
                        total += 1;
                    }
                }
            }
        }
    }
    assert_eq!((total, unpredictable), (1_310_720, 19_840));
}

fn single_samples(p: Profile) -> Vec<(String, [u8; 4])> {
    let mut samples = Vec::new();
    for (name, standard, micro) in [
        ("lle", 0x7c83_002e, 0x6064_6c00),
        ("sce", 0x7c83_001e, 0x6064_ac00),
    ] {
        for offset in -256i32..256 {
            let encoded = offset as u32 & 511;
            let word = if p.options & MICROMIPS == 0 {
                standard | encoded << 7
            } else {
                micro | encoded
            };
            let wire = bytes(p, word);
            let i = decode(p, &wire, 0, State::default(), true).unwrap().0;
            let mut out = [0; 4];
            assert_eq!(encode(&i, 0, &mut out), Ok(4));
            assert_eq!(wire, out);
            let mut text = String::new();
            format(&i, Syntax::Default, &mut text).unwrap();
            assert_eq!(text, format!("{name} $3, {offset}($4)"));
            samples.push((text, wire));
        }
    }
    samples
}

#[test]
fn eva_offsets() {
    for base in [MIPS32, MIPS64] {
        for mode in [0, MICROMIPS, R6, MICROMIPS | R6] {
            for order in [0, BIG_ENDIAN] {
                let p = base.with_options(EVA | mode | order);
                assert_eq!(single_samples(p).len(), 1024);
            }
        }
    }
}

#[test]
#[ignore = "Requires MIPS-enabled llc and llvm-objcopy"]
fn llvm_eva_offsets() {
    let mut count = 0;
    for (base, cpu, revision, be, le) in [
        (MIPS32, "mips32r5", 0, "mips", "mipsel"),
        (MIPS32, "mips32r6", R6, "mips", "mipsel"),
        (MIPS64, "mips64r5", 0, "mips64", "mips64el"),
        (MIPS64, "mips64r6", R6, "mips64", "mips64el"),
    ] {
        for (mode, features) in [(0, "+eva"), (MICROMIPS, "+micromips,+eva")] {
            if base.mode == 64 && mode == MICROMIPS {
                continue;
            }
            for (endian, triple) in [(0, le), (BIG_ENDIAN, be)] {
                let p = base.with_options(EVA | revision | mode | endian);
                let samples = single_samples(p);
                let mut src = String::from(r#"module asm ".set noreorder\0A.set noat\0A"#);
                for (text, _) in &samples {
                    src.push_str(text);
                    src.push_str("\\0A");
                }
                src.push_str("\"\n");
                let obj = llvm(
                    "llc",
                    &[
                        &format!("-mtriple={triple}"),
                        &format!("-mcpu={cpu}"),
                        &format!("-mattr={features}"),
                        "-filetype=obj",
                        "-o",
                        "-",
                    ],
                    src.into_bytes(),
                );
                let data = llvm(
                    "llvm-objcopy",
                    &["-O", "binary", "--only-section=.text", "-", "-"],
                    obj,
                );
                assert_eq!(data.len(), 4 * samples.len());
                for ((text, expected), got) in samples.iter().zip(data.as_chunks::<4>().0) {
                    assert_eq!(expected, got, "{cpu} {triple} {features} {text}");
                }
                count += samples.len();
                println!(
                    "LLVM matched {} samples for {cpu} {triple} {features}",
                    samples.len()
                );
            }
        }
    }
    assert_eq!(count, 12_288);
}
