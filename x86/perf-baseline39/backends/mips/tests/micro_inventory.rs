//! Exhaustive first-halfword validation, wide samples and optional LLVM checks.
#![cfg(all(feature = "encode", feature = "format"))]
mod support;
use std::collections::BTreeSet;
use support::llvm;
use varcha_core::{Error, Instruction, Operand, Profile, State, Syntax};
use varcha_mips::*;
#[path = "micro/floating.rs"]
mod floating;

fn check(i: &Instruction<'_>) {
    let mut buffer = [0; 4];
    if !i.available {
        if fp_effects(i).is_some() {
            assert_eq!(encode(i, i.ip, &mut buffer), Err(Error::Profile));
            #[cfg(feature = "asm")]
            assert_eq!(
                fp_from_code(i.profile, i.ip, i.code, i.operands()).unwrap_err(),
                Error::Profile
            );
            let extra = if i.profile.options & R6 == 0 {
                FP64 | UFR | PAIRED_SINGLE
            } else {
                FP64 | FRE
            };
            let p = i
                .profile
                .with_options(i.profile.options & !(NO_FPU | FP32) | extra);
            let enabled = decode(p, i.bytes, i.ip, State::default(), true).unwrap().0;
            assert!(enabled.available);
            assert_eq!((enabled.code, enabled.operands()), (i.code, i.operands()));
            return check(&enabled);
        }
        let requires = match i.mnemonic {
            "tlbinv" | "tlbinvf" => TLBINV,
            "mfhc0" | "mthc0" => XPA,
            "eretnc" => LLB,
            "cop2" | "lwc2" | "swc2" | "ldc2" | "sdc2" | "mfc2" | "mtc2" | "mfhc2" | "mthc2"
            | "dmfc2" | "dmtc2" | "cfc2" | "ctc2" | "bc2f" | "bc2t" | "bc2eqzc" | "bc2nezc" => COP2,
            _ => EVA,
        };
        assert_eq!(encode(i, i.ip, &mut buffer), Err(Error::Profile));
        let p = i.profile.with_options(i.profile.options | requires);
        let enabled = decode(p, i.bytes, i.ip, State::default(), true).unwrap().0;
        assert!(enabled.available);
        return check(&enabled);
    }
    if i.modifiers & UNPREDICTABLE != 0 {
        assert!(matches!(
            i.mnemonic,
            "lwp" | "ldp" | "swp" | "sdp" | "lwm32" | "ldm"
        ));
        assert_eq!(encode(i, i.ip, &mut buffer), Err(Error::Operand));
        return;
    }
    if i.modifiers & PAIR_UNPREDICTABLE != 0 {
        assert_eq!(i.operands[0], i.operands[1]);
        assert_eq!(encode(i, i.ip, &mut buffer), Err(Error::Operand));
        return;
    }
    let len = encode(i, i.ip, &mut buffer).unwrap_or_else(|e| panic!("{i:?} {e:?}"));
    assert_eq!(&buffer[..len], i.bytes, "{i:?}");
    #[cfg(feature = "asm")]
    {
        let copy = micro::from_code(i.profile, i.ip, i.code, i.operands())
            .unwrap_or_else(|e| panic!("{i:?} {e:?}"));
        assert_eq!(copy.mnemonic, i.mnemonic);
        assert_eq!(copy.modifiers, i.modifiers);
        assert_eq!(copy.effects, i.effects);
    }
}

#[test]
fn first_halfword_space() {
    for revision in [0, R6] {
        for base in [MIPS32, MIPS64] {
            let p = base.with_options(MICROMIPS | revision);
            let mut short = 0;
            let mut wide = 0;
            let mut forms = BTreeSet::new();
            for half in 0..=u16::MAX {
                let b = half.to_le_bytes();
                let result = decode(p, &b, 0x1002, State::default(), false);
                if matches!(half >> 10 & 7, 1..=3) {
                    match result {
                        Ok((i, _)) => {
                            assert_eq!(i.advance, 2);
                            check(&i);
                            short += 1;
                            forms.insert(i.code);
                        }
                        Err(Error::Unsupported) => (),
                        e => panic!("{half:04x} {e:?}"),
                    }
                    continue;
                }
                assert_eq!(result.unwrap_err(), Error::NeedMore(2));
                wide += 1;
                // Sample two independent low halves at every wide prefix.
                for low in [0u16, half.wrapping_mul(40503).wrapping_add(17)] {
                    let bytes = [b[0], b[1], low as u8, (low >> 8) as u8];
                    if let Ok((i, _)) = decode(p, &bytes, 0x1002, State::default(), true) {
                        assert_eq!(i.advance, 4);
                        check(&i);
                    }
                }
            }
            println!(
                "{}-bit R6={} {short} narrow words, {} narrow forms, {wide} wide prefixes",
                p.mode,
                revision != 0,
                forms.len()
            );
            assert_eq!(wide, 40960);
            assert_eq!(
                (short, forms.len()),
                if revision == 0 {
                    (20608, 39)
                } else {
                    (20480, 35)
                }
            );
        }
    }
}

fn compare(cpu: &str, p: Profile, words: &[u32], width: usize) {
    compare_features(cpu, p, words, width, "+micromips")
}

fn compare_features(cpu: &str, p: Profile, words: &[u32], width: usize, features: &str) {
    let mut source = String::from("module asm \".set micromips\\0A.set noreorder\\0A.set noat\\0A");
    let mut samples = vec![];
    let mut forms = BTreeSet::new();
    for &w in words {
        let bytes = if p.options & BIG_ENDIAN != 0 {
            w.to_be_bytes()
        } else {
            w.rotate_left(16).to_le_bytes()
        };
        let (i, _) = decode(p, &bytes[..width], 0x100000, State::default(), true)
            .unwrap_or_else(|e| panic!("{w:08x} {e:?}"));
        check(&i);
        let mut text = String::new();
        format(&i, Syntax::Default, &mut text).unwrap();
        if let Some(Operand::Target(t)) = i.operands().last() {
            let split = text.rfind(' ').unwrap() + 1;
            text.truncate(split);
            text.push_str(&((*t as i64) - (i.ip + i.advance) as i64).to_string());
        }
        source.push_str(&text);
        source.push_str("\\0A");
        samples.push((text, bytes));
        forms.insert(i.code);
    }
    source.push_str("\"\n");
    let triple = if p.options & BIG_ENDIAN == 0 {
        "mipsel"
    } else {
        "mips"
    };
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
        source.into_bytes(),
    );
    let data = llvm(
        "llvm-objcopy",
        &["-O", "binary", "--only-section=.text", "-", "-"],
        obj,
    );
    for ((text, bytes), actual) in samples.iter().zip(data.chunks(width)) {
        assert_eq!(actual, &bytes[..width], "{cpu} {triple} {text}");
    }
    assert_eq!(data.len(), width * samples.len());
    println!(
        "{cpu} {features} {triple} {}-bit matched {} samples in {} forms",
        width * 8,
        samples.len(),
        forms.len()
    );
}

#[test]
#[ignore = "Requires MIPS-enabled llc and llvm-objcopy"]
fn llvm_integrated_assembler() {
    for (revision, cpu) in [(0, "mips32r3"), (R6, "mips32r6")] {
        let mut narrow = vec![];
        for h in 0..=u16::MAX {
            let bytes = h.to_le_bytes();
            let Ok((i, _)) = decode(
                MIPS32.with_options(MICROMIPS | revision),
                &bytes,
                0x1000,
                State::default(),
                true,
            ) else {
                continue;
            };
            // LLVM 23.1.5 lacks these stand-alone spellings.
            if !matches!(i.mnemonic, "jalr16" | "jalrc16") {
                narrow.push(u32::from(h) << 16);
            }
        }
        let mut wide = vec![];
        for offset in [2, 8, 128, 0xfffc] {
            let branches: &[u32] = if revision == 0 {
                &[
                    0x9483, 0xb483, 0x4003, 0x4043, 0x4083, 0x40c3, 0x40e3, 0x40a3, 0x4023, 0x4063,
                    0x4223, 0x4263,
                ]
            } else {
                &[
                    0x9400, 0xb400, 0x8080, 0xa080, 0x7483, 0x7c83, 0xd483, 0xf483, 0xe083, 0xc083,
                    0xd463, 0xf463, 0xf460, 0xd460, 0x7460, 0x7c60, 0xc060, 0xc063, 0xe060, 0xe063,
                    0x7464, 0x7c64,
                ]
            };
            for &h in branches {
                wide.push(h << 16 | offset);
            }
            wide.push((if revision == 0 { 0x41a3 } else { 0x1060 }) << 16 | offset);
        }
        for (rt, rs) in [(3u32, 4), (7, 17), (25, 12), (30, 14)] {
            let regs = rt << 21 | rs << 16;
            for k in [
                0, 0x40, 0x80, 0xc0, 0x10, 0x50, 0x90, 0xd0, 0x110, 0x150, 0x190, 0x1d0, 0x250,
                0x290, 0x2d0, 0x310, 0x350, 0x390,
            ] {
                for rd in [3, 8, 15, 28] {
                    wide.push(regs | rd << 11 | k)
                }
            }
            let extra: &[u32] = if revision == 0 {
                &[0x210, 0x18, 0x58, 0x118]
            } else {
                &[
                    0x18, 0x58, 0x98, 0xd8, 0x118, 0x158, 0x198, 0x1d8, 0x140, 0x180,
                ]
            };
            for &k in extra {
                wide.push(regs | 9 << 11 | k)
            }
            for k in [0x2b3c, 0x3b3c, 0x7b3c, 0x296c, 0x514c] {
                wide.push(regs | k)
            }
            for op in [4, 5, 6, 7, 12, 13, 14, 15, 20, 28, 36, 44, 52, 62, 63] {
                for imm in [0, 1, 128, 0x7fff, 0x8000, 0xffff] {
                    wide.push(op << 26 | regs | imm);
                }
            }
            for k in [3, 11] {
                for imm in [0, 63, 255, 256, 511] {
                    wide.push(24 << 26 | regs | k << 12 | imm)
                }
            }
        }
        for order in [0, BIG_ENDIAN] {
            let p = MIPS32.with_options(MICROMIPS | revision | order);
            compare(cpu, p, &narrow, 2);
            compare(cpu, p, &wide, 4);
        }
    }
}
