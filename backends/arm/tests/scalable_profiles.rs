//! LLVM profile decisions for AARCHMRS SVE and SME records outside the
//! simple SVE/SME and FEXPA comparisons.
#![cfg(feature = "asm")]

use std::collections::BTreeSet;
use std::process::Command;
use varcha_arm::*;
use varcha_core::{Error, Instruction, State};

// LLVM bundles BF16 with SME. Varcha keeps BF16 explicit. Align both
// sides of a comparison for feature implications and compound switches.
const M: u64 = SME2 | BF16;
const CONFIGS: &[(&str, u64, u64)] = &[
    ("-sve", 0, 0),
    ("+sve", SVE, 0),
    ("+sve2", SVE2, 0),
    ("+sve2p1", SVE2, ext::SVE2P1),
    ("+sve2p2", SVE2, ext::SVE2P2),
    ("+sve2p3", SVE2, ext::SVE2P3),
    ("+sme", SME | BF16, 0),
    ("+sme2", M, 0),
    ("+sme2p1", M, ext::SME2P1),
    ("+sme2p2", M, ext::SME2P2),
    ("+sme2p3", M, ext::SME2P3),
    ("+sme2,+sme-b16b16", M | SME_B16B16, 0),
    ("+sme,+sme-i16i64", SME | BF16 | SME_I16I64, 0),
    ("+sme,+sme-f64f64", SME | BF16 | SME_F64F64, 0),
    ("+sme2,+sme-f16f16", M | SME_F16F16, 0),
    ("+sme2,+sme-f8f16,+sme-f8f32", M | FP8, ext::SME_F8F16),
    ("+sme2,+sme-f8f32", M | FP8, ext::SME_F8F32),
    ("+sme2,+sme-lutv2", M, ext::SME_LUTV2),
    ("+sme2,+sme-mop4", M, ext::SME_MOP4),
    ("+sme2,+sme-tmop", M, ext::SME_TMOP),
    // Feature visibility only. Varcha does not evaluate execution in SM.
    ("+sme,+sme-fa64", SME | SVE | BF16, 0),
    ("+sve2,+sve-b16b16", SVE2 | SVE_B16B16, 0),
    (
        "+sve2,+sve-b16mm,+sve-b16b16,+sve-bfscale",
        SVE2,
        ext::SVE_B16MM,
    ),
    ("+sve2,+sve-f16f32mm", SVE2, ext::SVE_F16F32MM),
    ("+sve2,+sve-bfscale,+sve-b16b16", SVE2 | SVE_BFSCALE, 0),
    ("+sve2-aes", SVE2, ext::SVE_PMULL128),
    ("+sve2-aes,+sve-aes2", SVE2, ext::SVE_AES2),
    ("+sve2-bitperm", SVE2, ext::SVE_BITPERM),
    ("+sve2-sha3", SVE2, ext::SVE_SHA3),
    ("+sve2-sm4", SVE2, ext::SVE_SM4),
    ("+ssve-aes,+sme2p1", M, ext::SSVE_AES | ext::SVE_PMULL128),
    ("+ssve-bitperm,+sme2p1", M, ext::SSVE_BITPERM),
    (
        "+ssve-fp8dot2,+ssve-fp8dot4,+ssve-fp8fma",
        M | FP8,
        ext::SSVE_FP8DOT2,
    ),
    ("+ssve-fp8dot4,+ssve-fp8fma", M | FP8, ext::SSVE_FP8DOT4),
    ("+ssve-fp8fma", M | FP8, ext::SSVE_FP8FMA),
    (
        concat!(
            "+sve2p3,+sve2-aes,+sve-aes2,+sve2-bitperm,+sve2-sha3,+sve2-sm4,",
            "+sve-b16b16,+sve-b16mm,+sve-bfscale,+sve-f16f32mm,+f32mm,+f64mm,",
            "+f16mm,+cpa,+bf16,+i8mm,+fp8,+faminmax,+lut,+fp8dot2,+fp8dot4,",
            "+fp8fma,+f8f16mm,+f8f32mm"
        ),
        SVE2 | F32MM
            | F64MM
            | CPA
            | BF16
            | I8MM
            | FP8
            | FAMINMAX
            | LUT
            | FP8DOT2
            | FP8DOT4
            | FP8FMA
            | F8F16MM
            | F8F32MM,
        ext::SVE2P3
            | ext::SVE_AES2
            | ext::SVE_BITPERM
            | ext::SVE_SHA3
            | ext::SVE_SM4
            | ext::SVE_B16MM
            | ext::SVE_F16F32MM
            | ext::F16MM,
    ),
    (
        concat!(
            "+sme2p3,+sme-i16i64,+sme-f64f64,+sme-f16f16,+sme-b16b16,",
            "+sve-b16b16,+sve-bfscale,+sme-f8f16,+sme-f8f32,+sme-mop4,+sme-tmop,",
            "+sme-lutv2,+fp8,+faminmax,+lut,+ssve-fp8dot2,+ssve-fp8dot4,",
            "+ssve-fp8fma,+ssve-bitperm,+ssve-aes,+i8mm"
        ),
        M | SME_I16I64
            | SME_F64F64
            | SME_B16B16
            | SME_F16F16
            | SVE_B16B16
            | SVE_BFSCALE
            | FP8
            | FAMINMAX
            | LUT
            | I8MM,
        ext::SME2P3
            | ext::SME_F8F16
            | ext::SME_MOP4
            | ext::SME_TMOP
            | ext::SME_LUTV2
            | ext::SSVE_FP8DOT2
            | ext::SSVE_BITPERM
            | ext::SSVE_AES
            | ext::SVE_PMULL128,
    ),
];

#[test]
#[ignore = "Requires VARCHA_AARCHMRS and VARCHA_LLVM_ARM23 with llvm-objdump alongside llc"]
fn llvm_arm23_scalable_profiles() {
    let source = std::env::var_os("VARCHA_AARCHMRS").expect("VARCHA_AARCHMRS");
    let compiler = std::env::var_os("VARCHA_LLVM_ARM23").expect("VARCHA_LLVM_ARM23");
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/sve_inventory/later.py");
    let output = Command::new("python")
        .args(["-I", "-B"])
        .arg(script)
        .arg(source)
        .arg(compiler)
        .args(CONFIGS.iter().map(|c| c.0))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let data = String::from_utf8(output.stdout).unwrap();
    let mut records = BTreeSet::new();
    let mut enabled = 0;
    for row in data.lines() {
        let mut cols = row.split_whitespace();
        let word = u32::from_str_radix(cols.next().unwrap(), 16).unwrap();
        records.insert(cols.next().unwrap());
        let mask = u64::from_str_radix(cols.next().unwrap(), 16).unwrap();
        assert!(mask != 0 && mask >> CONFIGS.len() == 0 && cols.next().is_none());
        let bytes = word.to_le_bytes();
        for (slot, &(flags, options, extensions)) in CONFIGS.iter().enumerate() {
            let profile = A64.with_options(options).with_extensions(extensions);
            let want = mask & (1 << slot) != 0;
            let (i, state) = decode(profile, &bytes, 0, State::default(), true)
                .unwrap_or_else(|e| panic!("{row} {flags} {e:?}"));
            assert_eq!(i.available, want, "{row} {flags}");
            assert_eq!(state, State::default());
            assert_eq!(i.advance, 4);
            let built = if i.modifiers & MATRIX != 0 {
                sme::assemble(profile, 0, sme::Op::of(&i).unwrap(), i.operands())
            } else {
                sve::assemble(profile, 0, sve::Op::of(&i).unwrap(), i.operands())
            };
            let mut out = [0xcc; 4];
            if want {
                enabled += 1;
                assert_eq!(encode(&i, 0, &mut out), Ok(4), "{row} {flags}");
                assert_eq!(out, bytes);
                assert_eq!(built, Ok(Instruction { bytes: &[], ..i }), "{row} {flags}");
            } else {
                assert_eq!(built, Err(Error::Profile), "{row} {flags}");
                let request = Instruction {
                    available: true,
                    ..i
                };
                assert_eq!(
                    encode(&request, 0, &mut out),
                    Err(Error::Profile),
                    "{row} {flags}"
                );
                assert_eq!(out, [0xcc; 4]);
            }
        }
    }
    assert_eq!(records.len(), 1161);
    assert_eq!(data.lines().count(), 13355);
    assert_eq!(enabled, 137130);
}
