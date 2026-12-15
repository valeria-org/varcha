//! Profile decisions on non-scalable A64 instruction witnesses.
#![cfg(feature = "encode")]
use std::collections::BTreeSet;
use std::process::Command;
use varcha_arm::*;
use varcha_core::{Error, Instruction, State, Summary};

const SIMD: u64 = FP16
    | CRYPTO_EXT
    | RDM
    | DOTPROD
    | BF16
    | I8MM
    | FCMA
    | FHM
    | JSCVT
    | FRINTTS
    | FPRCVT
    | LUT
    | FAMINMAX
    | FP8
    | FP8DOT2
    | FP8DOT4
    | FP8FMA
    | F8F16MM
    | F8F32MM;
const FULL: u64 = SIMD
    | CRC32
    | LSE
    | LOR
    | LRCPC
    | LRCPC2
    | LSE128
    | CSSC
    | FLAGM
    | FLAGM2
    | PAUTH
    | PAUTH_LR
    | HBC
    | CMPBR
    | MTE
    | MTE2
    | CPA;
// These flags describe effective feature sets, including LLVM's implicit
// requirements. Each entry supplies the corresponding Varcha profile.
const CONFIGS: [(&str, u64, u64); 64] = [
    ("-sve", 0, 0),
    ("-fp-armv8", NO_FP, 0),
    ("-neon", NO_ASIMD, 0),
    ("+fullfp16", FP16, 0),
    ("+bf16", BF16, 0),
    ("+i8mm", I8MM, 0),
    ("+dotprod", DOTPROD, 0),
    ("+sha2", SHA1 | SHA256, 0),
    ("+sha3", SHA1 | SHA256 | SHA3 | SHA512, 0),
    ("+aes", AES | PMULL, 0),
    ("+sm4", SM3 | SM4, 0),
    ("+fp16fml", FP16 | FHM, 0),
    ("+flagm", FLAGM, 0),
    ("+fp8", FP8, 0),
    ("+faminmax", FAMINMAX, 0),
    ("+lse", LSE, 0),
    ("+lse128", LSE128, 0),
    ("+rcpc", LRCPC, 0),
    ("+pauth", PAUTH, 0),
    ("+cssc", CSSC, 0),
    ("+mte", MTE2, 0),
    ("+mops", 0, ext::MOPS),
    ("+crc", CRC32, 0),
    ("-fp-armv8,+crc", NO_FP | CRC32, 0),
    ("+fprcvt", FPRCVT, 0),
    ("+lut", LUT, 0),
    ("+fp8dot2", FP8 | FP8DOT2, 0),
    ("+fp8dot4", FP8 | FP8DOT4, 0),
    ("+fp8fma", FP8 | FP8FMA, 0),
    ("+f8f16mm", FP8 | F8F16MM, 0),
    ("+f8f32mm", FP8 | F8F32MM, 0),
    ("+f16f32mm", FP16, ext::F16F32MM),
    ("+f16f32dot", FP16, ext::F16F32DOT),
    ("+f16mm", FP16, ext::F16MM),
    ("+rdm", RDM, 0),
    ("+jsconv", JSCVT, 0),
    ("+complxnum", FCMA, 0),
    ("+altnzcv", FLAGM2, 0),
    ("+pauth-lr,+pauth", PAUTH_LR, 0),
    ("+hbc", HBC, 0),
    ("+cmpbr", CMPBR, 0),
    ("+cpa", CPA, 0),
    ("+lor", LOR, 0),
    ("+ls64", 0, ext::LS64_ACCDATA),
    ("+lsfe", 0, ext::LSFE),
    ("+lsui", 0, ext::LSUI),
    ("+rcpc-immo", LRCPC2, 0),
    ("+rcpc3", 0, ext::LRCPC3),
    ("+the", 0, ext::THE),
    ("+the,+d128", LSE128, ext::THE | ext::D128),
    ("+gcs", 0, ext::GCS),
    ("+lscp", 0, ext::LSCP),
    ("+mops-go,+mte", MTE2, ext::MOPS_GO),
    ("+wfxt", 0, ext::WFXT),
    ("+xs", 0, ext::XS),
    ("+sb", 0, ext::SB),
    ("+tev", 0, ext::TEV),
    ("+pan", 0, ext::PAN),
    ("+dit", 0, ext::DIT),
    ("+poe2", 0, ext::S1POE2),
    ("+fptoint", FRINTTS, 0),
    ("+complxnum,+fullfp16", FCMA | FP16, 0),
    (
        concat!(
            "+fullfp16,+aes,+sha2,+sha3,+sm4,+rdm,+dotprod,+bf16,+i8mm,+complxnum,",
            "+fp16fml,+jsconv,+fptoint,+fprcvt,+lut,+faminmax,+fp8,+fp8dot2,+fp8dot4,",
            "+fp8fma,+f8f16mm,+f8f32mm,+f16f32dot,+f16f32mm,+f16mm"
        ),
        SIMD,
        ext::F16F32DOT | ext::F16F32MM | ext::F16MM,
    ),
    ("+all", FULL, ext::MASK),
];

#[test]
#[ignore = "Requires VARCHA_AARCHMRS and VARCHA_LLVM_ARM23 with llvm-objdump alongside llc"]
fn llvm_arm23_a64_profiles() {
    check(&CONFIGS, 714997, 695557);
}

#[test]
#[ignore = "Requires VARCHA_AARCHMRS and VARCHA_LLVM_ARM23 with llvm-objdump alongside llc"]
fn llvm_arm23_a64_profiles_apple_m1() {
    check(
        &[(
            "--mcpu=apple-m1",
            APPLE_M1_LLVM.options,
            APPLE_M1_LLVM.extensions,
        )],
        16135,
        15833,
    );
}

fn check<const N: usize>(
    configs: &[(&str, u64, u64); N],
    expected_printed: u32,
    expected_enabled: u32,
) {
    let source = std::env::var_os("VARCHA_AARCHMRS").expect("VARCHA_AARCHMRS");
    let compiler = std::env::var_os("VARCHA_LLVM_ARM23").expect("VARCHA_LLVM_ARM23");
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/a64_inventory/profiles.py");
    let output = Command::new("python")
        .args(["-I", "-B"])
        .arg(script)
        .arg(source)
        .arg(compiler)
        .args(configs.iter().map(|c| c.0))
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
    let mut printed = 0;
    let readers = configs.map(|(_, options, extensions)| {
        CompactDecoder::new(A64.with_options(options).with_extensions(extensions)).unwrap()
    });
    for row in data.lines() {
        let mut cols = row.split_whitespace();
        let word = u32::from_str_radix(cols.next().unwrap(), 16).unwrap();
        records.insert(cols.next().unwrap());
        let category = cols.next().unwrap();
        let raw = u64::from_str_radix(cols.next().unwrap(), 16).unwrap();
        let mask = u64::from_str_radix(cols.next().unwrap(), 16).unwrap();
        assert!(mask & !raw == 0 && cols.next().is_none());
        printed += raw.count_ones();
        let bytes = word.to_le_bytes();
        for (slot, reader) in readers.iter().enumerate() {
            let flags = configs[slot].0;
            let want = mask & (1 << slot) != 0;
            let decoded = decode(reader.profile(), &bytes, 0, State::default(), true);
            let compact = reader.read(&bytes, 0, State::default(), true);
            assert_eq!(
                compact.map(|(i, state)| (i.expand(), state)),
                decoded,
                "{row} {flags}"
            );
            assert_eq!(
                reader.scan(&bytes, 0, State::default(), 8, true),
                decoded.map(|(i, state)| (Summary::from_instruction(&i, 8), state)),
                "{row} {flags}"
            );
            match category {
                "pstate" => {
                    // Unallocated MSR (immediate) selectors stay structural
                    // and unavailable. No profile authorizes emission.
                    let i = decoded.unwrap().0;
                    assert_eq!(i.code, system::UNALLOCATED_PSTATE, "{row} {flags}");
                    assert!(!i.available && !want, "{row} {flags}");
                    let mut out = [0xcc; 4];
                    for available in [false, true] {
                        let request = Instruction { available, ..i };
                        assert_eq!(encode(&request, 0, &mut out), Err(Error::Invalid));
                        assert_eq!(out, [0xcc; 4]);
                    }
                    continue;
                }
                "pauth" | "fp-pair" => {
                    let i = decoded.unwrap().0;
                    assert!(load::effects(&i).unwrap().constrained, "{row} {flags}");
                }
                "regular" | "writeback" | "pair" | "atomic" | "exclusive" => (),
                _ => panic!("{row}"),
            }
            let (i, state) = decoded.unwrap_or_else(|e| panic!("{row} {flags} {e:?}"));
            assert_eq!(i.available, want, "{row} {flags}");
            assert_eq!(state, State::default());
            assert_eq!(i.advance, 4);
            let mut out = [0xcc; 4];
            if want {
                enabled += 1;
                assert_eq!(encode(&i, 0, &mut out), Ok(4), "{row} {flags}");
                assert_eq!(out, bytes);
            } else {
                for available in [false, true] {
                    let request = Instruction { available, ..i };
                    let result = encode(&request, 0, &mut out);
                    if category == "regular" {
                        assert_eq!(result, Err(Error::Profile), "{row} {flags}");
                    } else {
                        assert!(
                            matches!(
                                result,
                                Err(Error::Operand | Error::Invalid | Error::Profile)
                            ),
                            "{row} {flags} {result:?}"
                        );
                    }
                    assert_eq!(out, [0xcc; 4]);
                }
            }
        }
    }
    assert_eq!(records.len(), 2183);
    assert_eq!(data.lines().count(), 22167);
    assert_eq!(printed, expected_printed);
    assert_eq!(enabled, expected_enabled);
}
