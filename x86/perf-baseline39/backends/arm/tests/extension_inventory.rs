//! Independent assembly checks for crypto, CRC and A64 system registers.
#![cfg(all(feature = "encode", feature = "format"))]
use std::io::Write;
use std::process::{Command, Stdio};
use varcha_arm::{crypto::*, *};
use varcha_core::{Error, Profile, State, Syntax};

const OPS: [Op; 41] = [
    AESE, AESD, AESMC, AESIMC, PMULL64, PMULL2, SHA1C, SHA1P, SHA1M, SHA1H, SHA1SU0, SHA1SU1,
    SHA256H, SHA256H2, SHA256SU0, SHA256SU1, SHA512H, SHA512H2, SHA512SU0, SHA512SU1, EOR3, BCAX,
    RAX1, XAR, SM3SS1, SM3TT1A, SM3TT1B, SM3TT2A, SM3TT2B, SM3PARTW1, SM3PARTW2, SM4E, SM4EKEY,
    CRC32B, CRC32H, CRC32W, CRC32X, CRC32CB, CRC32CH, CRC32CW, CRC32CX,
];

// Vary all register bits independently of the backend's packing functions.
// AArch32 vector fields identify D registers and Q operands must start even.
fn mask(p: Profile, op: Op) -> u32 {
    let pair = matches!(
        op,
        AESE | AESD | AESMC | AESIMC | SHA1H | SHA1SU1 | SHA256SU0 | SHA512SU0 | SM4E
    );
    if p.mode == 64 {
        match op {
            _ if pair => 0x3ff,
            EOR3 | BCAX | SM3SS1 => 0x1f7fff,
            XAR => 0x1fffff,
            SM3TT1A | SM3TT1B | SM3TT2A | SM3TT2B => 0x1f33ff,
            _ => 0x1f03ff,
        }
    } else if op.feature() == CRC32 {
        if p.mode == 32 { 0x000ff00f } else { 0x000f0f0f }
    } else if pair {
        0x0040e02e
    } else if op == PMULL64 {
        0x004fe0af
    } else {
        0x004ee0ae
    }
}

fn samples(p: Profile) -> Vec<([u8; 4], String)> {
    let mut cases = Vec::new();
    for op in OPS {
        let Some(code) = op.code(p) else { continue };
        let profile = p.with_options(p.options | op.feature());
        for sample in [0, 0x0012_3405, 0x004a_bcd2, 0x005e_e9ee] {
            let word = code | (sample & mask(p, op));
            let bytes = if p.options & BIG_ENDIAN != 0 {
                word.to_be_bytes()
            } else if p.mode == 16 {
                word.rotate_left(16).to_le_bytes()
            } else {
                word.to_le_bytes()
            };
            let (i, _) = decode(profile, &bytes, 0, State::default(), true)
                .unwrap_or_else(|e| panic!("{p:?} {word:08x} {e:?}"));
            assert_eq!(operation(&i), Some(op));
            assert_eq!(i.code, code);
            assert!(matches!(
                decode(p, &bytes, 0, State::default(), true),
                Err(Error::Unsupported)
            ));
            let mut out = [0; 4];
            assert_eq!(encode(&i, 0, &mut out), Ok(4));
            assert_eq!(bytes, out);
            #[cfg(feature = "asm")]
            {
                let built = assemble(profile, 0, op, i.operands()).unwrap();
                assert_eq!(built.effects, i.effects);
                assert_eq!(encode(&built, 0, &mut out), Ok(4));
                assert_eq!(bytes, out);
            }
            let mut line = String::new();
            format(&i, Syntax::Default, &mut line).unwrap();
            cases.push((bytes, line));
        }
    }
    assert_eq!(cases.len(), 4 * if p.mode == 64 { 41 } else { 21 });
    cases
}
#[test]
fn profiles_and_register_fields() {
    samples(A64);
    for p in [A32, THUMB] {
        samples(p);
        samples(p.with_options(BIG_ENDIAN));
    }
}

#[test]
#[ignore = "Requires llvm-mc with Arm, Thumb and AArch64 crypto support"]
fn llvm_crypto() {
    for (p, triple, attr) in [
        (A64, "aarch64", "-mattr=+crypto,+sha3,+sm4,+crc"),
        (A32, "armv8a", "-mattr=+crypto,+crc,+db"),
        (THUMB, "thumbv8a", "-mattr=+crypto,+crc,+db"),
    ] {
        let cases = samples(p);
        compare(&cases, p, triple, attr);
        println!("{triple} matched {} crypto and CRC encodings", cases.len());
    }
}

fn compare(cases: &[([u8; 4], String)], p: Profile, triple: &str, attr: &str) {
    let mut proc = Command::new("llvm-mc")
        .args(["-triple", triple, attr, "-show-encoding"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = proc.stdin.take().unwrap();
    let mut source = String::new();
    if p.mode != 64 {
        source.push_str(".syntax unified\n");
    }
    for (_, line) in cases {
        source.push_str(line);
        source.push('\n');
    }
    let writer = std::thread::spawn(move || input.write_all(source.as_bytes()));
    let output = proc.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(1200)])
    );
    let listing = String::from_utf8(output.stdout).unwrap();
    let mut lines = listing
        .lines()
        .filter_map(|s| s.split_once("encoding: [").map(|(_, tail)| tail));
    for (bytes, line) in cases {
        let expected = bytes.map(|byte| format!("0x{byte:02x}")).join(",");
        assert_eq!(
            lines.next().unwrap().split_once(']').unwrap().0,
            expected,
            "{line}"
        );
    }
    assert!(lines.next().is_none());
}

#[test]
#[cfg(feature = "asm")]
#[ignore = "Requires llvm-mc with AArch64 and the apple-m1 CPU"]
fn llvm_apple_system_fields() {
    // Independent generic spellings from the public register inventories.
    // LLVM verifies encoding in both directions. It does not validate names
    // used by XNU, Linux or m1n1, or access permissions at runtime.
    let fields = [
        ("hid0", "s3_0_c15_c0_0"),
        ("hid1", "s3_0_c15_c1_0"),
        ("hid3", "s3_0_c15_c3_0"),
        ("hid4", "s3_0_c15_c4_0"),
        ("hid5", "s3_0_c15_c5_0"),
        ("hid7", "s3_0_c15_c7_0"),
        ("hid9", "s3_0_c15_c9_0"),
        ("hid11", "s3_0_c15_c11_0"),
        ("hid13", "s3_0_c15_c14_0"),
        ("hid14", "s3_0_c15_c15_0"),
        ("hid16", "s3_0_c15_c15_2"),
        ("hid18", "s3_0_c15_c11_2"),
        ("hid21", "s3_0_c15_c1_3"),
        ("ehid4", "s3_0_c15_c4_1"),
        ("ehid9", "s3_0_c15_c9_1"),
        ("ehid10", "s3_0_c15_c10_1"),
        ("ehid20", "s3_0_c15_c1_2"),
        ("amx_ctl_el1", "s3_4_c15_c1_4"),
        ("amx_ctx_el1", "s3_4_c15_c5_0"),
        ("siq_cfg_el1", "s3_4_c15_c10_4"),
        ("acc_cfg", "s3_5_c15_c4_0"),
        ("cyc_ovrd", "s3_5_c15_c5_0"),
        ("ipi_cr_el1", "s3_5_c15_c3_1"),
        ("ipi_sr_el1", "s3_5_c15_c1_1"),
        ("ipi_rr_global_el1", "s3_5_c15_c0_1"),
        ("ipi_rr_local_el1", "s3_5_c15_c0_0"),
        ("pmcr0_el1", "s3_1_c15_c0_0"),
        ("pmcr1_el1", "s3_1_c15_c1_0"),
        ("pmcr1_el12", "s3_1_c15_c7_2"),
        ("pmcr2_el1", "s3_1_c15_c2_0"),
        ("pmcr3_el1", "s3_1_c15_c3_0"),
        ("pmcr4_el1", "s3_1_c15_c4_0"),
        ("pmesr0_el1", "s3_1_c15_c5_0"),
        ("pmesr1_el1", "s3_1_c15_c6_0"),
        ("pmsr_el1", "s3_1_c15_c13_0"),
        ("pmc0_el1", "s3_2_c15_c0_0"),
        ("pmc1_el1", "s3_2_c15_c1_0"),
        ("pmc2_el1", "s3_2_c15_c2_0"),
        ("pmc3_el1", "s3_2_c15_c3_0"),
        ("pmc4_el1", "s3_2_c15_c4_0"),
        ("pmc5_el1", "s3_2_c15_c5_0"),
        ("pmc6_el1", "s3_2_c15_c6_0"),
        ("pmc7_el1", "s3_2_c15_c7_0"),
        ("pmc8_el1", "s3_2_c15_c9_0"),
        ("pmc9_el1", "s3_2_c15_c10_0"),
    ];
    assert_eq!(fields.len(), apple::M1_REGISTERS.len());
    let mut cases = Vec::new();
    for (alias, selector) in fields {
        let reg = apple::register(alias).unwrap();
        for read in [false, true] {
            let i = system::transfer(APPLE_M1_MAX, 0, read, reg, 25).unwrap();
            let mut out = [0; 4];
            assert_eq!(encode(&i, 0, &mut out), Ok(4));
            let line = if read {
                format!("mrs x25, {selector}")
            } else {
                format!("msr {selector}, x25")
            };
            cases.push((out, line));
        }
    }
    compare(&cases, APPLE_M1_MAX, "arm64-apple-darwin", "-mcpu=apple-m1");
    println!(
        "apple-m1 matched {} generic register encodings",
        cases.len()
    );
}

#[test]
#[ignore = "Requires llvm-mc with AArch64"]
fn llvm_system_fields() {
    // Test every op0=1/2/3 field combination in both directions. Generic
    // system register names assemble even if the hardware register is absent.
    let mut cases = Vec::new();
    for read in [false, true] {
        for fields in 0x4000..=0xffffu32 {
            let rt = if fields < 0x8000 { 31 } else { 3 };
            let word = 0xd500_0000 | u32::from(read) << 21 | fields << 5 | rt;
            let bytes = word.to_le_bytes();
            let (i, _) = decode(A64, &bytes, 0, State::default(), true).unwrap();
            assert_eq!(
                i.mnemonic,
                match (read, fields < 0x8000) {
                    (true, true) => "sysl",
                    (false, true) => "sys",
                    (true, false) => "mrs",
                    (false, false) => "msr",
                }
            );
            let mut out = [0; 4];
            assert_eq!(encode(&i, 0, &mut out), Ok(4));
            assert_eq!(out, bytes);
            let mut line = String::new();
            // Test the underlying numeric fields even where newer architecture
            // editions assign an alias unknown to this v8.6-A assembler.
            let options = varcha_core::printing::Options {
                no_aliases: true,
                ..Default::default()
            };
            render(
                &i,
                &mut varcha_core::printing::Printer::new(&mut line, options, None, None),
            )
            .unwrap();
            cases.push((bytes, line));
        }
    }
    assert_eq!(cases.len(), 98_304);
    compare(&cases, A64, "aarch64", "-mattr=+v8.6a");
    println!(
        "aarch64 matched {} SYS, SYSL, MRS and MSR encodings",
        cases.len()
    );
}
