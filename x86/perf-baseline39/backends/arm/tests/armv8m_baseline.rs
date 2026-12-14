//! DDI0553B.v C2.4 wide encodings that do not require the Main Extension.
use varcha_arm::*;
use varcha_core::{Error, Profile, State};

const BASE: Profile = THUMB
    .with_options(M_PROFILE)
    .with_extensions_hi(thumb16::BASELINE);
const SECURE: Profile = BASE.with_extensions_hi(thumb16::BASELINE | status::SECURITY);
const MAIN: Profile = THUMB
    .with_options(M_PROFILE)
    .with_extensions_hi(mve::MAIN | status::SECURITY);

// LLVM MC 21.1.0, thumbv8m.base +8msecext. UDF.W uses thumbv8.1m.main
// for the assembler cross-check (DDI0553B.v C2.4.259 T2 also permits Baseline).
const WIDE: &[(u32, &str)] = &[
    (0xf000_b802, "b.w #4"),
    (0xf000_f804, "bl #8"),
    (0xf3bf_8f2f, "clrex"),
    (0xf3bf_8f5f, "dmb sy"),
    (0xf3bf_8f4f, "dsb sy"),
    (0xf3bf_8f6f, "isb sy"),
    (0xe8d2_1faf, "lda r1,[r2]"),
    (0xe8d2_1f8f, "ldab r1,[r2]"),
    (0xe8d2_1fef, "ldaex r1,[r2]"),
    (0xe8d2_1fcf, "ldaexb r1,[r2]"),
    (0xe8d2_1fdf, "ldaexh r1,[r2]"),
    (0xe8d2_1f9f, "ldah r1,[r2]"),
    (0xe852_1f00, "ldrex r1,[r2]"),
    (0xe8d2_1f4f, "ldrexb r1,[r2]"),
    (0xe8d2_1f5f, "ldrexh r1,[r2]"),
    (0xf64d_24be, "movw r4,#0xdabe"),
    (0xf6cd_24be, "movt r4,#0xdabe"),
    (0xf3ef_8210, "mrs r2,primask"),
    (0xf382_8810, "msr primask,r2"),
    (0xfb91_f0f2, "sdiv r0,r1,r2"),
    (0xe97f_e97f, "sg"),
    (0xe8c2_1faf, "stl r1,[r2]"),
    (0xe8c2_1f8f, "stlb r1,[r2]"),
    (0xe8c2_1fe0, "stlex r0,r1,[r2]"),
    (0xe8c2_1fc0, "stlexb r0,r1,[r2]"),
    (0xe8c2_1fd0, "stlexh r0,r1,[r2]"),
    (0xe8c2_1f9f, "stlh r1,[r2]"),
    (0xe842_1000, "strex r0,r1,[r2]"),
    (0xe8c2_1f40, "strexb r0,r1,[r2]"),
    (0xe8c2_1f50, "strexh r0,r1,[r2]"),
    (0xe841_f200, "tt r2,r1"),
    (0xf7f0_a4d2, "udf.w #1234"),
    (0xfbb1_f0f2, "udiv r0,r1,r2"),
    (0xe841_f240, "ttt r2,r1"),
    (0xe841_f280, "tta r2,r1"),
    (0xe841_f2c0, "ttat r2,r1"),
];

fn wire(w: u32, big: bool) -> [u8; 4] {
    if big {
        w.to_be_bytes()
    } else {
        w.rotate_left(16).to_le_bytes()
    }
}

#[test]
fn shared_wide_forms() {
    assert_eq!(WIDE.len(), 36);
    for &(w, name) in WIDE {
        for big in [false, true] {
            let raw = wire(w, big);
            for p in [SECURE, MAIN] {
                let p = p.with_options(p.options | if big { BIG_ENDIAN } else { 0 });
                let i = decode(p, &raw, 0, State::default(), true).unwrap().0;
                assert_eq!(i.mnemonic, name.split_whitespace().next().unwrap());
                assert!(i.available);
                #[cfg(feature = "encode")]
                {
                    let mut out = [0; 4];
                    assert_eq!(encode(&i, 0, &mut out), Ok(4));
                    assert_eq!(out, raw);
                }
            }
        }
    }
}

#[test]
fn main_extension_and_register_banks() {
    for w in [
        0xf000_8000, // B conditional T3
        0xf3af_8000, // NOP.W
        0xfa01_f002, // LSL.W
        0xf04f_0001, // MOV.W
        0xe9d1_2301, // LDRD
        0xf8d0_0004, // LDR.W
        0xf042_c009, // WLS
        0xe89f_8001, // CLRM
    ] {
        let raw = wire(w, false);
        assert!(
            decode(MAIN, &raw, 0, State::default(), true)
                .unwrap()
                .0
                .available,
            "{w:x}"
        );
        assert_eq!(
            decode(BASE, &raw, 0, State::default(), true),
            Err(Error::Profile)
        );
    }
    for p in [BASE, SECURE] {
        for op in [0xf3ef_8000, 0xf380_8800] {
            for id in [
                8, 9, 10, 11, 16, 17, 18, 19, 20, 136, 137, 138, 139, 145, 147,
            ] {
                let raw = wire(op | id, false);
                let i = decode(p, &raw, 0, State::default(), true).unwrap().0;
                let enabled = matches!(id, 8 | 9 | 16 | 20)
                    || p == SECURE && matches!(id, 10 | 11 | 136 | 137);
                assert_eq!(i.available, enabled, "{i:?}");
                #[cfg(feature = "encode")]
                assert_eq!(encode(&i, 0, &mut [0; 4]).is_ok(), enabled);
            }
        }
    }
    let raw = wire(0xf380_8401, false);
    assert_eq!(
        decode(SECURE, &raw, 0, State::default(), true),
        Err(Error::Profile)
    );
    assert!(control32::Op::named(BASE, "nop.w", 0).is_none());
    assert!(control32::Op::named(BASE, "nop", 0).is_some());
}

#[test]
#[ignore = "uses llvm-mc for Baseline wide diagrams"]
fn llvm_wide_baseline() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    for big in [false, true] {
        for base in [true, false] {
            let arch = match (big, base) {
                (false, true) => "thumbv8m.base",
                (true, true) => "thumbebv8m.base",
                (false, false) => "thumbv8.1m.main",
                (true, false) => "thumbebv8.1m.main",
            };
            let mut child = Command::new("llvm-mc")
                .args([
                    &format!("-triple={arch}"),
                    "-mattr=+8msecext",
                    "-show-encoding",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut expected = Vec::new();
            for &(word, line) in WIDE {
                if base && line.starts_with("udf.w") {
                    continue;
                }
                writeln!(child.stdin.as_mut().unwrap(), "{line}").unwrap();
                expected.push(wire(word, big));
            }
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let actual: Vec<[u8; 4]> = String::from_utf8(output.stdout)
                .unwrap()
                .lines()
                .filter_map(|s| s.split_once("encoding: ["))
                .map(|(_, data)| {
                    data.trim_end_matches(']')
                        .split(',')
                        .map(|b| u8::from_str_radix(&b[2..], 16).unwrap())
                        .collect::<Vec<_>>()
                        .try_into()
                        .unwrap()
                })
                .collect();
            assert_eq!(actual, expected);
        }
    }
}
