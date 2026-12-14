//! Independent spot checks of EVEX map 0F conversions using LLVM MC 21.1.
#[cfg(feature = "encode")]
use varcha_core::Error;
use varcha_core::Operand;
use varcha_x86::*;

#[test]
fn rounding_depends_on_w_for_e6() {
    // Intel XED 65b44abb, avx512-foundation-isa.xed.txt, W0 register
    // BCRC=1 selects FIX_ROUND_LEN512, ignoring rc/sae. W1 uses rounding.
    for (ll, rounding) in [
        Rounding::Nearest,
        Rounding::Down,
        Rounding::Up,
        Rounding::TowardZero,
    ]
    .into_iter()
    .enumerate()
    {
        let mut bytes = [0x62, 0xb1, 0x7e, 0x18 | (ll as u8) << 5, 0xe6, 0xcb];
        let (exact, _) = decode_fields(DEFAULT, &bytes, 0, true).unwrap();
        assert_eq!(exact.mnemonic, "vcvtdq2pd");
        assert_eq!(exact.bytes, bytes);
        assert_eq!(evex_options(&exact).unwrap().rounding, None);
        assert_eq!(
            exact.operands(),
            &[
                Register::zmm(1).unwrap().operand(),
                Register::ymm(19).unwrap().operand()
            ]
        );
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 6];
            assert_eq!(encode(&exact, 0, &mut out), Ok(6));
            assert_eq!(out, [0x62, 0xb1, 0x7e, 0x48, 0xe6, 0xcb]);
        }
        bytes[2] = 0xfe;
        let (i, _) = decode_fields(DEFAULT, &bytes, 0, true).unwrap();
        assert_eq!(i.mnemonic, "vcvtqq2pd");
        assert_eq!(
            i.operands(),
            &[
                Register::zmm(1).unwrap().operand(),
                Register::zmm(19).unwrap().operand()
            ]
        );
        assert_eq!(evex_options(&i).unwrap().rounding, Some(rounding));
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 6];
            assert_eq!(encode(&i, 0, &mut out), Ok(6));
            assert_eq!(out, bytes);
        }
    }
}

#[test]
fn widening_and_narrowing_broadcasts() {
    // Different element counts at the same encoded VL. Compare byte offsets
    // and text independently of the size selected by the destination register.
    for (bytes, bits, _text) in [
        (
            [0x62, 0xf1, 0xfc, 0x19, 0x5b, 0x48, 1],
            64,
            "vcvtqq2ps xmm1{k1}, qword ptr [rax + 8]{1to2}",
        ),
        (
            [0x62, 0xf1, 0x7e, 0x19, 0xe6, 0x48, 1],
            32,
            "vcvtdq2pd xmm1{k1}, dword ptr [rax + 4]{1to2}",
        ),
        (
            [0x62, 0xf1, 0x7c, 0x39, 0x5a, 0x4b, 1],
            32,
            "vcvtps2pd ymm1{k1}, dword ptr [rbx + 4]{1to4}",
        ),
        (
            [0x62, 0xf1, 0xfd, 0x19, 0xe6, 0x4b, 1],
            64,
            "vcvttpd2dq xmm1{k1}, qword ptr [rbx + 8]{1to2}",
        ),
        (
            [0x62, 0xf1, 0x7e, 0x59, 0xe6, 0x4b, 1],
            32,
            "vcvtdq2pd zmm1{k1}, dword ptr [rbx + 4]{1to8}",
        ),
    ] {
        let (i, _) = decode_fields(DEFAULT, &bytes, 0, true).unwrap();
        let Operand::Mem(mem) = i.operands[1] else {
            panic!()
        };
        assert_eq!(mem.width, bits);
        assert_eq!(mem.displacement, i64::from(bits / 8));
        assert!(evex_options(&i).unwrap().broadcast);
        #[cfg(feature = "format")]
        {
            let mut text = String::new();
            format(&i, varcha_core::Syntax::Intel, &mut text).unwrap();
            assert_eq!(text, _text);
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 7];
            assert_eq!(encode(&i, 0, &mut out), Ok(7));
            assert_eq!(out, bytes);
        }
    }
}

#[cfg(feature = "encode")]
#[test]
fn requesting_ineffective_rounding_preserves_output() {
    const BYTES: &[u8] = &[0x62, 0xb1, 0x7e, 0x48, 0xe6, 0xcb];
    let (mut i, _) = decode_fields(DEFAULT, BYTES, 0, true).unwrap();
    assert_eq!(i.mnemonic, "vcvtdq2pd");
    i.modifiers = EvexOptions {
        rounding: Some(Rounding::Down),
        ..Default::default()
    }
    .modifiers()
    .unwrap();
    let mut out = [0xcc; 15];
    assert!(from_code(DEFAULT, i.code, i.modifiers, i.operands()).is_err());
    assert!(matches!(
        encode(&i, 0, &mut out),
        Err(Error::Invalid | Error::Operand)
    ));
    assert_eq!(out, [0xcc; 15]);
}

#[cfg(all(feature = "encode", feature = "format"))]
#[test]
#[ignore = "Optional external check requires llvm-mc with x86 support"]
fn llvm_assembles_evex_map_0f() {
    // Collect only legal encodings for the assembler. Structural records
    // for reserved fields are checked independently in structural.rs.
    let strict = DEFAULT.with_options(DEFAULT.options | varcha_x86::STRICT_ENCODING);
    use std::{
        collections::BTreeMap,
        io::Write,
        process::{Command, Stdio},
    };
    let mut samples = BTreeMap::new();
    for op in 0..=255 {
        for pp in [0x7c, 0x7d, 0x7e, 0x7f, 0xfc, 0xfd, 0xfe, 0xff] {
            for ll in 0..4 {
                for flags in [0x08, 0x09, 0x89, 0x18, 0x19, 0x99] {
                    for rm in [0xcb, 0x4b] {
                        // LLVM chooses the alternate register-to-register move.
                        if rm == 0xcb && matches!(op, 0x11 | 0x29 | 0x7f) {
                            continue;
                        }
                        let raw = [0x62, 0xf1, pp, flags | ll << 5, op, rm, 1, 1];
                        let Ok((i, _)) = decode_fields(strict, &raw, 0, true) else {
                            continue;
                        };
                        // Promoted KMOV already prints {evex}, to distinguish
                        // low-register APX forms from their VEX counterparts.
                        let mut text = if evex_options(&i).is_some() {
                            String::from("{evex} ")
                        } else {
                            assert!(i.mnemonic.starts_with("kmov"));
                            String::new()
                        };
                        format(&i, varcha_core::Syntax::Intel, &mut text).unwrap();
                        let mut out = [0; 15];
                        let n = encode(&i, 0, &mut out).unwrap();
                        samples.insert(out[..n].to_vec(), text);
                    }
                }
            }
        }
    }
    let kmov = samples
        .values()
        .filter(|s| s.starts_with("{evex} kmov"))
        .count();
    assert_eq!(kmov, 20);
    // AVX10.2 adds twelve COMX and four partial-copy examples.
    assert_eq!(samples.len() - kmov, 3922 + 12 + 4);
    let mut source = String::from(".intel_syntax noprefix\n");
    for text in samples.values() {
        source.push_str(text);
        source.push('\n');
    }
    let mut child = Command::new("llvm-mc")
        .args(["-triple=x86_64", "-show-encoding", "--output-asm-variant=1"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || input.write_all(source.as_bytes()));
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    let mut encodings = text.lines().filter_map(|s| s.split_once("encoding: ["));
    let mut aliases = 0;
    for (expected, source) in &samples {
        let (_, body) = encodings.next().unwrap();
        let actual: Vec<_> = body
            .split_once(']')
            .unwrap()
            .0
            .split(',')
            .map(|s| u8::from_str_radix(s.trim().trim_start_matches("0x"), 16).unwrap())
            .collect();
        // LLVM prefers the vector MOVQ load/store encodings and chooses
        // W0 for the low-word insert and zero-extending extract. Check
        // both sides of each known alias instead of omitting the sample.
        let llvm_alias: &[u8] = match expected.as_slice() {
            // VMOVD selects the older memory forms and the register load direction.
            [0x62, 0xf1, 0x7d, 8, 0xd6, 0xcb] => &[0x62, 0xf1, 0x7e, 8, 0x7e, 0xd9],
            [0x62, 0xf1, 0x7d, 8, 0xd6, 0x4b, 1] => &[0x62, 0xf1, 0x7d, 8, 0x7e, 0x4b, 1],
            [0x62, 0xf1, 0x7e, 8, 0x7e, 0x4b, 1] => &[0x62, 0xf1, 0x7d, 8, 0x6e, 0x4b, 1],
            [0x62, 0xf1, 0xfd, 8, 0x6e, 0x4b, 1] => &[0x62, 0xf1, 0xfe, 8, 0x7e, 0x4b, 1],
            [0x62, 0xf1, 0xfd, 8, 0x7e, 0x4b, 1] => &[0x62, 0xf1, 0xfd, 8, 0xd6, 0x4b, 1],
            [0x62, 0xf1, 0xfd, 8, 0xd6, 0xcb] => &[0x62, 0xf1, 0xfe, 8, 0x7e, 0xd9],
            [0x62, 0xf1, 0xfd, 8, 0xc4, 0x4b, 1, 1] => &[0x62, 0xf1, 0x7d, 8, 0xc4, 0x4b, 1, 1],
            [0x62, 0xf1, 0xfd, 8, 0xc4, 0xcb, 1] => &[0x62, 0xf1, 0x7d, 8, 0xc4, 0xcb, 1],
            [0x62, 0xf1, 0xfd, 8, 0xc5, 0xcb, 1] => &[0x62, 0xf1, 0x7d, 8, 0xc5, 0xcb, 1],
            _ => expected,
        };
        aliases += usize::from(llvm_alias != expected);
        assert_eq!(actual, llvm_alias, "{source}");
    }
    assert!(encodings.next().is_none());
    assert_eq!(aliases, 9);
    println!(
        "LLVM matched {} EVEX samples plus {aliases} alternate encodings",
        samples.len() - aliases
    );
}
