//! AVX10 BMM and BFLY byte fixtures. The two optional corpora are read as
//! text only. See AVX10-MATRIX.md for exact revisions and command lines.
use varcha_core::{Error, Operand, Profile, Summary, Target};
use varcha_x86::*;

fn bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|p| u8::from_str_radix(&s[p..p + 2], 16).unwrap())
        .collect()
}

fn check(mode: u32, data: &[u8], assembly: &str) -> (u32, bool) {
    let name = assembly.split_whitespace().next().unwrap();
    let extra = if name == "vpmldsabflydq" {
        AVX10_BFLY
    } else {
        AVX10_BMM
    };
    let p = Profile::new(Target::X86, mode)
        .with_options(STRICT_ENCODING)
        .with_extensions_hi(AVX10 | extra);
    let (i, fields) = decode_fields(p, data, 0, true).unwrap();
    assert_eq!(i.mnemonic, name);
    assert!(i.available);
    assert_eq!(i.bytes, data);
    assert_eq!(avx10_version(&i), Some(1));
    assert_eq!(fields.modrm, Some(5));
    assert_eq!(
        decode_summary(p, data, 0, 9, true),
        Ok(Summary::from_instruction(&i, 9))
    );
    let opts = evex_options(&i).unwrap();
    assert!(!opts.broadcast && opts.rounding.is_none());
    let reads = match name {
        "vpmldsabflydq" => {
            assert_eq!(opts, EvexOptions::default());
            assert_eq!(
                fields.immediate,
                Some(Span {
                    offset: (data.len() - 1) as u8,
                    len: 1
                })
            );
            assert_eq!(
                bfly_control(&i),
                Some(BflyControl {
                    twiddle_select: 3,
                    pair_select: 2,
                    gentleman_sande: true,
                    reserved: 3,
                })
            );
            14
        }
        "vbitrev" => {
            if assembly.contains("{k") && !assembly.contains("{z}") {
                3
            } else {
                2
            }
        }
        "vbmacor16x16x16" | "vbmacxor16x16x16" => 7,
        _ => panic!("{name}"),
    };
    assert_eq!((i.effects.reads, i.effects.writes), (reads, 1));
    assert_eq!(
        i.effects.read | i.effects.written | i.effects.cleared | i.effects.undefined,
        0
    );
    let memory = i.operands().iter().find_map(|op| match op {
        Operand::Mem(m) => Some(m.width),
        _ => None,
    });
    let bits = if assembly.contains("zmm") {
        512
    } else if assembly.contains("ymm") {
        256
    } else {
        128
    };
    assert_eq!(width(&i), bits);
    assert_eq!(memory, assembly.contains('[').then_some(bits));
    for flags in [AVX10_2 | extra, DEFAULT.extensions_hi & !extra] {
        let q = Profile { mode, ..DEFAULT }.with_extensions_hi(flags);
        let (disabled, _) = decode_fields(q, data, 0, true).unwrap();
        assert_eq!(disabled.code, i.code);
        assert!(!disabled.available);
        #[cfg(feature = "encode")]
        assert!(encode(&disabled, 0, &mut [0; 15]).is_err());
    }
    for len in 0..data.len() {
        assert!(matches!(
            decode_fields(p, &data[..len], 0, false),
            Err(Error::NeedMore(_))
        ));
        assert_eq!(
            decode_fields(p, &data[..len], 0, true).unwrap_err(),
            Error::Truncated
        );
    }
    #[cfg(feature = "format")]
    {
        let mut text = String::new();
        format(&i, varcha_core::Syntax::Intel, &mut text).unwrap();
        let wanted = assembly
            .to_ascii_lowercase()
            .replace([' ', '\\'], "")
            .replace("8*r14", "r14*8")
            .replace("8*esi", "esi*8")
            .replace("+291]", "+0x123]");
        assert_eq!(text.replace(' ', ""), wanted);
    }
    #[cfg(feature = "encode")]
    {
        let constructed = if extra == AVX10_BFLY {
            let [
                Operand::Reg(dst),
                Operand::Reg(src),
                twiddles,
                Operand::Imm(control),
            ] = i.operands()
            else {
                panic!()
            };
            vpmldsabflydq(
                p,
                Register::from_id(*dst).unwrap(),
                Register::from_id(*src).unwrap(),
                *twiddles,
                *control as u8,
            )
        } else {
            let op = match name {
                "vbmacor16x16x16" => Bmm::MacOr,
                "vbmacxor16x16x16" => Bmm::MacXor,
                "vbitrev" => Bmm::BitReverse,
                _ => unreachable!(),
            };
            op.build(p, width(&i), i.operands(), opts)
        }
        .unwrap();
        let rebuilt = from_code(p, i.code, i.modifiers, i.operands()).unwrap();
        for checked in [&i, &constructed, &rebuilt] {
            assert_eq!(
                (checked.code, checked.modifiers, checked.effects),
                (i.code, i.modifiers, i.effects)
            );
            assert_eq!(
                encode(checked, 0, &mut []),
                Err(Error::Capacity(data.len()))
            );
            let mut out = [0; 15];
            let (n, spans) = encode_fields(checked, 0, &mut out).unwrap();
            assert_eq!(&out[..n], data);
            assert_eq!(fields, spans);
        }
    }
    (i.code, memory.is_some())
}

#[test]
fn arithmetic_and_gates() {
    for (hex, asm) in [
        ("6206142080f4", "vbmacor16x16x16 ymm30, ymm29, ymm28"),
        (
            "62b6d44880b4f023010000",
            "vbmacxor16x16x16 zmm6, zmm5, zmmword ptr [rax + 8*r14 + 291]",
        ),
        ("62f67c4f81f5", "vbitrev zmm6 {k7}, zmm5"),
        ("62f67ccf81f5", "vbitrev zmm6 {k7} {z}, zmm5"),
        ("62f67c088131", "vbitrev xmm6, xmmword ptr [rcx]"),
        ("62039500dcf47b", "vpmldsabflydq xmm30, xmm29, xmm28, 0x7b"),
        (
            "62639540dc72807b",
            "vpmldsabflydq zmm30, zmm29, zmmword ptr [rdx - 0x2000], 0x7b",
        ),
    ] {
        check(64, &bytes(hex), asm);
    }
}

#[test]
fn invalid_encodings() {
    for hex in [
        "62f6540880f4", // VBMAC needs at least 256 bits
        "62f6d40880f4",
        "62f6542980f4", // no writemask
        "62f6d4cf80f4",
        "62f654388031", // no broadcast
        "62f6543880f4", // no rounding
        "62f67c188131",
        "62f67c1881f5",
        "62f67c8881f5",   // zeroing without mask
        "62f6740881f5",   // reserved vvvv
        "62f6fc0881f5",   // W=1
        "62f3d509dcf47b", // BFLY has no mask, broadcast or SAE
        "62f3d518dc317b",
        "62f3d518dcf47b",
        "62f35508dcf47b", // W=0
        "62f3d568dcf47b", // LL=3
    ] {
        let p = DEFAULT.with_options(ALL_FEATURES | STRICT_ENCODING);
        assert!(decode_fields(p, &bytes(hex), 0, true).is_err(), "{hex}");
    }
}

#[cfg(feature = "encode")]
#[test]
fn butterfly_edits_and_relocation() {
    // RIP references include the final control byte.
    let data = bytes("62f3d508dc350000000007");
    let (i, fields) = decode_fields(DEFAULT, &data, 0x1000, true).unwrap();
    let Operand::Mem(m) = i.operands[2] else {
        panic!()
    };
    assert_eq!((m.width, m.target), (128, Some(0x100b)));
    assert_eq!(fields.displacement, Some(Span { offset: 6, len: 4 }));
    assert_eq!((i.effects.reads, i.effects.writes), (15, 1));
    for (imm, pair, reads) in [
        (0, 0, 15),
        (4, 1, 15),
        (8, 2, 14),
        (12, 3, 14),
        (0x7b, 2, 14),
    ] {
        let mut ops = i.operands;
        ops[3] = Operand::Imm(imm);
        let edited = exact(&i, &ops[..4]).unwrap();
        assert_eq!(edited.effects.reads, reads);
        assert_eq!(bfly_control(&edited).unwrap().pair_select, pair);
        let mut out = [0; 15];
        let (n, s) = encode_fields(&edited, 0x1001, &mut out).unwrap();
        assert_eq!(s, fields);
        assert_eq!(&out[6..10], &[0xff; 4]);
        assert_eq!(out[n - 1], imm as u8);
        let (j, _) = decode_fields(DEFAULT, &out[..n], 0x1001, true).unwrap();
        let Operand::Mem(moved) = j.operands[2] else {
            panic!()
        };
        assert_eq!(moved.target, m.target);
        assert_eq!(edited.effects, j.effects);
    }
    let mut broken = i;
    broken.operands[3] = Operand::Imm(256);
    assert_eq!(bfly_control(&broken), None);
    assert_eq!(encode(&broken, 0, &mut []), Err(Error::Range));
    broken.profile.target = Target::Evm;
    broken.operands[3] = Operand::Imm(0);
    assert_eq!(bfly_control(&broken), None);
    assert_eq!(avx10_version(&broken), None);
    let src = Register::xmm(1).unwrap().operand();
    let ops = [src, src, src];
    assert!(
        Bmm::MacOr
            .build(DEFAULT, 128, &ops, EvexOptions::default())
            .is_err()
    );
    let z = Register::zmm(0).unwrap().operand();
    let bad = EvexOptions {
        mask: 2,
        ..EvexOptions::default()
    };
    assert!(Bmm::MacXor.build(DEFAULT, 512, &[z, z, z], bad).is_err());
    let bad = EvexOptions {
        rounding: Some(Rounding::Sae),
        ..EvexOptions::default()
    };
    assert!(Bmm::BitReverse.build(DEFAULT, 512, &[z, z], bad).is_err());
}

#[test]
#[ignore = "set VARCHA_LLVM_X86 to llvm/test/MC/X86"]
fn llvm_x86_files_bmm() {
    let root = std::path::PathBuf::from(std::env::var_os("VARCHA_LLVM_X86").unwrap());
    for (mode, expected) in [(32, 17), (64, 21)] {
        let path = root.join(format!("avx512bmm-{mode}-intel.s"));
        let text = std::fs::read_to_string(path).unwrap();
        let mut count = 0;
        let mut shapes = std::collections::BTreeSet::new();
        let mut asm = String::new();
        for (_, check_text) in text.lines().filter_map(|line| line.split_once("CHECK: ")) {
            let Some(hex) = check_text.strip_prefix("encoding: [") else {
                // LLVM spells the published VBITREV instruction VBITREVB.
                asm = check_text.replacen("vbitrevb ", "vbitrev ", 1);
                continue;
            };
            let data = hex
                .trim_end()
                .strip_suffix(']')
                .unwrap()
                .split(',')
                .map(|part| {
                    u8::from_str_radix(part.trim().strip_prefix("0x").unwrap(), 16).unwrap()
                })
                .collect::<Vec<_>>();
            shapes.insert(check(mode, &data, &asm));
            count += 1;
        }
        assert_eq!((count, shapes.len()), (expected, 14));
    }
}

#[test]
#[ignore = "set VARCHA_BINUTILS_I386 to gas/testsuite/gas/i386"]
fn binutils_i386_files_bfly() {
    let root = std::path::PathBuf::from(std::env::var_os("VARCHA_BINUTILS_I386").unwrap());
    for (mode, prefix) in [(32, ""), (64, "x86-64-")] {
        let path = root.join(format!("{prefix}avx10-vpmldsabflydq-intel.d"));
        let text = std::fs::read_to_string(path).unwrap();
        let mut count = 0;
        let mut shapes = std::collections::BTreeSet::new();
        for line in text.lines().filter(|s| s.contains("vpmldsabflydq ")) {
            let mut columns = line.rsplit("[ \t]*");
            let asm = columns.next().unwrap();
            let data = columns
                .next()
                .unwrap()
                .split_whitespace()
                .map(|part| u8::from_str_radix(part, 16).unwrap())
                .collect::<Vec<_>>();
            shapes.insert(check(mode, &data, asm));
            count += 1;
        }
        assert_eq!((count, shapes.len()), (15, 6));
    }
}
