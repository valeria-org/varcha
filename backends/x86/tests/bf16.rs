//! Independent, byte-based AVX10.2 BF16 checks. The fixed examples come from
//! llvm/test/MC/X86/avx10.2-bf16-{32,64}-intel.s.
use varcha_core::{Error, Operand, Profile, Summary};
use varcha_x86::*;

fn bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|p| u8::from_str_radix(&s[p..p + 2], 16).unwrap())
        .collect()
}

const FEATURES: u64 = AVX10 | AVX10_2;
const STRICT: Profile = DEFAULT
    .with_options(STRICT_ENCODING)
    .with_extensions_hi(FEATURES);

#[test]
fn arithmetic_mask_flags_and_profiles() {
    for (hex, name, bits, reads, writes) in [
        ("6285452058f0", "vaddbf16", 256, 6, 1),
        ("6285452758f0", "vaddbf16", 256, 7, 1),
        ("62e54597587280", "vaddbf16", 128, 6, 1),
        ("62e64497be7280", "vfnmsub231bf16", 128, 7, 1),
        ("62a57d082ff7", "vcomisbf16", 128, 3, 0),
        ("62e57d082f7280", "vcomisbf16", 128, 3, 0),
        ("62b37f4f66ef7b", "vfpclassbf16", 512, 6, 1),
        ("62934727c2e87b", "vcmpbf16", 256, 14, 1),
        ("62a37f4f26f77b", "vgetmantbf16", 512, 7, 1),
        ("62e37fdf2672807b", "vgetmantbf16", 512, 6, 1),
        ("62a67c084ef7", "vrsqrtbf16", 128, 2, 1),
        ("62a67c0f42f7", "vgetexpbf16", 128, 3, 1),
        ("62a57d0851f7", "vsqrtbf16", 128, 2, 1),
        ("62a37f4808f77b", "vrndscalebf16", 512, 6, 1),
        ("62e37fdf5672807b", "vreducebf16", 512, 6, 1),
    ] {
        let data = bytes(hex);
        let (i, fields) = decode_fields(STRICT, &data, 0, true).unwrap();
        assert_eq!(i.mnemonic, name, "{hex}");
        assert_eq!(width(&i), bits);
        assert!(i.available);
        assert_eq!((i.effects.reads, i.effects.writes), (reads, writes));
        assert_eq!(fields.modrm, Some(5));
        assert_eq!(fields.immediate.is_some(), data[1] & 7 == 3);
        if name == "vcomisbf16" {
            assert_eq!(
                (i.effects.written, i.effects.cleared),
                (ZF | PF | CF, OF | AF | SF)
            );
        } else {
            assert_eq!(
                i.effects.written | i.effects.cleared | i.effects.undefined,
                0
            );
        }
        if let Some(Operand::Mem(m)) = i.operands().iter().find(|op| matches!(op, Operand::Mem(_)))
        {
            assert_eq!((m.width, m.displacement), (16, -256));
            assert_eq!(fields.displacement, Some(Span { offset: 6, len: 1 }));
        }
        for options in [0, AVX10, AVX10_2] {
            let profile = DEFAULT.with_extensions_hi(options);
            let (j, _) = decode_fields(profile, &data, 0, true).unwrap();
            assert!(!j.available);
            assert_eq!(i.code, j.code);
            #[cfg(feature = "encode")]
            assert!(encode(&j, 0, &mut [0; 15]).is_err());
        }
        assert_eq!(
            decode_summary(STRICT, &data, 0, 9, true),
            Ok(Summary::from_instruction(&i, 9))
        );
        for len in 0..data.len() {
            assert!(matches!(
                decode_fields(STRICT, &data[..len], 0, false),
                Err(Error::NeedMore(_))
            ));
            assert_eq!(
                decode_fields(STRICT, &data[..len], 0, true).unwrap_err(),
                Error::Truncated
            );
        }
        #[cfg(feature = "encode")]
        {
            assert_eq!(encode(&i, 0, &mut []), Err(Error::Capacity(data.len())));
            let mut out = [0; 15];
            let (n, encoded) = encode_fields(&i, 0, &mut out).unwrap();
            assert_eq!(encoded, fields);
            assert_eq!(data, &out[..n]);
        }
    }
}

#[test]
fn bad_decorators_and_reserved_fields() {
    for hex in [
        "62f5651858d4",   // register EVEX.b, no embedded rounding
        "62f5656858d4",   // LL=3
        "62f5e52858d4",   // W=1
        "62f5658858d4",   // zeroing without a writemask
        "62a5750851f7",   // unary operation with vvvv source
        "62a57d092ff7",   // scalar comparison with mask
        "62e57d182f7280", // scalar broadcast
        "62b37fcf66ef7b", // zeroing k destination
        "629347a7c2e87b", // zeroing k destination
        "62a37f5826f77b", // getmant register EVEX.b
        "62934737c2e87b", // compare register EVEX.b
        "62a67c1842f7",   // getexp register EVEX.b
        "62a57d182ff7",   // scalar comparison with SAE
        "62864430bef0",   // FMA register EVEX.b
    ] {
        assert!(
            decode_fields(STRICT, &bytes(hex), 0, true).is_err(),
            "{hex}"
        );
    }
}

#[cfg(feature = "format")]
#[test]
fn rendering() {
    use varcha_core::Syntax;
    for (hex, intel, gas) in [
        (
            "62e54597587280",
            "vaddbf16 xmm22{k7}{z}, xmm23, word ptr [rdx - 0x100]{1to8}",
            "vaddbf16 -0x100(%rdx){1to8}, %xmm23, %xmm22{%k7}{z}",
        ),
        (
            "62934727c2e87b",
            "vcmpbf16 k5{k7}, ymm23, ymm24, 0x7b",
            "vcmpbf16 $0x7b, %ymm24, %ymm23, %k5{%k7}",
        ),
        (
            "62f37f5f666a807b",
            "vfpclassbf16 k5{k7}, word ptr [rdx - 0x100]{1to32}, 0x7b",
            "vfpclassbf16 $0x7b, -0x100(%rdx){1to32}, %k5{%k7}",
        ),
    ] {
        let data = bytes(hex);
        let (i, _) = decode_fields(STRICT, &data, 0, true).unwrap();
        for (syntax, expected) in [(Syntax::Intel, intel), (Syntax::Gas, gas)] {
            let mut text = String::new();
            format(&i, syntax, &mut text).unwrap();
            assert_eq!(text, expected);
        }
    }
}

#[cfg(feature = "encode")]
#[test]
fn rebuild_and_relocate() {
    let data = bytes("62f34750c22d000000007b");
    let (i, fields) = decode_fields(STRICT, &data, 0x1000, true).unwrap();
    let Operand::Mem(m) = i.operands[2] else {
        panic!()
    };
    assert_eq!((m.width, m.target), (16, Some(0x100b)));
    assert_eq!(fields.displacement, Some(Span { offset: 6, len: 4 }));
    assert_eq!(fields.immediate, Some(Span { offset: 10, len: 1 }));
    let mut operands = i.operands;
    operands[3] = Operand::Imm(31);
    let edited = exact(&i, &operands[..4]).unwrap();
    let mut out = [0; 15];
    let (n, check) = encode_fields(&edited, 0x1001, &mut out).unwrap();
    assert_eq!(check, fields);
    assert_eq!(&out[..n], bytes("62f34750c22dffffffff1f"));
    let (moved, _) = decode_fields(STRICT, &out[..n], 0x1001, true).unwrap();
    let Operand::Mem(adjusted) = moved.operands[2] else {
        panic!()
    };
    assert_eq!((adjusted.target, adjusted.displacement), (m.target, -1));
    assert_eq!(moved.operands[3], Operand::Imm(31));
    operands[3] = Operand::Imm(256);
    assert_eq!(exact(&i, &operands[..4]).unwrap_err(), Error::Range);
    operands[3] = Operand::Imm(1);
    operands[2] = Register::zmm(0).unwrap().operand();
    assert!(exact(&i, &operands[..4]).is_err()); // broadcast requires memory
    let x = Register::xmm(7).unwrap().operand();
    let ops = [x, x, x];
    let options = EvexOptions::default();
    let add = Bf16::Add.build(STRICT, 128, &ops, options).unwrap();
    assert_eq!(add.mnemonic, "vaddbf16");
    for invalid in [
        EvexOptions {
            rounding: Some(Rounding::Sae),
            ..options
        },
        EvexOptions {
            rounding: Some(Rounding::Nearest),
            ..options
        },
        EvexOptions {
            zeroing: true,
            ..options
        },
        EvexOptions {
            broadcast: true,
            ..options
        },
    ] {
        assert!(Bf16::Add.build(STRICT, 128, &ops, invalid).is_err());
    }
    assert!(Bf16::Add.build(STRICT, 256, &ops, options).is_err());
    assert!(Bf16::Comis.build(STRICT, 256, &ops[..2], options).is_err());
    assert!(
        Bf16::Fma(FmaOp::SubAdd, FmaOrder::Order231)
            .build(STRICT, 128, &ops, options)
            .is_err()
    );
    assert!(Bf16::Class.build(STRICT, 128, &ops, options).is_err());
    assert!(
        Bf16::Add
            .build(DEFAULT.with_extensions_hi(AVX10), 128, &ops, options)
            .is_err()
    );
}

#[cfg(feature = "encode")]
fn operation(name: &str) -> Bf16 {
    use Bf16::*;
    use FmaOrder::*;
    match name {
        "vaddbf16" => Add,
        "vsubbf16" => Sub,
        "vmulbf16" => Mul,
        "vdivbf16" => Div,
        "vminbf16" => Min,
        "vmaxbf16" => Max,
        "vsqrtbf16" => Sqrt,
        "vrcpbf16" => Rcp,
        "vrsqrtbf16" => Rsqrt,
        "vscalefbf16" => Scalef,
        "vgetexpbf16" => Getexp,
        "vgetmantbf16" => Getmant,
        "vreducebf16" => Reduce,
        "vrndscalebf16" => Rndscale,
        "vfpclassbf16" => Class,
        "vcmpbf16" => Compare,
        "vcomisbf16" => Comis,
        "vfmadd132bf16" => Bf16::Fma(FmaOp::Add, Order132),
        "vfmsub132bf16" => Bf16::Fma(FmaOp::Sub, Order132),
        "vfnmadd132bf16" => Bf16::Fma(FmaOp::NegAdd, Order132),
        "vfnmsub132bf16" => Bf16::Fma(FmaOp::NegSub, Order132),
        "vfmadd213bf16" => Bf16::Fma(FmaOp::Add, Order213),
        "vfmsub213bf16" => Bf16::Fma(FmaOp::Sub, Order213),
        "vfnmadd213bf16" => Bf16::Fma(FmaOp::NegAdd, Order213),
        "vfnmsub213bf16" => Bf16::Fma(FmaOp::NegSub, Order213),
        "vfmadd231bf16" => Bf16::Fma(FmaOp::Add, Order231),
        "vfmsub231bf16" => Bf16::Fma(FmaOp::Sub, Order231),
        "vfnmadd231bf16" => Bf16::Fma(FmaOp::NegAdd, Order231),
        "vfnmsub231bf16" => Bf16::Fma(FmaOp::NegSub, Order231),
        _ => panic!("unexpected mnemonic {name}"),
    }
}

#[cfg(feature = "encode")]
#[test]
#[ignore = "set VARCHA_LLVM_X86 to LLVM's llvm/test/MC/X86 folder"]
fn llvm_x86_files_bf16() {
    let root = std::path::PathBuf::from(std::env::var_os("VARCHA_LLVM_X86").unwrap());
    for mode in [32, 64] {
        let path = root.join(format!("avx10.2-bf16-{mode}-intel.s"));
        let text = std::fs::read_to_string(path).unwrap();
        let p = Profile { mode, ..STRICT };
        let mut count = 0;
        let mut ids = std::collections::BTreeSet::new();
        let mut shapes = std::collections::BTreeSet::new();
        let mut name = "";
        let mut expected = "";
        for (_, check) in text.lines().filter_map(|line| line.split_once("CHECK: ")) {
            let Some(hex) = check.strip_prefix("encoding: [") else {
                name = check.split_whitespace().next().unwrap();
                expected = check;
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
            let (i, fields) = decode_fields(p, &data, 0, true).unwrap();
            assert_eq!(i.mnemonic, name);
            assert!(i.available);
            assert_eq!(i.bytes, data);
            assert_eq!(
                decode_summary(p, &data, 0, count, true),
                Ok(Summary::from_instruction(&i, count))
            );
            let opts = evex_options(&i).unwrap();
            assert_eq!(opts.rounding, None);
            assert_eq!(opts.mask != 0, expected.contains("{k"));
            assert_eq!(opts.zeroing, expected.contains("{z}"));
            assert_eq!(opts.broadcast, expected.contains("{1to"));
            let memory = expected.contains("ptr [");
            let mem = i.operands().iter().find_map(|op| match op {
                Operand::Mem(m) => Some(m.width),
                _ => None,
            });
            let element = opts.broadcast || name == "vcomisbf16";
            assert_eq!(mem, memory.then_some(if element { 16 } else { width(&i) }));
            let writes = u8::from(name != "vcomisbf16");
            let reads_old = name.starts_with("vfm")
                || name.starts_with("vfnm")
                || writes == 0
                || opts.mask != 0 && !opts.zeroing && !expected.contains(" k");
            let reads = (1_u8 << i.operands().len()) - 1 - u8::from(!reads_old);
            assert_eq!(
                (i.effects.reads, i.effects.writes),
                (reads, writes),
                "{expected}"
            );
            let constructed = operation(name)
                .build(p, width(&i), i.operands(), opts)
                .unwrap();
            let from_id = from_code(p, i.code, i.modifiers, i.operands()).unwrap();
            for checked in [&i, &constructed, &from_id] {
                assert_eq!(
                    (checked.code, checked.modifiers, checked.effects),
                    (i.code, i.modifiers, i.effects)
                );
                let mut out = [0; 15];
                let (n, spans) = encode_fields(checked, 0, &mut out).unwrap();
                assert_eq!(&out[..n], data, "{name}");
                assert_eq!(spans, fields);
            }
            for feature in [AVX10, AVX10_2] {
                let (disabled, _) =
                    decode_fields(p.with_extensions_hi(feature), &data, 0, true).unwrap();
                assert!(!disabled.available);
                assert_eq!(disabled.operands(), i.operands());
            }
            ids.insert(i.code);
            shapes.insert((i.code, memory));
            count += 1;
        }
        assert_eq!((count, ids.len(), shapes.len()), (753, 85, 170));
    }
}
