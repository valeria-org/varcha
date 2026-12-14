//! LLVM 21.1 FP16 examples, feature and editing checks.
use varcha_core::Error;
#[cfg(feature = "encode")]
use varcha_core::Operand;
use varcha_x86::*;

fn bytes(s: &str) -> Vec<u8> {
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
const FP: u64 = AVX512F | AVX512FP16;
#[test]
fn vectors_grouping_and_availability() {
    for (hex, name, features, reads, writes) in [
        ("622564f758f9", "vaddph", FP, 6, 1),
        ("62c66e36566d80", "vfmaddcph", FP | AVX512VL, 7, 1),
        ("62463608d75c240a", "vfmulcsh", FP, 6, 1),
        ("62c57d086efd", "vmovw", FP, 2, 1),
        ("62c5fd087efd", "vmovw", FP, 2, 1),
        ("6235fe582dd5", "vcvtsh2si", FP, 2, 1),
        ("6245f6002a4e07", "vcvtsi2sh", FP, 6, 1),
        ("62c57c585a6d80", "vcvtph2pd", FP, 2, 1),
        ("62c5fd485a6e80", "vcvtpd2ph", FP, 2, 1),
        ("62c5fc285b6e01", "vcvtqq2ph", FP | AVX512VL, 2, 1),
        ("620655b4b9ef", "vfmadd231sh", FP, 7, 1),
        ("62c57c182feb", "vcomish", FP, 3, 0),
        ("62c67523a66d80", "vfmaddsub213ph", FP | AVX512VL, 7, 1),
        ("62457e0c107580", "vmovsh", FP, 3, 1),
        ("62457e0a1164247f", "vmovsh", FP, 2, 1),
        ("62f54e0811d3", "vmovsh", FP, 6, 1),
    ] {
        let raw = bytes(hex);
        let p = DEFAULT.with_options(features).with_extensions_hi(0);
        let (i, f) = decode_fields(p, &raw, 0, true).unwrap();
        assert_eq!(i.mnemonic, name);
        assert!(i.available);
        assert_eq!(i.code >> 30, 3);
        assert_eq!(i.bytes, raw);
        assert_eq!(
            (i.effects.reads, i.effects.writes),
            (reads, writes),
            "{name}"
        );
        if name == "vcomish" {
            assert_eq!(
                (i.effects.written, i.effects.cleared),
                (CF | PF | ZF, OF | AF | SF)
            );
        }
        assert_eq!((f.modrm, f.immediate), (Some(5), None));
        if hex == "62f54e0811d3" {
            let x = |n| Register::xmm(n).unwrap().operand();
            assert_eq!(i.operands(), &[x(3), x(6), x(2)]);
        }
        for n in 0..raw.len() {
            assert!(matches!(
                decode_fields(p, &raw[..n], 0, false),
                Err(Error::NeedMore(_))
            ));
            assert_eq!(
                decode_fields(p, &raw[..n], 0, true).unwrap_err(),
                Error::Truncated
            );
        }
        let mut mask = features;
        while let Some(bit) = mask.checked_ilog2() {
            let (j, _) =
                decode_fields(p.with_options(features & !(1 << bit)), &raw, 0, true).unwrap();
            assert_eq!(j.code, i.code);
            assert!(!j.available, "{name} {bit}");
            #[cfg(feature = "encode")]
            assert_eq!(encode(&j, 0, &mut []), Err(Error::Profile));
            mask ^= 1 << bit;
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0xdd; 15];
            let j = from_code(p, i.code, i.modifiers, i.operands()).unwrap();
            assert_eq!(
                encode(&j, 0, &mut out[..raw.len() - 1]),
                Err(Error::Capacity(raw.len()))
            );
            assert_eq!(out, [0xdd; 15]);
            assert_eq!(encode_fields(&j, 0, &mut out), Ok((raw.len(), f)));
            assert_eq!(&out[..raw.len()], raw);
        }
    }
}
#[test]
fn complex_aliases_and_reserved_fields() {
    for hex in [
        "62f64e0856d2",   // destination == ModRM source
        "62f66f08d7d3",   // destination == vvvv
        "62f66e48565001", // alias with a memory operand
        "62f57c8858d3",   // zeroing without mask
        "62f57e092ad3",   // conversion to half has no writemask here
        "62f57d286ed3",   // VMOVW requires LL=0
        "62f54e081010",   // VMOVSH memory loads reserve vvvv
        "62f57e8a1110",   // zeroing on a store
        "62f67d184ed3",   // approximate reciprocal square root has no rounding
    ] {
        assert!(
            decode_fields(
                DEFAULT.with_options(DEFAULT.options | varcha_x86::STRICT_ENCODING),
                &bytes(hex),
                0,
                true
            )
            .is_err(),
            "{hex}"
        );
    }
    let raw = bytes("62f6660856d3"); // sources may be identical
    assert!(decode_fields(DEFAULT, &raw, 0, true).is_ok());
}
#[cfg(feature = "encode")]
#[test]
fn typed_selection_and_pc_relative_edits() {
    use Fp16::*;
    for (hex, op) in [
        ("622564f758f9", Addph),
        ("62c66e36566d80", Fmaddcph),
        ("62463608d75c240a", Fmulcsh),
        ("62c57d086efd", Movw),
        ("62c5fd087efd", Movw),
        ("6235fe582dd5", Cvtsh2si),
        ("6245f6002a4e07", Cvtsi2sh),
        ("62c57c585a6d80", Cvtph2pd),
        ("62c5fd485a6e80", Cvtpd2ph),
        ("62c5fc285b6e01", Cvtqq2ph),
        ("620655b4b9ef", FmaSh(FmaOp::Add, FmaOrder::Order231)),
        ("62c57c182feb", Comish),
        ("62c67523a66d80", FmaPh(FmaOp::AddSub, FmaOrder::Order213)),
        ("62457e0c107580", Movsh),
        ("62457e0a1164247f", Movsh),
    ] {
        let raw = bytes(hex);
        let (i, _) = decode_fields(DEFAULT, &raw, 0, true).unwrap();
        let j = op
            .build(DEFAULT, width(&i), i.operands(), evex_options(&i).unwrap())
            .unwrap();
        assert_eq!(
            (i.code, i.modifiers, i.effects),
            (j.code, j.modifiers, j.effects)
        );
    }
    let raw = bytes("62651e07583d20000000");
    let (mut i, _) = decode_fields(DEFAULT, &raw, 0x1000, true).unwrap();
    let Operand::Mem(m) = i.operands[2] else {
        panic!()
    };
    assert_eq!((m.width, m.target), (16, Some(0x102a)));
    i.operands[0] = Register::xmm(4).unwrap().operand();
    let mut out = [0; 15];
    let n = encode(&i, 0x1020, &mut out).unwrap();
    let (j, _) = decode_fields(DEFAULT, &out[..n], 0x1020, true).unwrap();
    assert_eq!(j.operands[0], i.operands[0]);
    assert_eq!(out[6..10], [0; 4]);
    i.modifiers |= BROADCAST;
    assert!(encode(&i, 0x1020, &mut out).is_err());
    let x = Register::xmm(0).unwrap().operand();
    let y = Register::xmm(1).unwrap().operand();
    let options = EvexOptions::default();
    assert!(Fmulcsh.build(DEFAULT, 128, &[x, y, x], options).is_err());
    assert!(
        FmaSh(FmaOp::SubAdd, FmaOrder::Order132)
            .build(DEFAULT, 128, &[x, y, x], options)
            .is_err()
    );
    assert!(
        Cvtsh2si
            .build(
                DEFAULT.with_options(ALL_FEATURES & !APX),
                128,
                &[Register::gpr(16, 32).unwrap().operand(), x],
                options
            )
            .is_err()
    );
}
