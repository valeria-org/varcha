//! GNU binutils AVX10.3 INT4/FP4 comparisons in both x86 modes.
//! The GNU words are fixtures. No assembler or execution is needed.
#[cfg(all(feature = "format", feature = "encode"))]
mod avx3_gnu;
use varcha_core::{Error, Instruction, Operand, Profile, Summary, Target};
use varcha_x86::*;

fn bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|p| u8::from_str_radix(&s[p..p + 2], 16).unwrap())
        .collect()
}

const P: Profile = Profile::new(Target::X86, 64)
    .with_options(STRICT_ENCODING)
    .with_extensions_hi(AVX10 | AVX10_3);

fn verify(i: &Instruction<'_>) {
    let kind = Int4Convert::of(i).unwrap();
    let bits = width(i);
    let has_two = i.mnemonic.starts_with("vcvt2");
    let has_bias = i.mnemonic.starts_with("vcvtbias");
    let dst = if has_two && bits == 512 { 256 } else { 128 };
    let Operand::Reg(id) = i.operands[0] else {
        panic!()
    };
    assert_eq!(Register::from_id(id).unwrap().bits(), dst);
    let back = evex_options(i).unwrap();
    assert_eq!(back.mask, 0);
    assert!(!back.zeroing && back.rounding.is_none());
    let last = if has_two || has_bias { 2 } else { 1 };
    assert_eq!(i.operands().len(), last + 1);
    assert_eq!(
        (i.effects.reads, i.effects.writes),
        (if last == 2 { 6 } else { 2 }, 1)
    );
    assert_eq!(
        i.effects.read | i.effects.written | i.effects.cleared | i.effects.undefined,
        0
    );
    for op in &i.operands()[1..] {
        match op {
            Operand::Reg(id) => assert_eq!(Register::from_id(*id).unwrap().bits(), bits),
            Operand::Mem(m) => assert_eq!(m.width, if back.broadcast { 16 } else { bits }),
            _ => panic!(),
        }
    }
    assert!(i.available);
    assert_eq!(avx10_version(i), Some(3));
    assert_eq!(
        decode_summary(i.profile, i.bytes, i.ip, 2, true),
        Ok(Summary::from_instruction(i, 2))
    );
    for len in 0..i.bytes.len() {
        let partial = &i.bytes[..len];
        assert!(matches!(
            decode_fields(i.profile, partial, i.ip, false),
            Err(Error::NeedMore(_))
        ));
        assert_eq!(
            decode_fields(i.profile, partial, i.ip, true).unwrap_err(),
            Error::Truncated
        );
    }
    for hi in [AVX10 | AVX10_2 | AVX10_2_AUX, AVX10_3] {
        let profile = i.profile.with_extensions_hi(hi);
        let (disabled, _) = decode_fields(profile, i.bytes, i.ip, true).unwrap();
        assert!(!disabled.available);
        assert_eq!(Int4Convert::of(&disabled), Some(kind));
    }
    #[cfg(feature = "encode")]
    {
        let typed = kind.build(i.profile, bits, i.operands(), back).unwrap();
        assert_eq!(
            (typed.code, typed.modifiers, typed.effects),
            (i.code, i.modifiers, i.effects)
        );
        assert_eq!(
            encode(&typed, i.ip, &mut []),
            Err(Error::Capacity(i.bytes.len()))
        );
        let mut out = [0; 15];
        let n = encode(&typed, i.ip, &mut out).unwrap();
        assert_eq!(&out[..n], i.bytes);
    }
}

#[test]
fn narrow_and_biased_destinations() {
    use Int4Convert::*;
    for (hex, kind, name, bits) in [
        ("6205970076f4", Cvt2bf162bf4s, "vcvt2bf162bf4s", 128),
        ("6205974076f4", Cvt2bf162bf4s, "vcvt2bf162bf4s", 512),
        ("6265974076717f", Cvt2bf162bf4s, "vcvt2bf162bf4s", 512),
        ("6205944076f4", Cvtbiasbf162bf4s, "vcvtbiasbf162bf4s", 512),
        ("62659450767280", Cvtbiasbf162bf4s, "vcvtbiasbf162bf4s", 512),
        ("62057e0877f5", Cvtph2sns, "vcvtph2sns", 128),
        ("62657e58777280", Cvtph2sns, "vcvtph2sns", 512),
        ("6205174075f4", Cvt2ph2uns, "vcvt2ph2uns", 512),
        ("6205fe4875f5", Cvtbf162uns, "vcvtbf162uns", 512),
    ] {
        let data = bytes(hex);
        let (i, f) = decode_fields(P, &data, 0, true).unwrap();
        assert_eq!(Int4Convert::of(&i), Some(kind));
        assert_eq!((i.mnemonic, width(&i)), (name, bits));
        assert_eq!(f.modrm, Some(5));
        if let Some(Operand::Mem(m)) = i.operands().last() {
            assert_eq!(m.displacement, if m.width == 16 { -256 } else { 8128 });
            assert_eq!(f.displacement, Some(Span { offset: 6, len: 1 }));
        }
        verify(&i);
        let mut foreign = i;
        foreign.profile.target = Target::Evm;
        assert_eq!(Int4Convert::of(&foreign), None);
    }
}

#[test]
fn errors_and_neighboring_prefixes() {
    for hex in [
        "6205974176f4", // writemask
        "620597c176f4", // zeroing
        "6205975076f4", // register broadcast/embedded rounding
        "6205976076f4", // LL=3
        "6205964076f4", // single conversion reserves vvvv
        "62057e4077f5", // and V'
        "6205954076f4", // 66
        "6205944075f4", // no biased INT4 form
        "6205144077f4",
    ] {
        assert!(decode_fields(P, &bytes(hex), 0, true).is_err(), "{hex}");
    }
    let data = bytes("62f5652858d4"); // AVX10.2 VADDBF16
    let (other, _) = decode_fields(DEFAULT, &data, 0, true).unwrap();
    assert_eq!(Int4Convert::of(&other), None);
    assert_eq!(avx10_version(&other), Some(2));
}

#[cfg(feature = "encode")]
#[test]
fn checked_operands_and_relocation() {
    let raw = bytes("62f57e58773500000000");
    let (i, fields) = decode_fields(P, &raw, 0x1000, true).unwrap();
    let Operand::Mem(m) = i.operands[1] else {
        panic!()
    };
    assert_eq!((m.width, m.target), (16, Some(0x100a)));
    assert_eq!(fields.displacement, Some(Span { offset: 6, len: 4 }));
    let mut ops = i.operands;
    ops[0] = Register::xmm(16).unwrap().operand();
    let changed = exact(&i, &ops[..2]).unwrap();
    let mut out = [0; 15];
    let (n, f) = encode_fields(&changed, 0x1001, &mut out).unwrap();
    assert_eq!(fields, f);
    assert_eq!(&out[6..10], &[0xff; 4]);
    let (moved, _) = decode_fields(P, &out[..n], 0x1001, true).unwrap();
    assert_eq!(moved.operands[0], ops[0]);
    let Operand::Mem(new) = moved.operands[1] else {
        panic!()
    };
    assert_eq!(new.target, m.target);
    ops[0] = Register::ymm(16).unwrap().operand();
    assert!(exact(&i, &ops[..2]).is_err());
    let x = Register::xmm(1).unwrap().operand();
    let y = Register::ymm(2).unwrap().operand();
    let z = Register::zmm(3).unwrap().operand();
    let plain = EvexOptions::default();
    assert!(
        Int4Convert::Cvt2ph2uns
            .build(P, 512, &[x, z, z], plain)
            .is_err()
    );
    assert!(
        Int4Convert::Cvtbiasph2bf4s
            .build(P, 512, &[y, z, z], plain)
            .is_err()
    );
    for bad in [
        EvexOptions { mask: 2, ..plain },
        EvexOptions {
            rounding: Some(Rounding::Sae),
            ..plain
        },
        EvexOptions {
            broadcast: true,
            ..plain
        },
    ] {
        assert!(
            Int4Convert::Cvt2ph2uns
                .build(P, 512, &[y, z, z], bad)
                .is_err()
        );
    }
}

#[cfg(all(feature = "format", feature = "encode"))]
#[test]
#[ignore = "set VARCHA_BINUTILS_I386 to gas/testsuite/gas/i386"]
fn binutils_i386_files_int4_fp4() {
    avx3_gnu::check("int4-fp4", 198, 84, verify);
}
