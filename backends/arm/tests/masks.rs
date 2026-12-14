use varcha_arm::*;
use varcha_core::{Error, Instruction, Operand::*, State};

fn one(bytes: &[u8]) -> Instruction<'_> {
    decode(A64, bytes, 0, State::default(), true).unwrap().0
}

// Independent encodings from LLVM MC 21.1.0, -triple=aarch64 -show-encoding.
// BFC and BFI with the zero register share an encoding.
#[test]
fn logical_bitfield_and_extract_words() {
    for (word, base, _text) in [
        (0x92009c41u32, "and", "and x1, x2, #0xff00ff00ff00ff"),
        (0xb24107e3, "orr", "mov x3, #0x8000000000000001"),
        (0x32001fe1, "orr", "orr w1, wzr, #0xff"),
        (0x5201f0a4, "eor", "eor w4, w5, #0xaaaaaaaa"),
        (0xf2781cff, "ands", "tst x7, #0xff00"),
        (0x927cec1f, "and", "and sp, x0, #0xfffffffffffffff0"),
        (0x3200f3ff, "orr", "mov wsp, #0x55555555"),
        (0x7201c0e3, "ands", "ands w3, w7, #0x80808080"),
        (0xb37d2841, "bfm", "bfi x1, x2, #3, #11"),
        (0x331c2fe2, "bfm", "bfc w2, #4, #12"),
        (0xb347bc62, "bfm", "bfxil x2, x3, #7, #41"),
        (0x93465c83, "sbfm", "sbfx x3, x4, #6, #18"),
        (0xd3401c41, "ubfm", "ubfx x1, x2, #0, #8"),
        (0x53144483, "ubfm", "ubfiz w3, w4, #12, #18"),
        (0x131b30c5, "sbfm", "sbfiz w5, w6, #5, #13"),
        (0x93407c43, "sbfm", "sxtw x3, w2"),
        (0x93403c85, "sbfm", "sxth x5, w4"),
        (0x53001ce6, "ubfm", "uxtb w6, w7"),
        (0xd3689c62, "ubfm", "lsl x2, x3, #24"),
        (0x530c7ca4, "ubfm", "lsr w4, w5, #12"),
        (0x13187ce6, "sbfm", "asr w6, w7, #24"),
        (0x93c21c41, "extr", "ror x1, x2, #7"),
        (0x13845461, "extr", "extr w1, w3, w4, #21"),
    ] {
        let bytes = word.to_le_bytes();
        let i = one(&bytes);
        assert_eq!(i.mnemonic(), base);
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 4];
            assert_eq!(encode(&i, 0, &mut out), Ok(4));
            assert_eq!(out, bytes);
        }
        #[cfg(feature = "format")]
        {
            let mut text = String::new();
            format(&i, varcha_core::Syntax::Default, &mut text).unwrap();
            assert_eq!(text, _text);
        }
    }
}

#[test]
fn operands_flags_and_reserved_fields() {
    let i = one(&[0xff, 0x1c, 0x78, 0xf2]);
    assert_eq!(i.operands(), &[Reg(XZR), Reg(39), Imm(0xff00)]);
    assert_eq!((i.effects.written, i.effects.cleared), (NF | ZF, CF | VF));
    let i = one(&[0x41, 0x28, 0x7d, 0xb3]);
    assert_eq!(i.operands(), &[Reg(33), Reg(34), Imm(61), Imm(10)]);
    assert_eq!((i.effects.reads, i.effects.writes), (3, 1));
    for bad in [
        0x12400000u32,
        0x1200fc00,
        0x9240fc00,
        0x73000000,
        0x93400000 ^ (1 << 22),
        0x13200000,
        0x13008000,
        0x13c00000,
        0x13808000,
    ] {
        assert_eq!(
            decode(A64, &bad.to_le_bytes(), 0, State::default(), true),
            Err(Error::Invalid)
        );
    }
}

#[test]
fn all_n_immr_imms_combinations() {
    for (base, valid, distinct) in [(0x12000000u32, 3648, 1302), (0x92000000, 7680, 5334)] {
        let mut count = 0;
        let mut values = std::collections::BTreeSet::new();
        for fields in 0..8192 {
            let bytes = (base | fields << 10).to_le_bytes();
            let i = match decode(A64, &bytes, 0, State::default(), true) {
                Ok((i, _)) => i,
                Err(Error::Invalid) => continue,
                other => panic!("{other:?}"),
            };
            count += 1;
            let Imm(mask) = i.operands[2] else { panic!() };
            values.insert(mask);
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 4];
                encode(&i, 0, &mut out).unwrap();
                assert_eq!(out, bytes);
                // Discard the original rotation bits to exercise mask synthesis.
                let fresh = Instruction { bytes: &[], ..i };
                encode(&fresh, 0, &mut out).unwrap();
                assert_eq!(one(&out).operands, i.operands);
            }
        }
        assert_eq!((count, values.len()), (valid, distinct));
    }
}

#[cfg(feature = "encode")]
#[test]
fn edits_check_ranges_and_classes() {
    let mut i = one(&[0xe1, 0x1f, 0x00, 0x32]);
    let mut out = [0xcc; 4];
    for bad in [0, 0xffff_ffff, 0x1234, 0x1010_1000, 1 << 32, u64::MAX] {
        i.operands[2] = Imm(bad);
        assert_eq!(encode(&i, 0, &mut out), Err(Error::Range));
    }
    assert_eq!(out, [0xcc; 4]);
    i.operands[2] = Imm(0x5555_5555);
    i.operands[0] = Reg(WZR);
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Operand));
    i.operands[0] = Reg(WSP);
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Capacity(4)));
    encode(&i, 0, &mut out).unwrap();
    assert_eq!(out, [0xff, 0xf3, 0, 0x32]);
    for mut i in [one(&[0xe6, 0x1c, 0, 0x53]), one(&[0x61, 0x54, 0x84, 0x13])] {
        i.operands[3] = Imm(32);
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Range));
    }
}
