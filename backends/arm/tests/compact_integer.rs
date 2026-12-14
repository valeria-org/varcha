//! Scalar integer layouts in the A64 compact reader.
use varcha_arm::*;
use varcha_core::{
    Error, Flow,
    Operand::{self, Imm, Reg, Signed},
    State,
};

#[test]
fn integer_shapes_and_control_effects() {
    // LLVM MC 21, aarch64 +cssc,+flagm. Include SP/ZR and W/X distinctions.
    let rows: &[(u32, &str, &[Operand], u32, u64)] = &[
        (0xdac0_1020, "clz", &[Reg(32), Reg(33)], 0, 0),
        (
            0x8b22_d3e0,
            "add",
            &[Reg(32), Reg(SP), Reg(2), Imm(6), Imm(4)],
            0,
            0,
        ),
        (
            0xeb3f_ebff,
            "subs",
            &[Reg(XZR), Reg(SP), Reg(XZR), Imm(7), Imm(2)],
            NZCV,
            0,
        ),
        (0x9b42_7c20, "smulh", &[Reg(32), Reg(33), Reg(34)], 0, 0),
        (
            0x9ba2_0c20,
            "umaddl",
            &[Reg(32), Reg(1), Reg(2), Reg(35)],
            0,
            0,
        ),
        (0xd434_2460, "brk", &[Imm(0xa123)], 0, 0),
        (0x5ac0_1820, "ctz", &[Reg(0), Reg(1)], 0, CSSC),
        (0xba17_846d, "rmif", &[Reg(35), Imm(47), Imm(13)], 13, FLAGM),
        (0xd500_401f, "cfinv", &[], CF, FLAGM),
        (0x3a00_084d, "setf8", &[Reg(2)], NF | ZF | VF, FLAGM),
        (
            0x91cb_f820,
            "smin",
            &[Reg(32), Reg(33), Signed(-2)],
            0,
            CSSC,
        ),
    ];
    for &(word, name, args, written, feature) in rows {
        for options in [0, CSSC | FLAGM2] {
            let profile = A64.with_options(options);
            let d = CompactDecoder::new(profile).unwrap();
            let b = word.to_le_bytes();
            let (v, s) = d.read(&b, 4, State::default(), true).unwrap();
            assert_eq!(v.is_available(), feature == 0 || options != 0);
            assert_eq!(
                v.flow(),
                if name == "brk" {
                    Flow::Trap
                } else {
                    Flow::Next
                }
            );
            assert_eq!(v.mnemonic(), name);
            let mut expected = [Operand::None; 5];
            expected[..args.len()].copy_from_slice(args);
            assert_eq!(v.operands(), expected);
            assert_eq!(
                d.scan(&b, 4, State::default(), 19, false),
                Ok((v.summary(19), s))
            );
            let i = v.expand();
            assert_eq!(i.effects.written, written);
            assert_eq!(decode(profile, &b, 4, State::default(), true), Ok((i, s)));
        }
    }
}

#[test]
fn noncanonical_and_reserved_integer_fields() {
    let d = CompactDecoder::new(A64.with_options(FLAGM)).unwrap();
    for (word, code, modifier) in [
        (0x9b42_0020u32, 0x9b40_7c00, INTEGER_SBO),
        (0xd500_4f1f, 0xd500_401f, SYSTEM_SBZ),
    ] {
        let b = word.to_le_bytes();
        let (v, s) = d.read(&b, 0, State::default(), true).unwrap();
        assert_eq!(
            (v.code(), v.modifiers(), v.is_available()),
            (code, modifier, false)
        );
        assert_eq!(v.operands(), v.expand().operands);
        assert_eq!(
            d.scan(&b, 0, State::default(), 0, true),
            Ok((v.summary(0), s))
        );
    }
    for shift in 5..=7 {
        let b = (0x8b22_c3e0u32 | shift << 10).to_le_bytes();
        assert_eq!(d.read(&b, 0, State::default(), true), Err(Error::Invalid));
        assert_eq!(
            d.scan(&b, 0, State::default(), 0, true),
            Err(Error::Invalid)
        );
    }
}
