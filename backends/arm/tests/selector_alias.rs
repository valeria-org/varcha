#![cfg(feature = "asm")]
use varcha_arm::{A64, MTE, SP, WSP, WZR, XZR, condition, decode, encode, select};
use varcha_core::{
    Error, Operand,
    Operand::{Imm, Reg, Signed},
};

// LLVM MC 21.1.0, -triple=aarch64 -mattr=+all -show-encoding.
// Verify the original form, dependencies and condition survive aliasing.
fn check(name: &str, args: &[Operand<'_>], cc: Option<u8>, word: u32) {
    let p = A64.with_options(MTE);
    let made = select(p, 0x400, name, args, cc).unwrap_or_else(|e| panic!("{name} {args:?} {e:?}"));
    let mut raw = [0; 4];
    assert!(made.bytes.is_empty());
    assert_eq!(encode(&made, made.ip, &mut raw), Ok(4));
    assert_eq!(raw, word.to_le_bytes(), "{name} {args:?}");
    let (mut original, _) = decode(p, &raw, 0x400, Default::default(), true).unwrap();
    original.bytes = &[];
    assert_eq!(original, made);
}

#[test]
fn mov_register_roles_and_immediate_preferences() {
    for (d, n, word) in [
        (1, Reg(2), 0x2a02_03e1),
        (32, Reg(XZR), 0xaa1f_03e0),
        (XZR, Reg(33), 0xaa01_03ff),
        (33, Reg(SP), 0x9100_03e1),
        (SP, Reg(32), 0x9100_001f),
        (WSP, Reg(0), 0x1100_001f),
        (WSP, Reg(WSP), 0x1100_03ff),
        (SP, Imm(1), 0xb240_03ff),
        (WSP, Imm(0x00ff_00ff), 0x3200_9fff),
        (XZR, Imm(0x1234_0000_0000_0000), 0xd2e2_469f),
        (WZR, Signed(-1), 0x1280_001f),
        (0, Signed(i32::MIN as i64), 0x52b0_0000),
        (33, Signed(i64::MIN), 0xd2f0_0001),
        (33, Imm(0x00ff_00ff_00ff_00ff), 0xb200_9fe1),
        (1, Imm(0xffff), 0x529f_ffe1),
        (1, Imm(0xffff_0000), 0x52bf_ffe1),
        (1, Imm(0xffff_ffff), 0x1280_0001),
        (33, Imm(0xffff_ffff), 0xb240_7fe1),
        (33, Signed(-1), 0x9280_0001),
        (33, Imm(u64::MAX), 0x9280_0001),
        (33, Imm(0), 0xd280_0001),
        (33, Signed(-131073), 0x92a0_0041),
    ] {
        check("mOv", &[Reg(d), n], None, word);
    }
}

#[test]
fn mov_is_one_instruction_and_never_truncates() {
    for (d, n) in [
        (SP, Reg(XZR)),
        (XZR, Reg(SP)),
        (WSP, Reg(WZR)),
        (WZR, Reg(WSP)),
        (0, Reg(32)),
        (32, Reg(0)),
        (XZR, Imm(0x00ff_00ff_00ff_00ff)),
        (WZR, Imm(0xf0f0_f0f0)),
        (32, Operand::Target(0)),
    ] {
        assert_eq!(
            select(A64, 0, "mov", &[Reg(d), n], None),
            Err(Error::Operand)
        );
    }
    for (d, n) in [
        (SP, Imm(0)),
        (WSP, Signed(-1)),
        (32, Imm(0x1234_5678)),
        (0, Imm(1 << 32)),
        (0, Imm(u64::MAX)),
        (0, Signed(i32::MIN as i64 - 1)),
        (0, Signed(i32::MAX as i64 + 1)),
    ] {
        assert_eq!(select(A64, 0, "mov", &[Reg(d), n], None), Err(Error::Range));
    }
    assert_eq!(
        select(A64, 0, "mov", &[Reg(0), Reg(1)], Some(0)),
        Err(Error::Operand)
    );
    assert_eq!(
        select(A64, 0, "mov\0", &[Reg(0), Reg(1)], None),
        Err(Error::Unsupported)
    );
}

#[test]
fn compare_arithmetic_and_tied_operands() {
    for (name, args, word) in [
        ("cmn", &[Reg(1), Reg(2)][..], 0x2b02_003f),
        ("cmp", &[Reg(33), Reg(2), Imm(5), Imm(3)], 0xeb22_ac3f),
        ("tst", &[Reg(34), Imm(0x00ff_00ff_00ff_00ff)], 0xf200_9c5f),
        ("tst", &[Reg(2), Reg(1)], 0x6a01_005f),
        ("neg", &[Reg(33), Reg(34)], 0xcb02_03e1),
        ("negs", &[Reg(1), Reg(2), Imm(2), Imm(3)], 0x6b82_0fe1),
        ("mvn", &[Reg(32), Reg(33), Imm(3), Imm(63)], 0xaae1_ffe0),
        ("ngc", &[Reg(32), Reg(33)], 0xda01_03e0),
        ("ngcs", &[Reg(0), Reg(1)], 0x7a01_03e0),
        ("mul", &[Reg(0), Reg(1), Reg(2)], 0x1b02_7c20),
        ("mneg", &[Reg(32), Reg(33), Reg(34)], 0x9b02_fc20),
        ("smnegl", &[Reg(33), Reg(2), Reg(3)], 0x9b23_fc41),
        ("umull", &[Reg(33), Reg(2), Reg(3)], 0x9ba3_7c41),
        ("rev64", &[Reg(33), Reg(34)], 0xdac0_0c41),
        ("cmpp", &[Reg(33), Reg(34)], 0xbac2_003f),
    ] {
        check(name, args, None, word);
    }
    assert_eq!(
        select(A64, 0, "cmpp", &[Reg(33), Reg(34)], None),
        Err(Error::Profile)
    );
    for name in ["cmp", "cmn"] {
        let args = [Reg(1), Reg(2), Imm(2), Imm(3)];
        assert_eq!(select(A64, 0, name, &args, None), Err(Error::Context));
    }
}

#[test]
fn conditional_aliases_invert_the_supplied_predicate() {
    for (name, args, cc, word) in [
        ("cset", &[Reg(2)][..], 1, 0x1a9f_07e2),
        ("csetm", &[Reg(32)], 10, 0xda9f_b3e0),
        ("cinc", &[Reg(1), Reg(2)], 11, 0x1a82_a441),
        ("cinv", &[Reg(32), Reg(33)], 0, 0xda81_1020),
        ("cneg", &[Reg(32), Reg(33)], 10, 0xda81_b420),
    ] {
        check(name, args, Some(cc), word);
        for c in 0..=13 {
            let i = select(A64, 0, name, args, Some(c)).unwrap();
            assert_eq!(condition(&i), Some(c ^ 1));
        }
        for bad in [None, Some(14), Some(15)] {
            assert_eq!(select(A64, 0, name, args, bad), Err(Error::Operand));
        }
    }
}

#[test]
fn shifts_bitfields_and_extension_boundaries() {
    for (name, args, word) in [
        (
            "ubfx",
            &[Reg(33), Reg(34), Imm(0), Imm(64)][..],
            0xd340_fc41,
        ),
        ("sbfiz", &[Reg(1), Reg(2), Imm(31), Imm(1)], 0x1301_0041),
        ("bfi", &[Reg(33), Reg(34), Imm(63), Imm(1)], 0xb341_0041),
        ("bfc", &[Reg(1), Imm(0), Imm(32)], 0x3300_7fe1),
        ("sxtw", &[Reg(33), Reg(2)], 0x9340_7c41),
        ("sxth", &[Reg(33), Reg(2)], 0x9340_3c41),
        ("uxth", &[Reg(1), Reg(2)], 0x5300_3c41),
        ("lsl", &[Reg(1), Reg(2), Imm(0)], 0x5300_7c41),
        ("lsl", &[Reg(33), Reg(34), Imm(63)], 0xd341_0041),
        ("ror", &[Reg(33), Reg(34), Imm(63)], 0x93c2_fc41),
        ("lsr", &[Reg(1), Reg(2), Imm(31)], 0x531f_7c41),
        ("asr", &[Reg(33), Reg(34), Reg(35)], 0x9ac3_2841),
    ] {
        check(name, args, None, word);
    }
    for (name, args) in [
        ("bfc", &[Reg(1), Imm(1), Imm(32)][..]),
        ("ubfx", &[Reg(33), Reg(34), Imm(0), Imm(0)]),
        ("sbfx", &[Reg(33), Reg(34), Imm(64), Imm(1)]),
        ("bfxil", &[Reg(33), Reg(34), Imm(0), Imm(u64::MAX)]),
        ("ubfiz", &[Reg(1), Reg(2), Imm(u64::MAX), Imm(32)]),
        ("lsl", &[Reg(1), Reg(2), Imm(32)]),
        ("ror", &[Reg(33), Reg(34), Imm(64)]),
    ] {
        assert_eq!(select(A64, 0, name, args, None), Err(Error::Range));
    }
    for (name, args) in [
        ("sxtw", &[Reg(1), Reg(2)][..]),
        ("sxth", &[Reg(1), Reg(34)]),
        ("rev64", &[Reg(1), Reg(2)]),
        ("mul", &[Reg(1), Reg(34), Reg(35)]),
        ("umull", &[Reg(33), Reg(34), Reg(35)]),
        ("asr", &[Reg(33), Reg(34), Reg(3)]),
        ("bfc", &[Reg(1), Reg(2), Imm(1), Imm(3)]),
    ] {
        assert_eq!(select(A64, 0, name, args, None), Err(Error::Operand));
    }
}
