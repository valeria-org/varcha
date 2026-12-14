//! Scalar FP words from LLVM MC 21.1.0, -triple=aarch64 -mattr=+all.
use varcha_arm::*;
use varcha_core::{
    Error, Flow,
    Operand::{self, Imm, Reg},
    State,
};

#[test]
fn scalar_fp_fields_and_profiles() {
    use FpView::*;
    let reg = |view: FpView, n| Reg(view.reg(n).unwrap());
    const PRED: u64 = 1 << 7;
    type Case<'a> = (u32, &'a str, u64, u64, u8, &'a [Operand<'a>]);
    let cases: &[Case<'_>] = &[
        (0x9e66_03e1, "fmov", 0, 0, 2, &[Reg(33), reg(D, 31)]),
        (0x9e67_003f, "fmov", 0, 0, 2, &[reg(D, 31), Reg(33)]),
        (0x1e26_0047, "fmov", 0, 0, 2, &[Reg(7), reg(S, 2)]),
        (0x1e27_00e2, "fmov", 0, 0, 2, &[reg(S, 2), Reg(7)]),
        (
            0x9eaf_003f,
            "fmov",
            0,
            0,
            3,
            &[reg(V2D, 31), Reg(33), Imm(1)],
        ),
        (
            0x9eae_03e1,
            "fmov",
            0,
            0,
            2,
            &[Reg(33), reg(V2D, 31), Imm(1)],
        ),
        (0x1e60_4184, "fmov", 0, 0, 2, &[reg(D, 4), reg(D, 12)]),
        (0x1eef_1007, "fmov", FP16, 0, 0, &[reg(H, 7), Imm(0x3e00)]),
        (0x1e23_c087, "fcvt", 0, 0, 2, &[reg(H, 7), reg(S, 4)]),
        (0x1ee2_c0e4, "fcvt", 0, 0, 2, &[reg(D, 4), reg(H, 7)]),
        (
            0x1e58_83ff,
            "fcvtzs",
            0,
            0,
            2,
            &[Reg(WZR), reg(D, 31), Imm(32)],
        ),
        (
            0x9e43_03ff,
            "ucvtf",
            0,
            0,
            2,
            &[reg(D, 31), Reg(XZR), Imm(64)],
        ),
        (0x1e63_4061, "bfcvt", BF16, 0, 2, &[reg(H, 1), reg(S, 3)]),
        (0x1e7e_0044, "fjcvtzs", JSCVT, 0, 2, &[Reg(4), reg(D, 2)]),
        (
            0x1e28_4062,
            "frint32z",
            FRINTTS,
            0,
            2,
            &[reg(S, 2), reg(S, 3)],
        ),
        (
            0x1fe3_9041,
            "fnmsub",
            FP16,
            0,
            14,
            &[reg(H, 1), reg(H, 2), reg(H, 3), reg(H, 4)],
        ),
        (0x1e20_2098, "fcmpe", 0, 0, 1, &[reg(S, 4), Imm(0)]),
        // The Rm field is Should-Be-Zero when comparing with zero.
        (0x1e21_2098, "fcmpe", 0, FP_SBZ, 1, &[reg(S, 4), Imm(0)]),
        (
            0x1e66_04aa,
            "fccmp",
            0,
            PRED,
            3,
            &[reg(D, 5), reg(D, 6), Imm(10)],
        ),
        (
            0x1ee4_ac62,
            "fcsel",
            FP16,
            PRED | 10,
            6,
            &[reg(H, 2), reg(H, 3), reg(H, 4)],
        ),
        (
            0x1e63_2841,
            "fadd",
            0,
            0,
            6,
            &[reg(D, 1), reg(D, 2), reg(D, 3)],
        ),
        (0x9efc_00a4, "scvtf", FPRCVT, 0, 3, &[reg(H, 4), reg(D, 5)]),
        (0x1e6a_0041, "fcvtns", FPRCVT, 0, 3, &[reg(S, 1), reg(D, 2)]),
    ];
    let state = State::default();
    let ip = u64::MAX - 3;
    for bits in [0, NO_FP, NO_ASIMD, FP16, JSCVT, BF16, FPRCVT, FRINTTS] {
        let d = CompactDecoder::new(A64.with_options(bits)).unwrap();
        for &(word, name, feature, mods, reads, operands) in cases {
            let bytes = word.to_le_bytes();
            let (i, next) = d.read(&bytes, ip, state, false).unwrap();
            assert_eq!(next, state);
            assert_eq!(i.mnemonic(), name);
            assert_eq!(i.flow(), Flow::Next);
            assert_eq!(i.modifiers(), mods);
            assert_eq!(
                i.is_available(),
                bits & NO_FP == 0 && bits & feature == feature && mods & FP_SBZ == 0,
                "{word:08x}"
            );
            assert_eq!(
                d.scan(&bytes, ip, state, 9, true),
                Ok((i.summary(9), state))
            );
            let full = i.expand();
            assert_eq!(i.operands(), full.operands);
            assert_eq!(full.operands(), operands, "{word:08x}");
            assert_eq!(full.effects.reads, reads, "{word:08x}");
            assert_eq!(
                decode(d.profile(), &bytes, ip, state, true),
                Ok((full, state))
            );
        }
        for (word, err) in [
            (0x1e58_7fffu32, Error::Invalid), // W fixed conversion has at most 32 fractional bits
            (0x1ea0_4000, Error::Unsupported), // ftype = 10
            (0x1e20_2099, Error::Unsupported), // reserved low compare bit
            (0x9e26_0000, Error::Unsupported), // mismatched FMOV widths
        ] {
            let bytes = word.to_le_bytes();
            assert_eq!(d.read(&bytes, ip, state, true), Err(err));
            assert_eq!(d.scan(&bytes, ip, state, 0, true), Err(err));
        }
    }
}
