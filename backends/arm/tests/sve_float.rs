//! LLVM MC 21.1.0 examples with explicit effects and edit constraints.
use varcha_arm::{
    sve::{self, Element::*, Policy},
    *,
};
use varcha_core::{
    Error, Instruction,
    Operand::{Imm, Signed},
    Profile, State,
};

const FULL: Profile = A64.with_options(SVE2 | BF16 | F32MM | F64MM);

fn one(bytes: &[u8]) -> Instruction<'_> {
    let i = decode(FULL, bytes, 0, State::default(), true).unwrap().0;
    assert!(i.available);
    assert_eq!(i.modifiers, SCALABLE);
    assert_eq!(i.bytes, bytes);
    assert_eq!(check_move(&i), Ok(()));
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 4];
        assert_eq!(encode(&i, 0x1000, &mut out), Ok(4));
        assert_eq!(out, bytes);
    }
    i
}

#[test]
fn gates() {
    for mask in [
        F32MM,
        F64MM,
        F32MM | F64MM,
        SVE | F32MM | NO_FP,
        SVE2 | F64MM | NO_ASIMD,
    ] {
        assert_eq!(check_profile(A64.with_options(mask)), Err(Error::Profile));
    }
    for (bytes, feature) in [
        ([0x03, 0x94, 0x5b, 0x65], SVE), // H arithmetic has no separate FP16 option
        ([0x20, 0x7c, 0x82, 0x64], SVE), // complex without the Advanced SIMD FCMA gate
        ([0xc0, 0x4b, 0xbf, 0x64], SVE2),
        ([0xe3, 0xa8, 0x8a, 0x64], SVE | BF16), // BFCVTNT is available without SVE2
        ([0x30, 0xe6, 0x72, 0x64], SVE | BF16),
        ([0x41, 0xe4, 0xa4, 0x64], SVE | F32MM),
        ([0x41, 0xe4, 0xe4, 0x64], SVE | F64MM),
    ] {
        let reference = one(&bytes);
        let info = sve::info(&reference).unwrap();
        assert_eq!(info.feature, feature);
        for mask in [
            0,
            FP16 | FCMA | BF16,
            SVE,
            SVE2,
            SVE | BF16,
            SVE | F32MM,
            SVE | F64MM,
            SVE2 | F32MM | F64MM,
        ] {
            let i = decode(A64.with_options(mask), &bytes, 0, State::default(), true)
                .unwrap()
                .0;
            let effective = if mask & SVE2 != 0 { mask | SVE } else { mask };
            assert_eq!(i.available, effective & feature == feature);
            assert_eq!(sve::info(&i), Some(info));
            #[cfg(feature = "encode")]
            assert_eq!(
                encode(&i, 0, &mut []),
                if i.available {
                    Err(Error::Capacity(4))
                } else {
                    Err(Error::Profile)
                }
            );
        }
    }
}

#[test]
fn float_constants() {
    for (bytes, slot, value, raw) in [
        ([0x03, 0x94, 0x5b, 0x65], 3, 0.5, 0x3800),
        ([0x26, 0x90, 0xda, 0x65], 3, 2.0, 2.0_f64.to_bits()),
        ([5, 0x88, 0x9c, 0x65], 3, 0.0, 0),
        ([0x17, 0xd8, 0x5f, 5], 2, -0.125, 0xb000),
        ([0x41, 0xcf, 0xb9, 0x25], 1, 1.625, 0x3fd0_0000),
        ([0xf8, 0x20, 0x51, 0x65], 3, 0.0, 0),
    ] {
        let i = one(&bytes);
        assert_eq!(fp_immediate(&i), Some(value));
        assert_eq!(i.operands[slot], Imm(raw));
    }
    assert_eq!(sve::fp_constant(H, 0.5), Ok(Imm(0x3800)));
    assert_eq!(sve::fp_constant(B, 1.0), Err(Error::Operand));
    assert_eq!(sve::fp_constant(D, 0.0), Ok(Imm(0)));
    for v in [0.1, -0.0, f64::INFINITY, f64::NAN] {
        assert_eq!(sve::fp_constant(S, v), Err(Error::Range));
    }
    // A positive-zero FMOV alias uses the integer CPY encoding.
    let cp = one(&[0, 0x40, 0x97, 5]);
    assert_eq!(cp.mnemonic, "cpy");
    assert_eq!(cp.operands[2], Signed(0));
    assert_eq!(fp_immediate(&cp), None);
    assert_eq!(sve::info(&cp).unwrap().policy, Policy::Merge);
}

#[test]
fn predicates_and_views() {
    let cmp = one(&[0xef, 0xdc, 0x8a, 0x65]);
    assert_eq!(cmp.mnemonic, "fcmuo");
    // Unlike integer comparisons, floating-point comparisons do not set NZCV.
    assert_eq!(
        cmp.effects.written | cmp.effects.cleared | cmp.effects.read,
        0
    );
    let meta = sve::info(&cmp).unwrap();
    assert_eq!(meta.policy, Policy::Zero);
    assert_eq!(meta.predicate_read, 1 << 7);
    assert_eq!(meta.predicate_written, 1 << 15);
    assert_eq!(meta.vector_read, 1 << 7 | 1 << 10);
    assert_eq!(meta.vector_written, 0);
    let sum = sve::info(&one(&[0xfe, 0x3f, 0xd8, 0x65])).unwrap();
    assert_eq!(sum.element_bits, [64, 0, 64, 64]);
    assert_eq!(sum.vector_read, 1 << 30 | 1 << 31);
    assert_eq!(sum.vector_written, 1 << 30);
    let top = sve::info(&one(&[0x92, 0xb0, 0xca, 0x64])).unwrap();
    assert_eq!(top.element_bits, [32, 0, 64, 0]);
    assert_eq!(top.vector_read, 1 << 18 | 1 << 4);
    assert_eq!(top.vector_written, 1 << 18);
    let wide = sve::info(&one(&[0xc0, 0x4b, 0xbf, 0x64])).unwrap();
    assert_eq!(wide.element_bits, [32, 16, 16, 0]);
    assert_eq!(wide.vector_read, 1 | 1 << 30 | 1 << 7);
    let mul = sve::info(&one(&[0x33, 0x21, 0xff, 0x64])).unwrap();
    assert_eq!(mul.vector_read, 1 << 9 | 1 << 15);
    assert_eq!(mul.vector_written, 1 << 19);
    let mat = sve::info(&one(&[0x30, 0xe6, 0x72, 0x64])).unwrap();
    assert_eq!(mat.vector_read, 7 << 16);
    assert_eq!(mat.vector_written, 1 << 16);
    let fused = one(&[0x20, 0x7c, 0x82, 0x64]);
    assert_eq!(fused.operands[4], Imm(270));
    assert_eq!(fused.effects.reads, 15);
    let meta = sve::info(&fused).unwrap();
    assert_eq!(meta.element_bits, [32, 0, 32, 32]);
    assert_eq!(meta.vector_read, 7);
    assert_eq!(meta.vector_written, 1);
    assert_eq!(meta.policy, Policy::Merge);
}

#[cfg(feature = "asm")]
#[test]
fn typed() {
    use sve::{assemble, p, z};
    for (op, bytes) in [
        (S.fadd_merge(), [0x47, 0x95, 0x80, 0x65]),
        (S.fcmla_merge(), [0x20, 0x7c, 0x82, 0x64]),
        (H.fcmla_indexed(), [0x41, 0x18, 0xbf, 0x64]),
        (S.fcadd_merge(), [0x2e, 0x81, 0x80, 0x64]),
        (H.fcvt_from(D), [0xc9, 0xa7, 0xc8, 0x65]),
        (H.fcpy(), [0x17, 0xd8, 0x5f, 5]),
        (S.fdup(), [0x41, 0xcf, 0xb9, 0x25]),
        (D.fmmla(), [0x41, 0xe4, 0xe4, 0x64]),
        (H.fmla_indexed(), [0x90, 0, 0x7f, 0x64]),
        (S.cpy_immediate(true, false), [0, 0x40, 0x97, 5]),
    ] {
        let i = one(&bytes);
        let op = op.unwrap();
        assert_eq!(sve::Op::of(&i), Some(op));
        let built = assemble(FULL, 0x2000, op, i.operands()).unwrap();
        assert_eq!(sve::info(&built), sve::info(&i));
        assert_eq!(built.operands, i.operands);
    }
    let args = [
        z(5).unwrap(),
        p(3).unwrap(),
        z(5).unwrap(),
        sve::fp_constant(H, 1.0).unwrap(),
    ];
    let i = assemble(FULL, 0, H.fadd_immediate().unwrap(), &args).unwrap();
    let mut out = [0; 4];
    encode(&i, 0, &mut out).unwrap();
    assert_eq!(out, [0x25, 0x8c, 0x58, 0x65]);
    assert_eq!(B.fadd(), Err(Error::Operand));
    assert_eq!(H.fmmla(), Err(Error::Operand));
    assert_eq!(D.fcmla_indexed(), Err(Error::Operand));
    assert_eq!(D.fcvt_from(D), Err(Error::Operand));
    assert_eq!(B.cpy_immediate(false, true), Err(Error::Operand));
    assert!(assemble(FULL, 0, S.fadd_immediate().unwrap(), &args).is_err());
    let missing = one(&[0x20, 0x7c, 0x82, 0x64]);
    assert!(assemble(FULL, 0, S.fcmla_merge().unwrap(), &missing.operands[..4]).is_err());
}

#[cfg(feature = "encode")]
#[test]
fn lane_and_rotation_edits() {
    let mut out = [0xaa; 4];
    for (bytes, slot, operand) in [
        ([0x90, 4, 0x7f, 0x64], 2, sve::z(8).unwrap()),
        ([0x90, 4, 0x7f, 0x64], 3, Imm(8)),
        ([0x33, 0x21, 0xff, 0x64], 2, sve::z(16).unwrap()),
        ([0x33, 0x21, 0xff, 0x64], 3, Imm(2)),
        ([0x41, 0x18, 0xbf, 0x64], 3, Imm(4)),
        ([0x41, 0x18, 0xbf, 0x64], 4, Imm(360)),
        ([0x20, 0x7c, 0x82, 0x64], 4, Imm(u64::MAX)),
        ([0x2e, 0x81, 0x80, 0x64], 4, Imm(180)),
        ([0x03, 0x94, 0x5b, 0x65], 3, Imm(0)),
        ([0x17, 0xd8, 0x5f, 5], 2, Imm(0)),
        ([0x17, 0xd8, 0x5f, 5], 2, Imm(u64::MAX)),
    ] {
        let mut i = one(&bytes);
        i.operands[slot] = operand;
        assert!(encode(&i, 0, &mut out).is_err());
        assert_eq!(out, [0xaa; 4]);
    }
    let mut i = one(&[0xc0, 0x4b, 0xbf, 0x64]);
    i.operands[3] = Imm(2);
    assert_eq!(encode(&i, 0, &mut out), Ok(4));
    assert_eq!(out, [0xc0, 0x43, 0xaf, 0x64]);
    let mut fc = one(&[0x20, 0x7c, 0x82, 0x64]);
    fc.operands[4] = Imm(90);
    assert_eq!(encode(&fc, 0, &mut out), Ok(4));
    assert_eq!(out, [0x20, 0x3c, 0x82, 0x64]);
}

#[cfg(feature = "format")]
#[test]
fn semantic_indices() {
    use varcha_core::printing::{Printer, Role};
    let i = one(&[0x41, 0x18, 0xbf, 0x64]);
    let mut text = String::new();
    let mut parts = vec![];
    render(
        &i,
        &mut Printer::new(
            &mut text,
            Default::default(),
            None,
            Some(&mut |part| parts.push(part)),
        ),
    )
    .unwrap();
    assert_eq!(text, "fcmla z1.h, z2.h, z7.h[3], #180");
    let operands = parts
        .into_iter()
        .filter(|p| matches!(p.role, Role::Register | Role::Immediate))
        .map(|p| p.operand.unwrap())
        .collect::<Vec<_>>();
    assert_eq!(operands, [0, 1, 2, 3, 4]);
}
