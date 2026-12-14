//! A64 scalar FP typed operands, conditional paths and independent
//! floating-point observations. See scalar64/float.py for the reference.
use varcha_arm::{simd::scalar, *};
use varcha_core::{Error, State};

#[test]
fn scalar_features_preserve_inactive_records() {
    for (w, feature) in [
        (0x1ee30841u32, FP16),
        (0x1eef1003, FP16),
        (0x1ee6a4bc, FP16),
        (0x1e634041, BF16),
        (0x1e7e0041, JSCVT),
        (0x1e284041, FRINTTS),
        (0x1eea005f, FPRCVT),
        (0x1e232841, 0),
        (0x1e240c62, 0),
        (0x1e22ec20, 0),    // FCSEL S0, S1, S2, AL
        (0x1ee2fc20, FP16), // FCSEL H0, H1, H2, NV
        (0x9eae0041, 0),
        (0x9eaf0022, 0),
        (0x1ee24041, 0), // FCVT S1,H2 without FP16
        (0x1ee2c041, 0), // FCVT D1,H2
        (0x1e23c041, 0), // FCVT H1,S2
    ] {
        let bytes = w.to_le_bytes();
        let full = A64.with_options(feature);
        let i = decode(full, &bytes, 4, State::default(), true).unwrap().0;
        assert!(i.available, "{w:08x}");
        for p in [A64, A64.with_options(NO_FP)] {
            if full == p {
                continue;
            }
            let mut expected = i;
            expected.profile = p;
            expected.available = false;
            let (j, _) = decode(p, &bytes, 4, State::default(), true).unwrap();
            assert_eq!(j, expected, "{w:08x}");
            let reader = CompactDecoder::new(p).unwrap();
            let compact = reader.read(&bytes, 4, State::default(), true).unwrap().0;
            assert_eq!(compact.expand(), j);
            assert_eq!(scalar::info(&j), scalar::info(&i));
            #[cfg(feature = "encode")]
            {
                let mut out = [0xaa; 4];
                assert_eq!(encode(&j, 4, &mut out), Err(Error::Profile));
                assert_eq!(out, [0xaa; 4]);
                expected.available = true;
                assert_eq!(encode(&expected, 4, &mut out), Err(Error::Profile));
            }
            #[cfg(feature = "asm")]
            assert_eq!(
                scalar::assemble(p, 4, j.mnemonic, j.operands(), condition(&j)),
                Err(Error::Profile)
            );
        }
    }
}

#[test]
fn fcsel_nominal_effects_agree_with_selected_sources() {
    // FCSEL V0, V1, V2, cond. Arm ConditionHolds makes AL and NV
    // unconditional. For every other condition either source is possible.
    let p = A64.with_options(FP16);
    for base in [0x1ee2_0c20u32, 0x1e22_0c20, 0x1e62_0c20] {
        for cc in 0..16 {
            let bytes = (base | cc << 12).to_le_bytes();
            let i = decode(p, &bytes, 4, State::default(), true).unwrap().0;
            assert!(i.available);
            assert_eq!(i.mnemonic, "fcsel");
            let mask = if cc >= 14 { 2 } else { 6 };
            assert_eq!((i.effects.reads, i.effects.writes), (mask, 1));
            assert_eq!(i.effects.read == 0, cc >= 14);
            let e = simd::effects(&i).unwrap();
            assert_eq!((e.vector_read, e.vector_written), (u32::from(mask), 1));
            let nominal = scalar::info(&i).unwrap();
            assert_eq!((nominal.effects, nominal.registers), (i.effects, e));
            let mut possible = 0;
            for flags in 0..16 {
                possible |= scalar::info_with_nzcv(&i, flags).unwrap().effects.reads;
            }
            assert_eq!(possible, mask);
        }
    }
}

#[test]
fn exact_float_immediates_and_unrelated_instructions() {
    use FpView::*;
    for (view, one) in [(H, 0x3c00), (S, 0x3f800000), (D, 0x3ff0000000000000)] {
        assert_eq!(
            scalar::constant(view, 1.0),
            Ok(varcha_core::Operand::Imm(one))
        );
        for f in [0., -0., f64::NAN, f64::INFINITY, 32., 1.00000000001] {
            assert_eq!(scalar::constant(view, f), Err(Error::Range));
        }
    }
    assert_eq!(scalar::constant(Q, 1.), Err(Error::Operand));
    for w in [0x910043ffu32, 0x4e228420, 0x3dc00820] {
        let bytes = w.to_le_bytes();
        let i = decode(A64, &bytes, 0, State::default(), true).unwrap().0;
        assert_eq!(scalar::info(&i), None);
    }
}

#[cfg(feature = "asm")]
#[test]
fn all_fmov_constants_and_registers() {
    for (view, ty) in [(FpView::H, 3), (FpView::S, 0), (FpView::D, 1)] {
        let p = A64.with_options(FP16);
        for id in 0..32 {
            for raw in 0..=255 {
                let w = 0x1e20_1000u32 | ty << 22 | raw << 13 | u32::from(id);
                let b = w.to_le_bytes();
                let i = decode(p, &b, 0, State::default(), true).unwrap().0;
                let imm = scalar::constant(view, fp_immediate(&i).unwrap()).unwrap();
                let d = simd::reg(view, id).unwrap();
                let built = scalar::assemble(p, 4, "FMOV", &[d, imm], None).unwrap();
                let mut out = [0; 4];
                assert_eq!(encode(&built, 4, &mut out), Ok(4));
                assert_eq!(out, b);
                assert_eq!(
                    scalar::info(&built).unwrap().registers.vector_written,
                    1 << id
                );
            }
        }
    }
}

#[cfg(feature = "asm")]
#[test]
fn no_operand_or_feature_repairs() {
    use FpView::*;
    use varcha_core::Operand::{Imm, Reg};
    let (h, s, d) = (
        simd::reg(H, 1).unwrap(),
        simd::reg(S, 2).unwrap(),
        simd::reg(D, 3).unwrap(),
    );
    for (name, args, cc, expected) in [
        ("fadd", &[s, s, d][..], None, Error::Operand),
        ("fadd", &[s, s, s], Some(0), Error::Operand),
        ("fadd", &[h, h, h], None, Error::Profile),
        ("bfcvt", &[h, s], None, Error::Profile),
        ("frint32z", &[s, s], None, Error::Profile),
        ("fjcvtzs", &[Reg(0), d], None, Error::Profile),
        ("fcmp", &[d, Imm(1)], None, Error::Operand),
        ("fccmp", &[s, s, Imm(16)], Some(0), Error::Range),
        ("fccmpe", &[s, s, Imm(5)], None, Error::Operand),
        ("fcsel", &[s, s, s], Some(16), Error::Operand),
        ("fcsel", &[s, s, s], None, Error::Operand),
        ("fcvt", &[s, s], None, Error::Operand),
        ("fcvtzu", &[Reg(0), s, Imm(33)], None, Error::Range),
        ("fcvtzu", &[Reg(32), s, Imm(0)], None, Error::Range),
        ("fmov", &[s, Reg(32)], None, Error::Operand),
        ("fmov", &[d, Imm(0)], None, Error::Range),
        ("fmov", &[Reg(SP), d], None, Error::Operand),
        ("unassigned", &[s, s], None, Error::Unsupported),
    ] {
        assert_eq!(
            scalar::assemble(A64, 0, name, args, cc),
            Err(expected),
            "{name} {args:?}"
        );
    }
    let i = scalar::assemble(A64, 0, "fCvT", &[h, s], None).unwrap();
    assert_eq!(i.code, 0x1e23c000);
    let hi = simd::reg(V2D, 31).unwrap();
    let x = scalar::assemble(A64, 0, "fmov", &[hi, Reg(XZR), Imm(1)], None).unwrap();
    let info = scalar::info(&x).unwrap().registers;
    assert_eq!(
        (info.gpr_read, info.vector_read, info.vector_written),
        (0, 1 << 31, 1 << 31)
    );
}

#[test]
#[ignore = "uses llvm-mc and Python with Unicorn"]
fn observed_scalar_dependencies_fp() {
    let output = std::process::Command::new("python")
        .args(["-I", "-B", "tests/scalar64/float.py"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result = String::from_utf8(output.stdout).unwrap();
    let mut seen = std::collections::BTreeSet::new();
    for row in result.lines() {
        let mut fields = row.split_whitespace();
        let bytes = u32::from_str_radix(fields.next().unwrap(), 16)
            .unwrap()
            .to_be_bytes();
        let nzcv = fields.next().unwrap().parse::<u8>().unwrap();
        let mask = fields.next().unwrap().parse::<u32>().unwrap();
        let flags = fields.next().unwrap().parse::<u32>().unwrap();
        assert!(seen.insert((bytes, nzcv)));
        let p = A64.with_options(FP16);
        let i = decode(p, &bytes, 0, State::default(), true).unwrap().0;
        let info = scalar::info_with_nzcv(&i, nzcv).unwrap();
        assert_eq!(info.registers.vector_read, mask, "{row} {i:?}");
        assert_eq!(scalar::info_with_nzcv(&i, 16), None);
        let select = i.mnemonic == "fcsel";
        let passed = if select { mask == 2 } else { mask == 6 };
        assert_eq!(info.condition_passed, Some(passed));
        assert_eq!(info.registers.vector_written, u32::from(select));
        let e = info.effects;
        if select {
            assert_eq!(u32::from(e.reads), mask);
            assert_eq!((e.written, e.set, e.cleared), (0, 0, 0));
            assert_eq!(flags, u32::from(nzcv));
        } else if passed {
            assert_eq!((e.reads, e.written, e.set, e.cleared), (3, 15, 0, 0));
            assert_eq!(flags, 8);
        } else {
            assert_eq!(
                (e.reads, e.written, e.set, e.cleared),
                (0, 0, flags, 15 ^ flags)
            );
            assert_eq!(flags, 5);
        }
        #[cfg(feature = "asm")]
        {
            let built = scalar::assemble(p, 0, i.mnemonic, i.operands(), condition(&i)).unwrap();
            assert_eq!(scalar::info_with_nzcv(&built, nzcv), Some(info));
        }
    }
    assert_eq!(seen.len(), 144 * 16);
}
