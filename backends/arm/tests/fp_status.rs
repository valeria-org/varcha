//! Scalar FPCR use, cumulative status and source of upper V bits.
use varcha_arm::{
    simd::scalar::{FpcrRead, Status, fpsr::*, status, status_with_nzcv},
    *,
};
use varcha_core::State;

#[test]
fn status_by_form_and_profile() {
    let inputs = IOC | IDC;
    let arithmetic = inputs | IXC | UFC | OFC;
    let binary = Some(1);
    let dst = Some(0);
    for (word, feature, read, flags, merge) in [
        (0x1eef1003u32, FP16, false, 0, None),     // FMOV H3,#1.5
        (0x9eaf00c4, 0, false, 0, None),           // FMOV V4.D[1],X6
        (0x1e270ca3, 0, false, 0, None),           // FCSEL
        (0x1e20c020, 0, true, 0, dst),             // FABS
        (0x1e614020, 0, true, 0, dst),             // FNEG
        (0x1e61c020, 0, true, inputs | IXC, dst),  // FSQRT
        (0x1e242020, 0, true, inputs, None),       // FCMP
        (0x1ee02038, FP16, true, IOC, None),       // FCMPE H1,#0.0
        (0x1e222820, 0, true, arithmetic, binary), // FADD
        (0x1ee21820, FP16, true, arithmetic & !IDC | DZC, binary), // FDIV H
        (0x1e224820, 0, true, inputs, binary),     // FMAX
        (0x1e226820, 0, true, inputs | UFC | IXC, binary), // FMAXNM
        (0x1f420c20, 0, true, arithmetic, Some(3)), // FMADD
        (0x1e634041, BF16, true, arithmetic, dst), // BFCVT
        (0x1e7e0041, JSCVT, true, inputs | IXC, None), // FJCVTZS
        (0x1e284041, FRINTTS, true, inputs | IXC, dst), // FRINT32Z
        (0x1e67c020, 0, true, inputs, dst),        // FRINTI
        (0x1e674020, 0, true, inputs | IXC, dst),  // FRINTX
        (0x1eea005f, FPRCVT, true, IOC | IXC, dst), // FCVTNS S31,H2
        (0x1ee24041, 0, true, IOC, dst),           // FCVT S1,H2
        (0x1e22c041, 0, true, inputs, dst),        // FCVT D1,S2
        (0x1e624041, 0, true, arithmetic, dst),    // FCVT S1,D2
        (0x1e620020, 0, true, 0, dst),             // SCVTF D0,W1
        (0x9e620020, 0, true, IXC, dst),           // SCVTF D0,X1
        (0x1e380020, 0, true, inputs | IXC, None), // FCVTZS W0,S1
    ] {
        let bytes = word.to_le_bytes();
        for p in [A64.with_options(feature), A64, A64.with_options(NO_FP)] {
            let i = decode(p, &bytes, 0, State::default(), true).unwrap().0;
            let expected = Status {
                options: feature,
                available: p.options == feature,
                fpcr_read: if read {
                    FpcrRead::Always
                } else {
                    FpcrRead::Never
                },
                fpsr_may_set: flags,
                merge_operand: merge,
            };
            assert_eq!(i.available, expected.available, "{i:?}");
            assert_eq!(status(&i), Some(expected), "{i:?}");
            assert_eq!(status_with_nzcv(&i, 15), Some(expected));
            assert_eq!(status_with_nzcv(&i, 16), None);
        }
    }
    let nop = decode(A64, &[31, 32, 3, 213], 0, State::default(), true)
        .unwrap()
        .0;
    assert_eq!(status(&nop), None);
}

#[test]
fn conditional_compare_only_executes_on_pass() {
    for noisy in [0u32, 16] {
        for cc in 0..16 {
            let bytes = (0x1e62042a | noisy | cc << 12).to_le_bytes();
            let i = decode(A64, &bytes, 0, State::default(), true).unwrap().0;
            let s = status(&i).unwrap();
            assert_eq!(s.fpsr_may_set, IOC | IDC);
            assert_eq!(s.merge_operand, None);
            assert_eq!(
                s.fpcr_read,
                if cc >= 14 {
                    FpcrRead::Always
                } else {
                    FpcrRead::Conditional
                }
            );
            for flags in 0..16 {
                let yes = scalar64::condition_holds(cc as u8, flags).unwrap();
                let resolved = status_with_nzcv(&i, flags).unwrap();
                assert_eq!(
                    resolved.fpcr_read,
                    if yes {
                        FpcrRead::Always
                    } else {
                        FpcrRead::Never
                    }
                );
                assert_eq!(resolved.fpsr_may_set, if yes { IOC | IDC } else { 0 });
            }
        }
    }
}

#[test]
fn fixed_conversion_limits() {
    for (base, n, mask) in [
        (0x1ec20020u32, 14, OFC | IXC), // SCVTF H0,W1,#14
        (0x1ec20020, 15, OFC | UFC | IXC),
        (0x1ec20020, 16, UFC | IXC),
        (0x1ec30020, 16, OFC | UFC | IXC), // unsigned has an extra value bit
        (0x1ec30020, 17, UFC | IXC),
        (0x1ed80020, 23, IOC | IXC), // FCVTZS W0,H1,#23
        (0x1ed80020, 24, IOC),
        (0x9ed90020, 64, IOC), // FCVTZU X0,H1,#64
    ] {
        let bytes = (base | (64u32 - n) << 10).to_le_bytes();
        let p = A64.with_options(FP16);
        let i = decode(p, &bytes, 0, State::default(), true).unwrap().0;
        assert_eq!(status(&i).unwrap().fpsr_may_set, mask, "{i:?}");
    }
}

#[test]
#[ignore = "uses llvm-mc and Python with Unicorn"]
fn observed_cumulative_flags() {
    let output = std::process::Command::new("python")
        .args(["-I", "-B", "tests/scalar64/fpstatus.py"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result = String::from_utf8(output.stdout).unwrap();
    let mut seen = std::collections::BTreeSet::new();
    let mut observed = 0;
    for row in result.lines() {
        let mut fields = row.split_whitespace();
        let bytes = u32::from_str_radix(fields.next().unwrap(), 16)
            .unwrap()
            .to_be_bytes();
        let nzcv = fields.next().unwrap().parse::<u8>().unwrap();
        let raised = fields.next().unwrap().parse::<u8>().unwrap();
        seen.insert(bytes);
        let p = A64.with_options(FP16);
        let i = decode(p, &bytes, 0, State::default(), true).unwrap().0;
        let s = status_with_nzcv(&i, nzcv).unwrap();
        assert!(s.available);
        assert_eq!(raised & !s.fpsr_may_set, 0, "{row} {i:?}");
        observed |= raised;
    }
    assert_eq!(seen.len(), 363);
    assert_eq!(result.lines().count(), 6204);
    assert_eq!(observed, IOC | DZC | OFC | UFC | IXC | IDC);
}
