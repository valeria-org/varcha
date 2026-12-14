//! A64 integer saturation and implicit FPSR.QC.
use varcha_arm::{
    simd::{self, FPSR_QC},
    *,
};
use varcha_core::{
    Operand::{Imm, Reg},
    State,
};

const FULL: varcha_core::Profile = A64.with_options(RDM);

#[test]
fn saturation_registers_and_upper_halves() {
    for (word, src, dst, lanes, input, output, indexed, acc, read, may) in [
        (0x4e22_0c20u32, 8, 8, 16, 0, 0, None, false, 6, true), // SQADD
        (0x7ee2_0c20, 64, 64, 1, 0, 0, None, false, 6, true),   // UQADD
        (0x2e21_2c20, 8, 8, 8, 0, 0, None, false, 2, false),    // UQSUB identical sources
        (0x6ea0_3800, 32, 32, 4, 0, 0, None, true, 1, false),   // USQADD identical
        (0x4ea0_3800, 32, 32, 4, 0, 0, None, true, 1, true),    // SUQADD identical
        (0x5f20_7420, 32, 32, 1, 0, 0, None, false, 2, false),  // SQSHL #0
        (0x7f10_6420, 16, 16, 1, 0, 0, None, false, 2, true),   // SQSHLU #0
        (0x6f10_9420, 32, 16, 4, 0, 4, None, false, 3, false),  // UQSHRN2 #16
        (0x4f10_9c20, 32, 16, 4, 0, 4, None, false, 3, true),   // SQRSHRN2 #16
        (0x4f72_3820, 16, 32, 4, 4, 0, Some(7), true, 7, true), // SQDMLAL2
        (0x4e62_d020, 16, 32, 4, 4, 0, None, false, 6, true),   // SQDMULL2
    ] {
        let bytes = word.to_le_bytes();
        let i = decode(A64, &bytes, 4, State::default(), true).unwrap().0;
        let s = simd::saturation(&i).unwrap();
        assert_eq!((s.source_bits, s.result_bits, s.lanes), (src, dst, lanes));
        assert_eq!((s.source_start, s.result_start), (input, output));
        assert_eq!((s.indexed_lane, s.accumulator), (indexed, acc));
        assert_eq!(s.registers.vector_read, read);
        assert_eq!(s.registers.vector_written, 1);
        assert_eq!(s.fpsr_may_set, if may { 1 << 27 } else { 0 });
        assert!(s.available);
        assert_eq!(s.options, 0);
        assert!(simd::scalar::status(&i).is_none());
        assert_eq!(i.effects.written, 0); // No NZCV output.
        let mut edited = i;
        edited.mnemonic = "sub";
        assert_eq!(simd::saturation(&edited), Some(s));
    }
}

#[test]
fn overlapping_selectors_and_profiles() {
    for word in [
        0x4e22_5420u32, // SRSHL
        0x0422_1020,    // SQADD Z0.B, Z1.B, Z2.B
        0x0e21_2820,    // XTN
        0x0f00_7420,    // modified immediate
        0x1e22_2820,    // FADD
        0x8b02_0020,    // ADD
    ] {
        let bytes = word.to_le_bytes();
        let i = decode(A64.with_options(SVE), &bytes, 4, State::default(), true)
            .unwrap()
            .0;
        assert!(simd::saturation(&i).is_none(), "{word:08x}");
        assert!(simd::Op::saturating(i.code).is_none());
    }
    for p in [
        FULL,
        A64,
        A64.with_options(NO_FP),
        A64.with_options(NO_ASIMD),
    ] {
        let reader = CompactDecoder::new(p).unwrap();
        let bytes = 0x6fa2_d820u32.to_le_bytes(); // SQRDMLAH V0.4S, V1.4S, V2.S[3]
        let (view, _) = reader.read(&bytes, 0, State::default(), true).unwrap();
        let mut i = view.expand();
        let s = simd::saturation(&i).unwrap();
        assert_eq!(s.available, p == FULL);
        assert_eq!(s.available, view.is_available());
        assert_eq!(
            (s.options, s.fpsr_may_set, s.indexed_lane),
            (RDM, FPSR_QC, Some(3))
        );
        assert!(s.accumulator);
        i.available = true;
        assert_eq!(simd::saturation(&i), Some(s));
        i.operands[3] = Imm(4);
        assert!(simd::saturation(&i).is_none());
        i.operands[1] = Reg(0);
        assert!(simd::saturation(&i).is_none());
    }
}

#[test]
#[cfg(feature = "asm")]
fn byte_free_status_and_checked_edits() {
    use varcha_core::Error;
    let op = simd::Op::saturating(0x4f40_3000).unwrap();
    let mut args = [
        simd::reg(FpView::V4S, 0).unwrap(),
        simd::reg(FpView::V8H, 1).unwrap(),
        simd::reg(FpView::V8H, 2).unwrap(),
        Imm(7),
    ];
    let i = simd::assemble(A64, 0, op, &args).unwrap();
    assert!(i.bytes.is_empty());
    assert_eq!(simd::saturation(&i).unwrap().indexed_lane, Some(7));
    assert_eq!(
        simd::assemble(A64.with_options(NO_ASIMD), 0, op, &args),
        Err(Error::Profile)
    );
    args[3] = Imm(8);
    assert!(simd::assemble(A64, 0, op, &args).is_err());
    assert!(simd::Op::saturating(0x4f72_3820).is_none());
}

fn oracle(mode: &str) -> String {
    let output = std::process::Command::new("python")
        .args(["-I", "-B", "tests/a64_inventory/saturation.py"])
        .arg(std::env::var_os("VARCHA_AARCHMRS").expect("VARCHA_AARCHMRS"))
        .arg(std::env::var_os("VARCHA_LLVM_ARM23").expect("VARCHA_LLVM_ARM23"))
        .arg(mode)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
#[ignore = "Requires AARCHMRS, LLVM 21/23 and Unicorn 2.1.4"]
fn llvm_arm23_a64_profiles_observed_cumulative_flags_simd() {
    let rows = oracle("execute");
    let mut raised = 0;
    for row in rows.lines() {
        let (word, flag) = row.split_once(' ').unwrap();
        let bytes = u32::from_str_radix(word, 16).unwrap().to_le_bytes();
        let actual = flag.parse::<u32>().unwrap();
        let i = decode(FULL, &bytes, 0, State::default(), true).unwrap().0;
        let info = simd::saturation(&i).unwrap();
        assert!(info.available);
        assert_eq!(info.fpsr_may_set, actual, "{word} {i:?}");
        raised += usize::from(actual != 0);
    }
    // Includes four shared-register byte operations, with SUQADD as a control.
    assert_eq!((rows.lines().count(), raised), (2437, 2394));
}

#[test]
#[cfg(feature = "format")]
#[ignore = "Requires AARCHMRS and LLVM 21/23"]
fn llvm_arm23_a64_profiles_saturation() {
    let rows = oracle("inventory");
    let mut counts = [0; 4];
    let mut ids = std::collections::BTreeSet::new();
    for row in rows.lines() {
        let (text, rest) = row.split_once(' ').unwrap();
        let word = u32::from_str_radix(text, 16).unwrap();
        let bytes = word.to_le_bytes();
        let state = State::default();
        if rest == "-" {
            counts[0] += 1;
            if let Ok((i, _)) = decode(FULL, &bytes, 4, state, true) {
                assert!(simd::saturation(&i).is_none(), "{row} {i:?}");
                assert!(simd::Op::saturating(i.code).is_none());
            }
            continue;
        }
        let mut fields = rest.splitn(12, ' ');
        let [
            src,
            dst,
            lanes,
            input,
            output,
            indexed,
            acc,
            read,
            written,
            rdm,
            qc,
        ]: [i64; 11] = std::array::from_fn(|_| fields.next().unwrap().parse().unwrap());
        let shown = fields.next().unwrap();
        counts[1] += 1;
        counts[2] += rdm;
        counts[3] += i64::from(qc != 0);
        for p in [
            FULL,
            A64,
            A64.with_options(NO_ASIMD),
            A64.with_options(NO_FP),
        ] {
            let enabled = p == FULL || p == A64 && rdm == 0;
            let (i, _) = decode(p, &bytes, 4, state, true).unwrap();
            let reader = CompactDecoder::new(p).unwrap();
            let view = reader.read(&bytes, 4, state, true).unwrap().0;
            assert_eq!(view.expand(), i);
            assert_eq!(view.is_available(), enabled);
            ids.insert(i.code);
            let actual = simd::saturation(&i).unwrap_or_else(|| panic!("{row} {i:?}"));
            assert_eq!(
                actual,
                simd::Saturation {
                    options: if rdm == 0 { 0 } else { RDM },
                    available: enabled,
                    fpsr_may_set: qc as u32,
                    registers: simd::Effects {
                        vector_read: read as u32,
                        vector_written: written as u32,
                        ..Default::default()
                    },
                    source_bits: src as u8,
                    result_bits: dst as u8,
                    lanes: lanes as u8,
                    source_start: input as u8,
                    result_start: output as u8,
                    indexed_lane: u8::try_from(indexed).ok(),
                    accumulator: acc != 0,
                },
                "{row}"
            );
            let mut rendered = String::new();
            format(&i, varcha_core::Syntax::Default, &mut rendered).unwrap();
            assert_eq!(rendered, shown, "{row}");
            #[cfg(feature = "asm")]
            {
                use varcha_core::Error;
                let op = simd::Op::saturating(i.code).unwrap();
                let built = simd::assemble(p, 4, op, i.operands());
                let mut out = [0xa5; 4];
                if enabled {
                    let j = built.unwrap();
                    assert_eq!(simd::saturation(&j), Some(actual));
                    assert_eq!(encode(&j, 4, &mut out), Ok(4));
                    assert_eq!(out, bytes);
                } else {
                    assert_eq!(built, Err(Error::Profile));
                    assert_eq!(encode(&i, 4, &mut out), Err(Error::Profile));
                    assert_eq!(out, [0xa5; 4]);
                }
            }
        }
    }
    assert_eq!(counts, [10454, 2997, 156, 2937]);
    assert_eq!(ids.len(), 330);
}
