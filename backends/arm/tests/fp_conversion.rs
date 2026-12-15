//! A64 fixed-width SIMD FP conversion, rounding and widening product status.
use varcha_arm::{
    simd::{
        self,
        FpRounding::*,
        scalar::{FpcrRead, fpsr::*},
    },
    *,
};
use varcha_core::{Operand::Imm, State};

const FULL: varcha_core::Profile = A64.with_options(FP16 | FRINTTS | BF16 | FHM);

#[test]
fn fp_status_and_lane_ranges() {
    for (word, mode, feature, src, dst, lanes, start, output, flags) in [
        (0x4e21_7820u32, Fpcr, 0, 16, 32, 4, 4, 0, IOC), // FCVTL2
        (0x4e61_7820, Fpcr, 0, 32, 64, 2, 2, 0, IOC | IDC),
        (0x4e21_6820, Fpcr, 0, 32, 16, 4, 0, 4, 157), // FCVTN2
        (0x7e61_6820, Odd, 0, 64, 32, 1, 0, 0, 157),  // FCVTXN
        (0x4ea1_6820, BFloat, BF16, 32, 16, 4, 0, 4, 157),
        (0x5e79_a820, NearestEven, FP16, 16, 16, 1, 0, 0, IOC | IXC),
        (0x5e79_d820, Fpcr, FP16, 16, 16, 1, 0, 0, IXC), // SCVTF
        (0x7e79_d820, Fpcr, FP16, 16, 16, 1, 0, 0, OFC | IXC), // UCVTF
        (0x5f12_e420, Fpcr, FP16, 16, 16, 1, 0, 0, IXC), // #14
        (0x5f11_e420, Fpcr, FP16, 16, 16, 1, 0, 0, UFC | IXC), // #15
        (0x2ea1_9820, Fpcr, 0, 32, 32, 2, 0, 0, IOC | IDC), // FRINTI
        (0x2e21_9820, Fpcr, 0, 32, 32, 2, 0, 0, IOC | IDC | IXC), // FRINTX
        (0x2e21_e820, Fpcr, FRINTTS, 32, 32, 2, 0, 0, IOC | IDC | IXC),
        (0x6fb2_c820, Fpcr, FHM, 16, 32, 4, 4, 0, 157), // FMLSL2 by element
    ] {
        let bytes = word.to_le_bytes();
        let mut i = decode(FULL, &bytes, 4, State::default(), true).unwrap().0;
        let s = simd::fp_conversion(&i).unwrap_or_else(|| panic!("{i:?}"));
        assert_eq!((s.source_bits, s.result_bits, s.lanes), (src, dst, lanes));
        assert_eq!((s.source_start, s.result_start), (start, output));
        assert_eq!(s.rounding, mode);
        assert!(s.status.available);
        assert_eq!(s.status.options, feature);
        assert_eq!(s.status.fpcr_read, FpcrRead::Always);
        assert_eq!(s.status.fpsr_may_set, flags);
        assert_eq!(s.status.merge_operand, (lanes == 1).then_some(0));
        assert_eq!(
            s.registers.vector_read,
            if feature == FHM {
                7
            } else if output > 0 {
                3
            } else {
                2
            }
        );
        assert_eq!(s.registers.vector_written, 1);
        assert_eq!(s.accumulator, feature == FHM);
        assert_eq!(s.indexed_lane, (feature == FHM).then_some(7));
        assert_eq!(s.integer_limit, if feature == FRINTTS { 32 } else { 0 });
        assert_eq!(i.effects.written, 0);
        assert!(simd::scalar::status(&i).is_none());
        assert!(simd::saturation(&i).is_none());
        i.mnemonic = "sub";
        assert_eq!(simd::fp_conversion(&i), Some(s));
    }
}

#[test]
fn controls_and_disabled_profiles() {
    for word in [
        0x0f00_e420u32, // MOVI
        0x0f00_fc20,    // FMOV
        0x1e22_2820,    // scalar FP FADD
        0x4e22_d420,    // vector FADD
        0x4e22_0c20,    // SQADD
        0x0422_1020,    // SVE SQADD
    ] {
        let bytes = word.to_le_bytes();
        let i = decode(A64.with_options(SVE), &bytes, 0, State::default(), true)
            .unwrap()
            .0;
        assert!(simd::fp_conversion(&i).is_none(), "{i:?}");
        assert!(simd::Op::fp_conversion(i.code).is_none(), "{i:?}");
    }
    for p in [
        FULL,
        A64,
        A64.with_options(NO_ASIMD),
        A64.with_options(NO_FP),
    ] {
        let reader = CompactDecoder::new(p).unwrap();
        let bytes = 0x6fb2_c820u32.to_le_bytes();
        let mut i = reader
            .read(&bytes, 0, State::default(), true)
            .unwrap()
            .0
            .expand();
        let s = simd::fp_conversion(&i).unwrap();
        assert_eq!(s.status.available, p == FULL);
        i.available = true;
        assert_eq!(simd::fp_conversion(&i), Some(s));
        i.operands[3] = Imm(8);
        assert!(simd::fp_conversion(&i).is_none());
    }
}

#[test]
#[cfg(feature = "asm")]
fn byte_free_scale_edits() {
    use varcha_core::Error;
    let op = simd::Op::fp_conversion(0x5f10_e400).unwrap();
    let mut args = [
        simd::reg(FpView::H, 0).unwrap(),
        simd::reg(FpView::H, 1).unwrap(),
        Imm(16),
    ];
    for n in 1..=16 {
        args[2] = Imm(n);
        let i = simd::assemble(FULL, 0, op, &args).unwrap();
        assert!(i.bytes.is_empty());
        let s = simd::fp_conversion(&i).unwrap();
        assert_eq!(s.scale, n as u8);
        assert_eq!(s.status.fpsr_may_set, if n > 14 { UFC | IXC } else { IXC });
        assert_eq!(simd::assemble(A64, 0, op, &args), Err(Error::Profile));
    }
    args[2] = Imm(17);
    assert!(simd::assemble(FULL, 0, op, &args).is_err());
    assert!(simd::Op::fp_conversion(0x5f11_e420).is_none());
}

fn oracle(mode: &str) -> String {
    let mut cmd = std::process::Command::new("python");
    cmd.args(["-I", "-B"]);
    if mode == "qemu" {
        cmd.arg("tests/a64_inventory/qemu_conversion.py");
    } else {
        cmd.arg("tests/a64_inventory/fp_conversion.py")
            .arg(std::env::var_os("VARCHA_AARCHMRS").expect("VARCHA_AARCHMRS"))
            .arg(std::env::var_os("VARCHA_LLVM_ARM23").expect("VARCHA_LLVM_ARM23"))
            .arg(mode);
    }
    let output = cmd.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
#[ignore = "Requires AARCHMRS, LLVM 21/23 and Unicorn 2.1.4"]
fn llvm_arm23_a64_profiles_observed_cumulative_flags_conversion() {
    let rows = oracle("execute");
    let mut products = 0;
    for row in rows.lines() {
        let (word, flag) = row.split_once(' ').unwrap();
        let bytes = u32::from_str_radix(word, 16).unwrap().to_le_bytes();
        let actual = flag.parse::<u8>().unwrap();
        let i = decode(FULL, &bytes, 0, State::default(), true).unwrap().0;
        let info = simd::fp_conversion(&i).unwrap_or_else(|| panic!("{i:?}"));
        assert!(info.status.available);
        let mut expected = info.status.fpsr_may_set;
        if info.accumulator {
            // The TCG check separately exercises effective AH+FZ.
            expected &= !UFC;
            products += 1;
        }
        assert_eq!(expected, actual, "{word} {i:?}");
    }
    assert_eq!((rows.lines().count(), products), (1314, 72));
}

#[test]
#[ignore = "Requires llvm-mc, ld.lld and qemu-system-aarch64"]
fn qemu_simd_conversion() {
    let rows = oracle("qemu");
    let mut counts = [0; 4];
    let mut bfloat = [0; 2];
    for row in rows.lines() {
        let (word, data) = row.split_once(' ').unwrap();
        let bytes = u32::from_str_radix(word, 16).unwrap().to_le_bytes();
        let i = decode(FULL, &bytes, 0, State::default(), true).unwrap().0;
        let info = simd::fp_conversion(&i).unwrap();
        let mut fields = data.split_whitespace();
        let [new, control, merged, start]: [i32; 4] =
            std::array::from_fn(|_| fields.next().unwrap().parse().unwrap());
        assert_eq!(new as u8 & !info.status.fpsr_may_set, 0, "{row}");
        assert_eq!(
            merged != 0,
            control & 4 != 0 && info.status.merge_operand == Some(0)
        );
        counts[0] += 1;
        counts[1] += merged;
        if info.rounding == BFloat {
            bfloat[usize::from(info.result_start != 0)] |= new as u8;
        }
        if info.accumulator && new as u8 & UFC != 0 {
            counts[2] += 1;
        }
        if start >= 0 {
            assert_eq!(info.source_start, start as u8);
            counts[3] += 1;
        }
    }
    assert_eq!(bfloat, [157; 2]);
    assert_eq!(counts, [174, 10, 16, 16]);
}

#[test]
#[cfg(feature = "format")]
#[ignore = "Requires AARCHMRS and LLVM 21/23"]
fn llvm_arm23_a64_profiles_fp_conversion() {
    let rows = oracle("inventory");
    let mut controls = 0;
    let mut ids = std::collections::BTreeSet::new();
    for row in rows.lines() {
        let (text, rest) = row.split_once(' ').unwrap();
        let bytes = u32::from_str_radix(text, 16).unwrap().to_le_bytes();
        let state = State::default();
        if rest == "-" {
            controls += 1;
            if let Ok((i, _)) = decode(FULL, &bytes, 4, state, true) {
                assert!(simd::fp_conversion(&i).is_none(), "{row} {i:?}");
                assert!(simd::Op::fp_conversion(i.code).is_none(), "{row} {i:?}");
            }
            continue;
        }
        let mut fields = rest.splitn(16, ' ');
        let feature = match fields.next().unwrap() {
            "base" => 0,
            "fp16" => FP16,
            "frintts" => FRINTTS,
            "bf16" => BF16,
            "fhm" => FHM,
            _ => panic!("{row}"),
        };
        let rounding = match fields.next().unwrap() {
            "control" => Fpcr,
            "even" => NearestEven,
            "away" => NearestAway,
            "positive" => PositiveInfinity,
            "negative" => NegativeInfinity,
            "zero" => Zero,
            "odd" => Odd,
            "bfloat" => BFloat,
            _ => panic!("{row}"),
        };
        let [
            flags,
            src,
            dst,
            lanes,
            input,
            output,
            indexed,
            acc,
            read,
            written,
            scale,
            limit,
            merge,
        ]: [i64; 13] = std::array::from_fn(|_| fields.next().unwrap().parse().unwrap());
        let shown = fields.next().unwrap();
        for p in [
            FULL,
            A64,
            A64.with_options(NO_FP),
            A64.with_options(NO_ASIMD),
        ] {
            let enabled = p == FULL || p == A64 && feature == 0;
            let (i, _) = decode(p, &bytes, 4, state, true).unwrap();
            let reader = CompactDecoder::new(p).unwrap();
            let view = reader.read(&bytes, 4, state, true).unwrap().0;
            assert_eq!(view.expand(), i);
            assert_eq!(view.is_available(), enabled, "{row}");
            ids.insert(i.code);
            let actual = simd::fp_conversion(&i).unwrap_or_else(|| panic!("{row} {i:?}"));
            assert_eq!(
                actual,
                simd::FpConversion {
                    status: simd::scalar::Status {
                        options: feature,
                        available: enabled,
                        fpcr_read: FpcrRead::Always,
                        fpsr_may_set: flags as u8,
                        merge_operand: (merge != 0).then_some(0)
                    },
                    registers: simd::Effects {
                        vector_read: read as u32,
                        vector_written: written as u32,
                        ..Default::default()
                    },
                    rounding,
                    source_bits: src as u8,
                    result_bits: dst as u8,
                    lanes: lanes as u8,
                    source_start: input as u8,
                    result_start: output as u8,
                    indexed_lane: u8::try_from(indexed).ok(),
                    accumulator: acc != 0,
                    scale: scale as u8,
                    integer_limit: limit as u8,
                },
                "{row}"
            );
            let mut rendered = String::new();
            format(&i, varcha_core::Syntax::Default, &mut rendered).unwrap();
            assert_eq!(rendered, shown, "{row}");
            #[cfg(feature = "asm")]
            {
                use varcha_core::Error;
                let op = simd::Op::fp_conversion(i.code).unwrap_or_else(|| panic!("{row} {i:?}"));
                let built = simd::assemble(p, 4, op, i.operands());
                let mut out = [0xa5; 4];
                if enabled {
                    let j = built.unwrap();
                    assert_eq!(simd::fp_conversion(&j), Some(actual));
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
    assert_eq!(
        (controls, rows.lines().count(), ids.len()),
        (8596, 10799, 204)
    );
}
