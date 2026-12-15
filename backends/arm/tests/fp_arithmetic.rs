//! A64 fixed-width SIMD FP arithmetic dependencies.
use varcha_arm::{
    simd::{
        self,
        FpLayout::*,
        scalar::{FpcrRead, fpsr::*},
    },
    *,
};
use varcha_core::{Operand::Imm, State};

const FULL: varcha_core::Profile = A64.with_options(FP16);

#[test]
fn status_and_operands() {
    for (word, bits, src, dst, layout, reads, merge, flags) in [
        (0x5e42_2420u32, 16, 1, 1, Elementwise, 6, Some(2), IOC), // FCMEQ
        (0x5ef8_d820, 16, 1, 1, Elementwise, 2, None, IOC),       // FCMEQ #0
        (0x5e22_dc20, 32, 1, 1, Elementwise, 6, Some(1), 157),    // FMULX
        (0x5f32_1820, 16, 1, 1, Elementwise, 7, Some(0), 29),     // FMLA H indexed
        (0x5ee1_d820, 64, 1, 1, Elementwise, 2, Some(0), 159),    // FRECPE
        (0x5e62_fc20, 64, 1, 1, Elementwise, 6, Some(1), 149),    // FRECPS
        (0x6e22_fc20, 32, 4, 4, Elementwise, 6, None, 159),       // FDIV
        (0x4ea0_f820, 32, 4, 4, Elementwise, 2, None, 0),         // FABS
        (0x7e70_c820, 64, 2, 1, Pairwise, 2, None, 153),          // FMAXNMP
        (0x6e22_d420, 32, 4, 4, Pairwise, 6, None, 157),          // FADDP
        (0x4e30_f820, 16, 8, 1, Across, 2, None, IOC),            // FMAXV
    ] {
        let bytes = word.to_le_bytes();
        let mut i = decode(FULL, &bytes, 4, State::default(), true).unwrap().0;
        let s = simd::fp_arithmetic(&i).unwrap_or_else(|| panic!("{i:?}"));
        assert_eq!(
            (s.element_bits, s.source_lanes, s.result_lanes),
            (bits, src, dst)
        );
        assert_eq!(s.layout, layout);
        assert!(s.status.available);
        assert_eq!(s.status.options, if bits == 16 { FP16 } else { 0 });
        assert_eq!(s.status.fpcr_read, FpcrRead::Always);
        assert_eq!(s.status.fpsr_may_set, flags);
        assert_eq!(s.status.merge_operand, merge);
        assert_eq!(s.registers.vector_read, reads);
        assert_eq!(s.registers.vector_written, 1);
        assert_eq!(s.accumulator, reads == 7);
        assert_eq!(s.compare_zero, word == 0x5ef8_d820);
        assert_eq!(s.indexed_lane, (reads == 7).then_some(7));
        assert_eq!(i.effects.written, 0);
        assert!(simd::scalar::status(&i).is_none());
        assert!(simd::fp_conversion(&i).is_none());
        assert!(simd::saturation(&i).is_none());
        i.mnemonic = "sub";
        assert_eq!(simd::fp_arithmetic(&i), Some(s));
    }
}

#[test]
fn separate_families_and_disabled_profiles() {
    for word in [
        0x0f00_fc20u32, // FMOV
        0x1e22_2820,    // scalar FP FADD
        0x4e21_7820,    // FCVTL2
        0x6fb2_c820,    // FMLSL2 by element
        0x4e22_0c20,    // SQADD
        0x0422_1020,    // SVE SQADD
    ] {
        let bytes = word.to_le_bytes();
        let i = decode(A64.with_options(SVE), &bytes, 0, State::default(), true)
            .unwrap()
            .0;
        assert!(simd::fp_arithmetic(&i).is_none(), "{i:?}");
    }
    for p in [
        FULL,
        A64,
        A64.with_options(NO_ASIMD),
        A64.with_options(NO_FP),
    ] {
        let reader = CompactDecoder::new(p).unwrap();
        let bytes = 0x5f32_1820u32.to_le_bytes();
        let mut i = reader
            .read(&bytes, 0, State::default(), true)
            .unwrap()
            .0
            .expand();
        let s = simd::fp_arithmetic(&i).unwrap();
        assert_eq!(s.status.available, p == FULL);
        i.available = true;
        assert_eq!(simd::fp_arithmetic(&i), Some(s));
        let mut malformed = i;
        malformed.operands[1] = simd::reg(FpView::D, 1).unwrap();
        assert!(simd::fp_arithmetic(&malformed).is_none());
        malformed = i;
        malformed.operands[2] = simd::reg(FpView::V4S, 2).unwrap();
        malformed.operands[3] = Imm(0);
        assert!(simd::fp_arithmetic(&malformed).is_none());
        i.operands[3] = Imm(8);
        assert!(simd::fp_arithmetic(&i).is_none());
    }
}

fn oracle(mode: &str) -> String {
    let mut cmd = std::process::Command::new("python");
    cmd.args(["-I", "-B"]);
    if mode == "qemu" {
        cmd.arg("tests/a64_inventory/qemu_arithmetic.py");
    } else {
        cmd.arg("tests/a64_inventory/fp_arithmetic.py")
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
fn llvm_arm23_a64_profiles_observed_cumulative_flags_arithmetic() {
    let rows = oracle("execute");
    let mut extended = 0;
    for row in rows.lines() {
        let (word, data) = row.split_once(' ').unwrap();
        let (flag, reads) = data.split_once(' ').unwrap();
        let bytes = u32::from_str_radix(word, 16).unwrap().to_le_bytes();
        let actual = flag.parse::<u8>().unwrap();
        let i = decode(FULL, &bytes, 0, State::default(), true).unwrap().0;
        let info = simd::fp_arithmetic(&i).unwrap_or_else(|| panic!("{i:?}"));
        assert!(info.status.available);
        assert_eq!(info.registers.vector_read, reads.parse::<u32>().unwrap());
        let mut expected = info.status.fpsr_may_set;
        if i.mnemonic.contains("nm") && info.element_bits != 16 {
            // The TCG check separately exercises effective AH+FZ.
            expected &= !(UFC | IXC);
            extended += 1;
        }
        assert_eq!(expected, actual, "{word} {i:?}");
    }
    assert_eq!((rows.lines().count(), extended), (472, 18));
}

#[test]
#[ignore = "Requires llvm-mc, ld.lld and qemu-system-aarch64"]
fn qemu_simd_arithmetic() {
    let rows = oracle("qemu");
    let mut counts = [0; 4];
    let mut flushed = 0;
    for row in rows.lines() {
        let (word, data) = row.split_once(' ').unwrap();
        let bytes = u32::from_str_radix(word, 16).unwrap().to_le_bytes();
        let i = decode(FULL, &bytes, 0, State::default(), true).unwrap().0;
        let info = simd::fp_arithmetic(&i).unwrap();
        let mut fields = data.split_whitespace();
        let [new, control, source]: [i32; 3] =
            std::array::from_fn(|_| fields.next().unwrap().parse().unwrap());
        assert_eq!(new as u8 & !info.status.fpsr_may_set, 0, "{row}");
        assert_eq!(
            u8::try_from(source).ok(),
            info.status.merge_operand,
            "{row}"
        );
        counts[(source + 1) as usize] += 1;
        if new as u8 & UFC != 0 {
            assert_ne!(control & 2, 0);
            assert_ne!(control & (1 << 24), 0);
            assert_eq!(new as u8, IDC | UFC | IXC);
            flushed += 1;
        }
    }
    assert_eq!(counts, [242, 60, 72, 60]);
    assert_eq!(flushed, 18);
}

#[test]
#[cfg(feature = "format")]
#[ignore = "Requires AARCHMRS and LLVM 21/23"]
fn llvm_arm23_a64_profiles_fp_arithmetic() {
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
                assert!(simd::fp_arithmetic(&i).is_none(), "{row} {i:?}");
            }
            continue;
        }
        let mut fields = rest.splitn(12, ' ');
        let layout = match fields.next().unwrap() {
            "element" => Elementwise,
            "pairwise" => Pairwise,
            "across" => Across,
            _ => panic!("{row}"),
        };
        let [
            bits,
            source,
            result,
            indexed,
            acc,
            zero,
            read,
            written,
            merge,
            flags,
        ]: [i64; 10] = std::array::from_fn(|_| fields.next().unwrap().parse().unwrap());
        let feature = if bits == 16 { FP16 } else { 0 };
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
            let actual = simd::fp_arithmetic(&i).unwrap_or_else(|| panic!("{row} {i:?}"));
            assert_eq!(
                actual,
                simd::FpArithmetic {
                    status: simd::scalar::Status {
                        options: feature,
                        available: enabled,
                        fpcr_read: FpcrRead::Always,
                        fpsr_may_set: flags as u8,
                        merge_operand: u8::try_from(merge).ok()
                    },
                    registers: simd::Effects {
                        vector_read: read as u32,
                        vector_written: written as u32,
                        ..Default::default()
                    },
                    layout,
                    element_bits: bits as u8,
                    source_lanes: source as u8,
                    result_lanes: result as u8,
                    indexed_lane: u8::try_from(indexed).ok(),
                    accumulator: acc != 0,
                    compare_zero: zero != 0,
                },
                "{row}"
            );
            let mut rendered = String::new();
            format(&i, varcha_core::Syntax::Default, &mut rendered).unwrap();
            assert_eq!(rendered, shown, "{row}");
            #[cfg(feature = "asm")]
            {
                use varcha_core::Error;
                let op = simd::Op::from_code(i.code);
                let built = simd::assemble(p, 4, op, i.operands());
                let mut out = [0xa5; 4];
                if enabled {
                    let j = built.unwrap();
                    assert_eq!(simd::fp_arithmetic(&j), Some(actual));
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
        (7653, 9529, 280)
    );
}
