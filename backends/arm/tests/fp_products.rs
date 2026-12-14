//! BF16 and complex arithmetic with independent per-result operand observations.
use varcha_arm::{
    simd::{self, Bf16Op::*, FpLaneInputs as L, scalar::FpcrRead},
    *,
};
use varcha_core::{Operand::Imm, State};

const FULL: varcha_core::Profile = A64.with_options(FP16 | FCMA | BF16);

#[test]
fn bf16_products_and_status() {
    for (word, op, lane, result, inputs) in [
        (
            0x0f62_f020u32,
            Dot,
            Some(1),
            2,
            [(3, 12), (12, 12), (0, 0), (0, 0)],
        ),
        (
            0x6e42_ec20,
            Matrix,
            None,
            4,
            [(15, 15), (15, 240), (240, 15), (240, 240)],
        ),
        (
            0x2ec2_fc20,
            Bottom,
            None,
            4,
            [(1, 1), (4, 4), (16, 16), (64, 64)],
        ),
        (
            0x4fd2_f020,
            Top,
            Some(1),
            4,
            [(2, 2), (8, 2), (32, 2), (128, 2)],
        ),
    ] {
        let bytes = word.to_le_bytes();
        let mut i = decode(FULL, &bytes, 0, State::default(), true).unwrap().0;
        let s = simd::fp_bf16(&i).unwrap();
        assert_eq!(
            (s.operation, s.indexed_lane, s.result_lanes),
            (op, lane, result)
        );
        assert_eq!(s.registers.vector_read, 7);
        assert!(s.status.available);
        assert_eq!(s.status.options, BF16);
        assert_eq!(s.status.fpcr_read, FpcrRead::Always);
        assert_eq!(
            s.status.fpsr_may_set,
            if matches!(op, Dot | Matrix) { 0 } else { 157 }
        );
        for (k, (vn, vm)) in inputs.into_iter().enumerate() {
            assert_eq!(
                s.inputs[k],
                L {
                    vn,
                    vm,
                    vd: if vn == 0 { 0 } else { 1 << k }
                }
            );
        }
        assert!(simd::fp_complex(&i).is_none());
        assert!(simd::fp_arithmetic(&i).is_none());
        assert!(simd::fp_conversion(&i).is_none());
        i.mnemonic = "add";
        assert_eq!(simd::fp_bf16(&i), Some(s));
        i.operands[3] = Imm(8);
        assert!(simd::fp_bf16(&i).is_none());
    }
}

#[test]
fn rotation_and_half_profile_gates() {
    let bytes = 0x6f82_7820u32.to_le_bytes(); // FCMLA V0.4S, V1.4S, V2.S[1], #270
    let mut i = decode(FULL, &bytes, 0, State::default(), true).unwrap().0;
    let s = simd::fp_complex(&i).unwrap();
    assert_eq!(s.status.options, FCMA);
    assert_eq!(s.status.fpsr_may_set, 157);
    assert_eq!(
        (s.indexed_lane, s.rotation, s.element_bits),
        (Some(1), 270, 32)
    );
    assert_eq!(
        s.inputs[0],
        L {
            vd: 1,
            vn: 2,
            vm: 8
        }
    );
    assert_eq!(
        s.inputs[1],
        L {
            vd: 2,
            vn: 2,
            vm: 4
        }
    );
    assert_eq!(
        s.inputs[2],
        L {
            vd: 4,
            vn: 8,
            vm: 8
        }
    );
    assert_eq!(
        s.inputs[3],
        L {
            vd: 8,
            vn: 8,
            vm: 4
        }
    );
    i.operands[4] = Imm(45);
    assert!(simd::fp_complex(&i).is_none());
    i.operands[4] = Imm(0);
    i.operands[3] = Imm(2);
    assert!(simd::fp_complex(&i).is_none());
    let bytes = 0x2e42_e420u32.to_le_bytes(); // FCADD V0.4H, V1.4H, V2.4H, #90
    for p in [
        FULL,
        A64,
        A64.with_options(FCMA),
        A64.with_options(FP16),
        A64.with_options(NO_ASIMD),
    ] {
        let mut i = decode(p, &bytes, 0, State::default(), true).unwrap().0;
        let s = simd::fp_complex(&i).unwrap();
        assert_eq!(s.status.available, p == FULL);
        assert_eq!(s.status.options, FCMA | FP16);
        assert_eq!(s.status.fpsr_may_set, 29);
        assert_eq!(
            s.inputs[2],
            L {
                vd: 0,
                vn: 4,
                vm: 8
            }
        );
        assert_eq!(s.registers.vector_read, 6);
        assert!(!s.accumulator);
        i.available = true;
        assert_eq!(simd::fp_complex(&i), Some(s));
        i.operands[3] = Imm(0);
        assert!(simd::fp_complex(&i).is_none());
    }
}

fn oracle(mode: &str) -> String {
    let mut cmd = std::process::Command::new("python");
    cmd.args(["-I", "-B", "tests/a64_inventory/fp_products.py"]);
    if mode != "qemu" {
        cmd.arg(std::env::var_os("VARCHA_AARCHMRS").expect("VARCHA_AARCHMRS"))
            .arg(std::env::var_os("VARCHA_LLVM_ARM23").expect("VARCHA_LLVM_ARM23"));
    }
    let output = cmd.arg(mode).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn observed(mode: &str, expected: usize) {
    let rows = oracle(mode);
    for row in rows.lines() {
        let mut fields = row.split_whitespace();
        let bytes = u32::from_str_radix(fields.next().unwrap(), 16)
            .unwrap()
            .to_le_bytes();
        let flags = fields.next().unwrap().parse::<u8>().unwrap();
        let i = decode(FULL, &bytes, 0, State::default(), true).unwrap().0;
        let lanes = fields
            .map(|s| {
                let [vd, vn, vm, _] = s.parse::<u32>().unwrap().to_le_bytes();
                L { vd, vn, vm }
            })
            .collect::<Vec<_>>();
        let (status, count, inputs) = if mode == "qemu" {
            let item = simd::fp_bf16(&i).unwrap();
            (item.status, item.result_lanes, item.inputs.to_vec())
        } else {
            let item = simd::fp_complex(&i).unwrap();
            (item.status, item.result_lanes, item.inputs.to_vec())
        };
        assert!(status.available);
        assert_eq!(status.fpsr_may_set, flags, "{row}");
        let (active, unused) = inputs.split_at(count.into());
        assert_eq!(active, lanes, "{row}");
        assert!(unused.iter().all(|l| *l == L::default()));
    }
    assert_eq!(rows.lines().count(), expected);
}

#[test]
#[ignore = "Requires AARCHMRS, LLVM 21/23 and Unicorn 2.1.4"]
fn llvm_arm23_a64_profiles_observed_cumulative_flags_complex() {
    observed("execute", 94);
}

#[test]
#[ignore = "Requires llvm-mc, ld.lld and qemu-system-aarch64"]
fn qemu_simd_bf16() {
    observed("qemu", 29);
}

#[test]
#[cfg(feature = "format")]
#[ignore = "Requires AARCHMRS and LLVM 21/23"]
fn llvm_arm23_a64_profiles_bf16_complex() {
    let rows = oracle("inventory");
    let mut counts = [0; 3];
    let mut ids = std::collections::BTreeSet::new();
    for row in rows.lines() {
        let (text, rest) = row.split_once(' ').unwrap();
        let bytes = u32::from_str_radix(text, 16).unwrap().to_le_bytes();
        let state = State::default();
        if rest == "-" {
            counts[0] += 1;
            if let Ok((i, _)) = decode(FULL, &bytes, 4, state, true) {
                assert!(simd::fp_bf16(&i).is_none(), "{row} {i:?}");
                assert!(simd::fp_complex(&i).is_none(), "{row} {i:?}");
            }
            continue;
        }
        let mut fields = rest.splitn(10, ' ');
        let name = fields.next().unwrap();
        let [src, dst, lanes, index, angle, read, written, flags]: [i64; 8] =
            std::array::from_fn(|_| fields.next().unwrap().parse().unwrap());
        let shown = fields.next().unwrap();
        let bf = angle < 0;
        counts[1 + usize::from(bf)] += 1;
        let feature = if bf {
            BF16
        } else if src == 16 {
            FCMA | FP16
        } else {
            FCMA
        };
        for p in [
            FULL,
            A64,
            A64.with_options(NO_FP),
            A64.with_options(NO_ASIMD),
            A64.with_options(FCMA),
            A64.with_options(BF16),
            A64.with_options(FP16),
        ] {
            let enabled = p.options & feature == feature;
            let (i, _) = decode(p, &bytes, 4, state, true).unwrap();
            let reader = CompactDecoder::new(p).unwrap();
            let view = reader.read(&bytes, 4, state, true).unwrap().0;
            assert_eq!(view.expand(), i);
            assert_eq!(view.is_available(), enabled, "{row}");
            ids.insert(i.code);
            let mut rendered = String::new();
            format(&i, varcha_core::Syntax::Default, &mut rendered).unwrap();
            assert_eq!(rendered, shown, "{row}");
            assert!(simd::fp_arithmetic(&i).is_none());
            assert!(simd::fp_conversion(&i).is_none());
            assert!(simd::scalar::status(&i).is_none());
            assert!(simd::saturation(&i).is_none());
            let (status, regs, count, lane) = if bf {
                assert!(simd::fp_complex(&i).is_none());
                let b = simd::fp_bf16(&i).unwrap_or_else(|| panic!("{row} {i:?}"));
                assert_eq!((src, dst), (16, 32));
                assert_eq!(
                    b.operation,
                    match name {
                        "bfdot" => Dot,
                        "bfmmla" => Matrix,
                        "bfmlalb" => Bottom,
                        "bfmlalt" => Top,
                        _ => panic!("{row}"),
                    }
                );
                (b.status, b.registers, b.result_lanes, b.indexed_lane)
            } else {
                assert!(simd::fp_bf16(&i).is_none());
                let c = simd::fp_complex(&i).unwrap_or_else(|| panic!("{row} {i:?}"));
                assert_eq!(src, dst);
                assert_eq!(c.rotation, angle as u16);
                assert_eq!(c.element_bits, src as u8);
                assert_eq!(c.accumulator, name == "fcmla");
                (c.status, c.registers, c.result_lanes, c.indexed_lane)
            };
            assert_eq!(
                status,
                simd::scalar::Status {
                    options: feature,
                    available: enabled,
                    fpcr_read: FpcrRead::Always,
                    fpsr_may_set: flags as u8,
                    merge_operand: None
                }
            );
            assert_eq!(
                regs,
                simd::Effects {
                    vector_read: read as u32,
                    vector_written: written as u32,
                    ..Default::default()
                }
            );
            assert_eq!((count, lane), (lanes as u8, u8::try_from(index).ok()));
            #[cfg(feature = "asm")]
            {
                use varcha_core::Error;
                let op = simd::Op::from_code(i.code);
                let built = simd::assemble(p, 4, op, i.operands());
                let mut out = [0xa5; 4];
                if enabled {
                    let j = built.unwrap();
                    assert_eq!(simd::fp_bf16(&j), simd::fp_bf16(&i));
                    assert_eq!(simd::fp_complex(&j), simd::fp_complex(&i));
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
    assert_eq!(counts, [9227, 112, 92]);
    assert_eq!(ids.len(), 22);
}
