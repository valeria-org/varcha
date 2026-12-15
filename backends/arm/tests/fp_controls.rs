//! Scalar and fixed-width FP dependencies across families.
use varcha_arm::{
    simd::{self, FpControls, fpmr::*, scalar::FpcrRead},
    *,
};
use varcha_core::{Profile, State};

const FULL: Profile = A64
    .with_options(
        FP16 | FPRCVT
            | LUT
            | FAMINMAX
            | FP8
            | FP8DOT2
            | FP8DOT4
            | FP8FMA
            | F8F16MM
            | F8F32MM
            | FCMA
            | BF16,
    )
    .with_extensions(ext::F16F32DOT | ext::F16MM | ext::F16F32MM);

#[test]
fn scalar_paths_and_fixed_width_families() {
    let raw = 0x1e62_042au32.to_le_bytes(); // FCCMP D1,D2,#10,eq
    let i = decode(FULL, &raw, 0, State::default(), true).unwrap().0;
    let c = simd::fp_controls(&i).unwrap();
    assert_eq!(c.fpcr_read, FpcrRead::Conditional);
    assert_eq!(c.fpsr_may_set, Some(129));
    assert_eq!(c.fpmr_read, 0);
    for f in 0..=16 {
        assert_eq!(
            simd::fp_controls_with_nzcv(&i, f),
            simd::scalar::status_with_nzcv(&i, f).map(Into::into)
        );
    }
    for (w, feature, read, flags, merge) in [
        (0x4f00_fc20u32, FP16, false, 0, None), // FMOV
        (0x4e42_1020, LUT, false, 0, None),     // LUTI4
        (0x4ee2_dc20, FAMINMAX, true, 1, None),
        (0x2ea2_fc20, FP8, true, 157, None), // FSCALE
        (0x1eea_005f, FPRCVT, true, 17, Some(0)),
        (0x5e42_2420, FP16, true, 1, Some(2)),      // FCMEQ
        (0x7e61_6820, 0, true, 157, Some(0)),       // FCVTXN
        (0x6e42_ec20, BF16, true, 0, None),         // BFMMLA
        (0x2e42_e420, FCMA | FP16, true, 29, None), // FCADD
    ] {
        let bytes = w.to_le_bytes();
        let i = decode(FULL, &bytes, 0, State::default(), true).unwrap().0;
        let s = simd::fp_controls(&i).unwrap();
        assert_eq!(s.options, feature);
        assert!(s.available);
        assert_eq!(s.fpmr_read, 0);
        assert_eq!(
            s.fpcr_read,
            if read {
                FpcrRead::Always
            } else {
                FpcrRead::Never
            }
        );
        assert_eq!(s.fpsr_may_set, Some(flags));
        assert_eq!(s.merge_operand, merge);
        assert_eq!(simd::fp_controls_with_nzcv(&i, 0), Some(s));
        assert!(simd::fp_controls_with_nzcv(&i, 16).is_none());
    }
    for w in [0x0f00_e420u32, 0x4e22_0c20, 0xd503_201f, 0x0422_1020] {
        let bytes = w.to_le_bytes();
        let i = decode(A64.with_options(SVE), &bytes, 0, State::default(), true)
            .unwrap()
            .0;
        assert!(simd::fp_controls(&i).is_none());
    }
}

#[test]
fn fpmr_subfields_and_product_exceptions() {
    for (word, feature, extension, mask, flags) in [
        (0x6e21_7820u32, FP8, 0, F8S1 | (15 << 16), Some(25)), // F1CVTL2
        (0x2ee1_7820, FP8, 0, F8S2 | LSCALE2, Some(1)),        // BF2CVTL
        (0x4e02_f420, FP8, 0, F8D | NSCALE | OSC, Some(29)),   // FCVTN2
        (0x4e42_f420, FP8, 0, F8D | (31 << 24) | OSC, Some(29)),
        (
            0x4f7f_0820,
            FP8DOT2,
            0,
            F8S1 | F8S2 | OSM | (15 << 16),
            Some(0),
        ),
        (0x6e82_ec20, F8F32MM, 0, F8S1 | F8S2 | OSM | LSCALE, Some(0)),
        (0x0e82_fc20, 0, ext::F16F32DOT, 0, Some(0x9d)),
        (0x4e82_fc20, 0, ext::F16F32DOT, 0, Some(0x9d)),
        (0x0f42_9020, 0, ext::F16F32DOT, 0, Some(0x9d)),
        (0x4f62_9820, 0, ext::F16F32DOT, 0, Some(0x9d)),
        (0x4ec2_ec20, 0, ext::F16MM, 0, Some(0x1d)),
        (0x4e42_ec20, 0, ext::F16F32MM, 0, Some(0x9d)),
    ] {
        let raw = word.to_le_bytes();
        for p in [
            FULL,
            A64,
            A64.with_options(NO_ASIMD),
            A64.with_options(NO_FP),
        ] {
            let mut i = decode(p, &raw, 0, State::default(), true).unwrap().0;
            let info = FpControls {
                options: feature,
                extensions: extension,
                available: p == FULL,
                fpcr_read: FpcrRead::Always,
                fpmr_read: mask,
                fpsr_may_set: flags,
                merge_operand: None,
            };
            assert_eq!(simd::fp_controls(&i), Some(info));
            i.available = true;
            i.mnemonic = "add";
            assert_eq!(simd::fp_controls(&i), Some(info));
        }
    }
}

fn oracle(mode: &str) -> String {
    let output = std::process::Command::new("python")
        .args(["-I", "-B", "tests/a64_inventory/fp_controls.py"])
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
#[ignore = "Requires AARCHMRS, LLVM 21/23, ld.lld and qemu-system-aarch64"]
fn qemu_simd_controls() {
    let mut changed = 0;
    let rows = oracle("qemu");
    for row in rows.lines() {
        let mut fields = row.split_ascii_whitespace();
        let bytes = u32::from_str_radix(fields.next().unwrap(), 16)
            .unwrap()
            .to_le_bytes();
        let i = decode(FULL, &bytes, 0, State::default(), true).unwrap().0;
        let c = simd::fp_controls(&i).unwrap();
        assert!(c.available);
        assert_eq!(
            c.fpsr_may_set,
            Some(fields.next().unwrap().parse().unwrap())
        );
        let observed = fields.next().unwrap().parse::<u64>().unwrap();
        assert_eq!(observed & !c.fpmr_read, 0);
        assert_eq!(observed != 0, c.fpmr_read != 0);
        changed += usize::from(observed != 0);
    }
    assert_eq!((rows.lines().count(), changed), (1417, 104));
}

#[test]
#[cfg(feature = "format")]
#[ignore = "Requires AARCHMRS and LLVM 21/23"]
fn llvm_arm23_a64_profiles_mixed_controls() {
    let rows = oracle("inventory");
    let mut ids = std::collections::BTreeSet::new();
    let mut half_products = 0;
    for row in rows.lines() {
        let mut fields = row.splitn(6, ' ');
        let raw = u32::from_str_radix(fields.next().unwrap(), 16)
            .unwrap()
            .to_le_bytes();
        let (feature, extension) = match fields.next().unwrap() {
            "base" => (0, 0),
            "fp16" => (FP16, 0),
            "lut" => (LUT, 0),
            "faminmax" => (FAMINMAX, 0),
            "fp8" => (FP8, 0),
            "fp8dot2" => (FP8DOT2, 0),
            "fp8dot4" => (FP8DOT4, 0),
            "fp8fma" => (FP8FMA, 0),
            "f8f16mm" => (F8F16MM, 0),
            "f8f32mm" => (F8F32MM, 0),
            "f16f32dot" => (0, ext::F16F32DOT),
            "f16mm" => (0, ext::F16MM),
            "f16f32mm" => (0, ext::F16F32MM),
            _ => panic!("{row}"),
        };
        let fpcr_read = if fields.next().unwrap() == "1" {
            FpcrRead::Always
        } else {
            FpcrRead::Never
        };
        let fpmr_read = fields.next().unwrap().parse().unwrap();
        let fpsr_may_set = Some(fields.next().unwrap().parse::<u8>().unwrap());
        half_products += usize::from(extension != 0);
        let shown = fields.next().unwrap();
        for p in [
            FULL,
            A64,
            A64.with_options(NO_ASIMD),
            A64.with_options(NO_FP),
            A64.with_options(feature).with_extensions(extension),
        ] {
            let available = p.options & (NO_FP | NO_ASIMD | feature) == feature
                && p.extensions & extension == extension;
            let i = decode(p, &raw, 0, State::default(), true).unwrap().0;
            assert_eq!(i.available, available, "{row}");
            let decoder = CompactDecoder::new(p).unwrap();
            let compact = decoder.read(&raw, 0, State::default(), true).unwrap().0;
            assert_eq!(compact.expand(), i);
            ids.insert(i.code);
            let info = FpControls {
                options: feature,
                extensions: extension,
                available,
                fpcr_read,
                fpmr_read,
                fpsr_may_set,
                merge_operand: None,
            };
            assert_eq!(simd::fp_controls(&i), Some(info), "{row} {i:?}");
            if let Some(form) = simd::mixed::Form::of(&i) {
                assert_eq!(form.fpmr_read(), fpmr_read);
                assert_eq!(form.uses_fpmr(), fpmr_read != 0);
            } else {
                assert!(shown.starts_with("fmov "));
            }
            let mut rendered = String::new();
            format(&i, varcha_core::Syntax::Default, &mut rendered).unwrap();
            if shown.starts_with("fmov ") {
                // LLVM and the default printer can pad decimal literals differently.
                let (args, number) = shown.split_once('#').unwrap();
                let (actual, value) = rendered.split_once('#').unwrap();
                assert_eq!(actual, args, "{row}");
                let expected = number.parse::<f64>().unwrap();
                assert_eq!(value.parse::<f64>().unwrap(), expected);
                assert_eq!(fp_immediate(&i), Some(expected));
            } else {
                assert_eq!(rendered.replace(' ', ""), shown.replace(' ', ""), "{row}");
            }
            #[cfg(feature = "asm")]
            {
                use varcha_core::Error;
                let built = simd::assemble(p, 0, simd::Op::of(&i).unwrap(), i.operands());
                let mut out = [0xa5; 4];
                if available {
                    let j = built.unwrap();
                    assert_eq!(simd::fp_controls(&j), Some(info));
                    assert_eq!(encode(&j, 0, &mut out), Ok(4));
                    assert_eq!(out, raw);
                } else {
                    assert_eq!(built, Err(Error::Profile));
                    assert_eq!(encode(&i, 0, &mut out), Err(Error::Profile));
                    assert_eq!(out, [0xa5; 4]);
                }
            }
        }
    }
    let vectors: std::collections::BTreeSet<_> = simd::mixed::forms()
        .filter(|f| f.options() != FPRCVT)
        .map(|f| f.code())
        .collect();
    assert_eq!(vectors.len(), 59);
    assert!(vectors.is_subset(&ids));
    assert_eq!(
        (rows.lines().count(), ids.len(), half_products),
        (1879, 64, 64)
    );
}
