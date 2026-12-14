use varcha_x86::{
    cpuid::{self, CpuidRegister::*},
    *,
};

#[test]
fn amd_prefetch_extensions_never_enable_intel_prefetchw() {
    for mode in [16, 32, 64] {
        let mut p = DEFAULT;
        p.mode = mode;
        for g in 0..8 {
            let raw = [0x0f, 0x0d, g << 3];
            let (i, _) =
                decode_fields(p.with_options(p.options | AMD_PREFETCH), &raw, 0, true).unwrap();
            let req = cpuid::requirements_for(&i, Vendor::Amd).unwrap();
            assert_eq!(i.mnemonic, if g == 1 { "prefetchw" } else { "prefetch" });
            assert_eq!(req.alternatives().count(), 3);
            for mask in 0u32..8 {
                let read = |leaf, sub, reg| {
                    assert_eq!((leaf, sub), (0x8000_0001, 0));
                    match reg {
                        Ecx => Some((mask & 1) << 8),
                        Edx => Some((mask & 2) << 28 | (mask & 4) << 29),
                        _ => panic!(),
                    }
                };
                assert_eq!(req.evaluate(read), Some(mask != 0));
                if g == 1 {
                    let intel = cpuid::requirements_for(&i, Vendor::Intel).unwrap();
                    assert_eq!(intel.evaluate(read), Some(mask & 1 != 0));
                    assert_eq!(Some(intel), cpuid::requirements(&i));
                } else {
                    assert!(cpuid::requirements_for(&i, Vendor::Intel).is_none());
                }
            }
            assert_eq!(req.evaluate(|_, _, r| (r == Ecx).then_some(0)), None);
            assert_eq!(
                req.evaluate(|_, _, r| (r == Edx).then_some(1 << 29)),
                Some(true)
            );
        }
    }
}

#[test]
fn vendor_selection_does_not_change_the_decoded_operation() {
    let (wt, _) = decode_fields(DEFAULT, &[0x0f, 0x0d, 0x10], 0, true).unwrap();
    assert_eq!(wt.mnemonic, "prefetchwt1");
    assert_eq!(
        cpuid::requirements_for(&wt, Vendor::Intel),
        cpuid::requirements(&wt)
    );
    assert!(cpuid::requirements_for(&wt, Vendor::Amd).is_none());
    for bytes in [
        &[0xf0, 0x0f, 0x0d, 8][..],
        &[0x0f, 0x0d, 0xc8],
        &[0x0f, 0x0d, 0x18],
    ] {
        let (i, _) = decode_fields(DEFAULT, bytes, 0, true).unwrap();
        assert_eq!(i.bytes, bytes);
        for vendor in [Vendor::Amd, Vendor::Intel] {
            assert!(cpuid::requirements_for(&i, vendor).is_none());
        }
    }
    let p = DEFAULT.with_extensions_1(DEFAULT.extensions_1 | FORCE_RESERVED_NOP);
    let (nop, _) = decode_fields(p, &[0x0f, 0x0d, 8], 0, true).unwrap();
    assert_eq!(nop.mnemonic, "reservednop");
    assert!(cpuid::requirements_for(&nop, Vendor::Amd).is_none());
}
