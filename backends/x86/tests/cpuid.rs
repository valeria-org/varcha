use varcha_x86::{
    cpuid::{self, CpuidRegister::*},
    *,
};

#[test]
fn masked_snapshot_and_three_valued_alternatives() {
    // All four KMOV sizes. Select each AVX-512 feature in isolation.
    for (p1, bit) in [(0x7d, 17), (0x7c, 16), (0xfd, 30), (0xfc, 30)] {
        let bytes = [0x62, 0xf1, p1, 0x08, 0x90, 0xcc];
        let (i, _) = decode_fields(DEFAULT, &bytes, 0, true).unwrap();
        let req = cpuid::requirements(&i).unwrap();
        let groups: Vec<_> = req.alternatives().collect();
        assert_eq!(groups.len(), 2);
        let apx = groups[0][0];
        let enabled = groups[1][1];
        let version = groups[1][2];
        assert_eq!(
            (apx.leaf, apx.subleaf, apx.register, apx.mask),
            (7, 1, Edx, 1 << 21)
        );
        assert_eq!(apx, groups[1][0]);
        assert_eq!(groups[0][1].mask, 1 << bit);
        assert!(enabled.matches(1 << 19));
        assert!(version.at_least && version.matches(0x102) && !version.matches(0x100));
        assert_eq!(req.evaluate(|_, _, _| None), None);
        assert_eq!(
            req.evaluate(|l, s, r| match (l, s, r) {
                (7, 1, Edx) => Some(0),
                _ => None,
            }),
            Some(false)
        );
        for apx in [false, true] {
            for legacy in [false, true] {
                for avx10 in [false, true] {
                    let answer = apx && (legacy || avx10);
                    let raw = (u32::from(apx) << 21) | (u32::from(avx10) << 19);
                    let query = |ver| {
                        req.evaluate(|l, s, r| match (l, s, r) {
                            (7, 1, Edx) => Some(raw),
                            (7, 0, Ebx) => Some(u32::from(legacy) << bit),
                            (0x24, 0, Ebx) => ver,
                            _ => panic!(),
                        })
                    };
                    assert_eq!(query(Some(2)), Some(answer));
                    assert_eq!(query(Some(0)), Some(apx && legacy));
                    assert_eq!(
                        query(None),
                        if apx && avx10 && !legacy {
                            None
                        } else {
                            Some(answer)
                        }
                    );
                    let isa = match bit {
                        17 => AVX512DQ,
                        16 => AVX512F,
                        _ => AVX512BW,
                    };
                    let opts = (u64::from(apx) * APX) | (u64::from(legacy) * isa);
                    let p = DEFAULT
                        .with_options(opts)
                        .with_extensions_1(u64::from(avx10) * AVX10);
                    let (i, _) = decode_fields(p, &bytes, 0, true).unwrap();
                    assert_eq!(i.available, answer, "{bytes:x?} {p:?}");
                    assert_eq!(cpuid::requirements(&i), Some(req));
                    #[cfg(feature = "encode")]
                    {
                        let mut out = [0xcc; 15];
                        if answer {
                            let n = encode(&i, 0, &mut out).unwrap();
                            assert_eq!(&out[..n], bytes);
                        } else {
                            assert_eq!(encode(&i, 0, &mut out), Err(varcha_core::Error::Profile));
                            assert_eq!(out, [0xcc; 15]);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn apx_column_is_independent_of_host_and_profile() {
    for &(bytes, count) in &[
        (&[0x62, 0xe4, 0xfc, 0x14, 0x03, 0x0d, 0, 0, 0, 0][..], 2),
        (&[0x62, 0xf4, 0x7c, 8, 0x88, 0xc0], 3), // POPCNT, NCI even with NF clear
        (&[0x62, 0xcc, 0xfc, 8, 0xf0, 0xf8], 1), // CRC32 APX_F
        (&[0xd5, 0x44, 1, 0xc0], 1),             // ADD
        (&[0xd5, 0x80, 0x58, 0xc0], 2),          // ADDPS
        (&[0x66, 0xd5, 0x80, 0x58, 0xc0], 2),    // ADDPD
        (&[0xd5, 0x80, 0xd4, 0xc0], 3),          // PADDQ, MMX
        (&[0xd5, 0x80, 0x40, 0xc0], 2),          // CMOVO
        (&[0x62, 0xf2, 0x74, 8, 0xf2, 0xc2], 2), // ANDN
        (&[0x62, 0xf2, 0x74, 12, 0xf2, 0xc2], 3), // ANDN NF
    ] {
        let (i, _) = decode_fields(DEFAULT, bytes, 0, true).unwrap();
        let req = cpuid::requirements(&i).unwrap();
        assert_eq!(req.alternatives().next().unwrap().len(), count);
        let p = DEFAULT.with_options(ALL_FEATURES & !APX);
        let (disabled, _) = decode_fields(p, bytes, 0, true).unwrap();
        assert!(!disabled.available);
        assert_eq!(cpuid::requirements(&disabled), Some(req));
        assert_eq!(req.evaluate(|_, _, _| Some(u32::MAX)), Some(true));
        assert_eq!(req.evaluate(|_, _, _| Some(0)), Some(false));
    }
    for bytes in [
        &[0x90][..],
        &[0xf0, 0x0f, 0x0d, 8],
        &[0xf0, 0xd5, 0x44, 1, 0xc0],
    ] {
        let (i, _) = decode_fields(DEFAULT, bytes, 0, true).unwrap();
        assert!(cpuid::requirements(&i).is_none());
    }
}
