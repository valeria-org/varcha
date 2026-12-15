//! Independent XED witness bytes. See CPUID-VECTOR.md for the source
//! sets, manual corrections and optional installed-package comparison.
use varcha_core::{Profile, Target};
use varcha_x86::{
    cpuid::{self, CpuidRegister::*},
    *,
};

fn bytes(s: &str) -> Vec<u8> {
    let (pairs, tail) = s.as_bytes().as_chunks::<2>();
    assert!(tail.is_empty());
    pairs
        .iter()
        .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

fn check(p: Profile, raw: &[u8], active: bool) -> cpuid::Requirements {
    let (i, _) = decode_fields(p, raw, 0, true).unwrap();
    assert_eq!(i.advance as usize, raw.len());
    assert_eq!(i.available, active, "{raw:02x?} {p:?}");
    let decoder = CompactDecoder::new(p).unwrap();
    let packed = decoder.decode(raw, 0, true).unwrap();
    assert_eq!(packed.is_available(), active);
    assert_eq!(packed.code(), i.code);
    assert_eq!(decoder.summary_at(raw, 0, 9, true), Ok(packed.summary(9)));
    let gates = cpuid::requirements(&i).unwrap();
    assert_eq!(gates.evaluate(|_, _, _| Some(u32::MAX)), Some(true));
    assert_eq!(gates.evaluate(|_, _, _| Some(0)), Some(false));
    #[cfg(feature = "encode")]
    {
        let mut out = [0xcc; 15];
        if active {
            let n = encode(&i, 0, &mut out).unwrap();
            let (other, _) = decode_fields(p, &out[..n], 0, true).unwrap();
            assert!(other.available);
            assert_eq!(cpuid::requirements(&other), Some(gates));
        } else {
            assert_eq!(encode(&i, 0, &mut out), Err(varcha_core::Error::Profile));
            assert_eq!(out, [0xcc; 15]);
        }
    }
    gates
}

#[test]
fn shared_avx10_availability_in_full_and_compact_readers() {
    for mode in [16, 32, 64] {
        let base = Profile::new(Target::X86, mode);
        for (hex, legacy, extra) in [
            ("62f1642858d4", AVX512F | AVX512VL, 0),
            ("62d24e0b525001", AVX512F | AVX512BF16 | AVX512VL, 0),
            ("62d24e4b525001", AVX512F | AVX512BF16, 0),
            ("c4e14c47d3", AVX512F, 0),
            ("c4e17899d3", AVX512DQ, 0),
            ("62d24d08dd5001", AVX512F | AVX512VL, VAES),
            ("62d34d48445001a5", AVX512F, VPCLMULQDQ),
            ("62d24d0bcf5001", AVX512F | AVX512VL, GFNI),
        ] {
            let raw = bytes(hex);
            let earlier = check(base.with_options(legacy | extra), &raw, true);
            let new = base.with_extensions_1(AVX10);
            assert_eq!(earlier, check(new.with_options(extra), &raw, true));
            assert_eq!(earlier, check(base.with_options(extra), &raw, false));
            if extra != 0 {
                assert_eq!(earlier, check(new, &raw, false));
            }
            assert_eq!(earlier.alternatives().count(), 2);
            let version = earlier.alternatives().nth(1).unwrap().last().unwrap();
            assert!(version.at_least && version.matches(1) && !version.matches(0x100));
        }
    }
}

#[test]
fn convergence_excludes_specialized_extensions() {
    for (hex, feature) in [
        ("62c27fc79a767f", AVX5124FMAPS),
        ("62c23f47524e7f", AVX5124VNNIW),
        ("62a27d1cc8f0", AVX512ER),
        ("62b20f4068f5", AVX512VP2INTERSECT),
        ("62d27d45c654e67f", AVX512PF),
    ] {
        let raw = bytes(hex);
        let p = DEFAULT.with_extensions_1(AVX10);
        let full = check(p.with_options(feature | AVX512F), &raw, true);
        assert_eq!(full, check(p.with_options(0), &raw, false));
        assert_eq!(full, check(p.with_options(feature), &raw, false));
        assert_eq!(full.alternatives().count(), 1);
    }
}

#[test]
fn manual_feature_columns_and_discrete_crypto() {
    for (hex, bit, wide) in [
        ("62d24d08dd5001", 9, false),
        ("62d34d48445001a5", 10, true),
        ("62d24d0bcf5001", 8, false),
    ] {
        let req = check(DEFAULT, &bytes(hex), true);
        let first = req.alternatives().next().unwrap();
        assert_eq!(first.len(), 2);
        let crypto = first[0];
        assert_eq!(
            (crypto.leaf, crypto.subleaf, crypto.register, crypto.mask),
            (7, 0, Ecx, 1 << bit)
        );
        assert_eq!(first[1].register, Ebx);
        assert_eq!(first[1].mask, if wide { 1 << 16 } else { 1 << 31 });
        assert_eq!(req.alternatives().nth(1).unwrap()[0], crypto);
        assert_eq!(
            req.evaluate(|leaf, _, reg| (leaf == 7 && reg == Ecx).then_some(0)),
            Some(false)
        );
    }
    let req = check(DEFAULT, &bytes("c4c34944d3a5"), true);
    for ecx in [0, 2, 1 << 28, 2 | (1 << 28)] {
        assert_eq!(
            req.evaluate(|l, s, r| {
                assert_eq!((l, s, r), (1, 0, Ecx));
                Some(ecx)
            }),
            Some(ecx == (2 | (1 << 28)))
        );
    }
    let req = check(DEFAULT, &bytes("62d24e0b525001"), true);
    assert_eq!(req.alternatives().next().unwrap()[1].mask, 1 << 31);
    assert_eq!(
        req.evaluate(|l, s, r| match (l, s, r) {
            (7, 1, Eax) => Some(1 << 5),
            (7, 0, Ebx) | (7, 1, Edx) => Some(0),
            _ => None,
        }),
        Some(false)
    );
}

#[test]
fn independently_enumerated_subsets_and_tiles() {
    for (hex, version, aux) in [("62a2440051b4f500000010", 2, 2), ("62f37c283d0701", 3, 3)] {
        let req = check(DEFAULT, &bytes(hex), true);
        let query = |rev, bits| {
            req.evaluate(|l, s, r| match (l, s, r) {
                (7, 1, Edx) => Some(1 << 19),
                (0x24, 0, Ebx) => Some(rev),
                (0x24, 1, Ecx) => bits,
                _ => panic!(),
            })
        };
        assert_eq!(query(version - 1, Some(0)), Some(false));
        assert_eq!(query(0x100 + version, None), Some(true));
        assert_eq!(query(0, None), None);
        assert_eq!(query(0, Some(1 << aux)), Some(true));
    }
    for (hex, counts) in [
        ("62626d484af2", &[1, 2][..]),
        ("c4a25a5cd3", &[2, 1]),
        ("62931c408edd7b", &[2]),
        ("62f67c088131", &[2]),
        // Promoted LDTILECFG and STTILECFG: AMX-TILE or ACE, each with APX_F.
        ("62f27c084903", &[2, 3]),
        ("62f27d084903", &[2, 3]),
    ] {
        let req = check(DEFAULT, &bytes(hex), true);
        assert_eq!(
            req.alternatives().map(<[_]>::len).collect::<Vec<_>>(),
            counts
        );
    }
}
