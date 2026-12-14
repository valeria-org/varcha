//! Static CPUID columns. No target processor instructions are executed.
use varcha_core::{Profile, Target};
use varcha_x86::{
    cpuid::{self, CpuidRegister::*, Requirements},
    *,
};

fn query(profile: Profile, bytes: &[u8]) -> Option<Requirements> {
    let (mut inst, _) = decode_fields(profile, bytes, 0, true).unwrap();
    assert_eq!(inst.bytes.len(), bytes.len());
    let q = cpuid::requirements(&inst);
    inst.mnemonic = "";
    inst.bytes = &[];
    assert_eq!(cpuid::requirements(&inst), q);
    q
}

#[test]
fn rex2_prefix_applies_to_every_alternative() {
    // SFENCE inherits SSE or MMXExt. XTEST inherits RTM or HLE.
    for (bytes, left, right) in [
        (
            [0xd5, 0x80, 0xae, 0xf8],
            (1, Edx, 25),
            (0x8000_0001, Edx, 22),
        ),
        ([0xd5, 0x80, 0x01, 0xd6], (7, Ebx, 11), (7, Ebx, 4)),
    ] {
        let q = query(DEFAULT, &bytes).unwrap();
        let groups: Vec<_> = q.alternatives().collect();
        assert_eq!(groups.len(), 2);
        for (pair, (leaf, reg, bit)) in groups.iter().zip([left, right]) {
            assert_eq!(pair.len(), 2);
            let apx = pair[0];
            assert_eq!(
                (apx.leaf, apx.subleaf, apx.register, apx.mask),
                (7, 1, Edx, 1 << 21)
            );
            let base = pair[1];
            assert_eq!(
                (base.leaf, base.subleaf, base.register, base.mask),
                (leaf, 0, reg, 1 << bit)
            );
        }
        for snapshot in 0..8 {
            let apx = snapshot & 1 != 0;
            let fields = |leaf, subleaf, reg| {
                let mut raw = 0u32;
                for (test, mask) in [(groups[0][0], 1), (groups[0][1], 2), (groups[1][1], 4)] {
                    if (test.leaf, test.subleaf, test.register) == (leaf, subleaf, reg)
                        && snapshot & mask != 0
                    {
                        raw |= test.mask;
                    }
                }
                Some(raw)
            };
            assert_eq!(q.evaluate(fields), Some(apx && snapshot & 6 != 0));
        }
        assert_eq!(q.evaluate(|_, s, _| (s == 1).then_some(0)), Some(false));
        assert_eq!(q.evaluate(|_, s, _| (s == 0).then_some(u32::MAX)), None);
    }
    // With three inherited alternatives, an exact conjunction would take
    // six tests. Never return only a subset of these conditions.
    let bytes = [0xd5, 0x80, 0x0d, 8];
    let (i, _) = decode_fields(DEFAULT, &bytes, 0, true).unwrap();
    assert_eq!(cpuid::requirements_for(&i, Vendor::Amd), None);
    assert_eq!(
        cpuid::requirements_for(&i, Vendor::Intel),
        cpuid::requirements(&i)
    );
    assert_eq!(
        cpuid::requirements(&i)
            .unwrap()
            .alternatives()
            .next()
            .unwrap()
            .len(),
        2
    );
    assert!(query(DEFAULT, &[0xd5, 0x80, 0x01, 0xdc]).is_none()); // STGI
}

fn one(q: Option<Requirements>, leaf: u32, subleaf: u32, reg: cpuid::CpuidRegister, bit: u8) {
    let q = q.expect("expected a classified form");
    let mut groups = q.alternatives();
    let [t] = groups.next().unwrap() else {
        panic!("expected one CPUID field")
    };
    assert!(groups.next().is_none());
    assert_eq!((t.leaf, t.subleaf, t.register), (leaf, subleaf, reg));
    assert_eq!((t.mask, t.value, t.at_least), (1 << bit, 1 << bit, false));
    assert_eq!(q.evaluate(|_, _, _| None), None);
    assert_eq!(q.evaluate(|_, _, _| Some(1 << bit)), Some(true));
    assert_eq!(q.evaluate(|_, _, _| Some(!(1 << bit))), Some(false));
}

#[test]
fn legacy_and_vex_are_independent_of_apx_and_avx() {
    for mode in [16, 32, 64] {
        let p = Profile { mode, ..DEFAULT };
        for &(bytes, leaf, reg, bit) in &[
            (&[0x0f, 0x42, 0xc0][..], 1, Edx, 15),                  // CMOVB
            (&[0x0f, 0xc7, 0x08], 1, Edx, 8),                       // CMPXCHG8B
            (&[0xf2, 0x0f, 0x38, 0xf0, 0xc1], 1, Ecx, 20),          // CRC32
            (&[0xf3, 0x0f, 0xb8, 0xc0], 1, Ecx, 23),                // POPCNT
            (&[0x66, 0x0f, 0x38, 0xf6, 0xc1], 7, Ebx, 19),          // ADCX
            (&[0xc4, 0xe2, 0x70, 0xf2, 0xc2], 7, Ebx, 3),           // VEX ANDN
            (&[0xc4, 0xe3, 0x7b, 0xf0, 0xc1, 2], 7, Ebx, 8),        // VEX RORX
            (&[0x8f, 0xe9, 0x48, 1, 0xeb], 0x80000001, Ecx, 21),    // XOP BLCIC
            (&[0x8f, 0xe9, 0x78, 0x12, 0xc3], 0x80000001, Ecx, 15), // XOP LLWPCB
            (&[0xf3, 15, 0x1e, 0xfb], 7, Edx, 20),                  // ENDBR32 uses IBT
            (&[0xf3, 15, 0x1e, 0xc8], 7, Ecx, 7),                   // RDSSPD uses shadow stacks
        ] {
            one(query(p, bytes), leaf, 0, reg, bit);
            one(
                query(Profile::new(Target::X86, mode), bytes),
                leaf,
                0,
                reg,
                bit,
            );
        }
        let lahf = query(p, &[0x9f]);
        if mode == 64 {
            one(lahf, 0x80000001, 0, Ecx, 0);
        } else {
            assert!(lahf.is_none());
        }
    }
    one(query(DEFAULT, &[0x48, 15, 0xc7, 8]), 1, 0, Ecx, 13);
    one(query(DEFAULT, &[0x0f, 0x01, 0xc6]), 7, 1, Eax, 19);
    for movnti in [&[15, 0xc3, 0x18][..], &[0x4c, 15, 0xc3, 0x18]] {
        one(query(DEFAULT, movnti), 1, 0, Edx, 26);
    }
}

#[test]
fn amd_prefixed_assignment() {
    for mode in [16, 32, 64] {
        let p = Profile { mode, ..DEFAULT };
        one(query(p, &[15, 1, 0xfd]), 0x80000008, 0, Ebx, 4);
        one(query(p, &[0xf3, 15, 1, 0xfd]), 0x8000001f, 0, Eax, 6);
    }
    #[cfg(feature = "encode")]
    for op in [Fixed01::Rdpru, Fixed01::Rmpquery] {
        let i = op.build(DEFAULT).unwrap();
        let mut bytes = [0u8; 15];
        let n = encode(&i, 0, &mut bytes).unwrap();
        assert_eq!(cpuid::requirements(&i), query(DEFAULT, &bytes[..n]));
    }
}

#[test]
fn immediate_selector_is_part_of_the_3dnow_opcode() {
    for mode in [16, 32, 64] {
        let p = Profile { mode, ..DEFAULT };
        one(query(p, &[15, 14]), 0x80000001, 0, Edx, 31);
        for selector in [
            0x0d, 0x1d, 0x90, 0x94, 0x96, 0x97, 0x9a, 0x9e, 0xa0, 0xa4, 0xa6, 0xa7, 0xaa, 0xae,
            0xb0, 0xb4, 0xb6, 0xb7, 0xbf, 0x0c, 0x1c, 0x8a, 0x8e, 0xbb,
        ] {
            let extended = matches!(selector, 0x0c | 0x1c | 0x8a | 0x8e | 0xbb);
            for mr in [0x00, 0xc1] {
                let b = [15, 15, mr, selector];
                one(
                    query(p, &b),
                    0x80000001,
                    0,
                    Edx,
                    if extended { 30 } else { 31 },
                );
            }
        }
        for selector in [0x86, 0x87, 0x00] {
            assert!(query(p, &[15, 15, 0xc0, selector]).is_none());
        }
    }
}

#[test]
fn conjunction_disjunction_and_aliases() {
    let fcmov = query(DEFAULT, &[0xda, 0xc1]).unwrap();
    let xtest = query(DEFAULT, &[15, 1, 0xd6]).unwrap();
    assert_eq!(fcmov.alternatives().count(), 1);
    assert_eq!(xtest.alternatives().count(), 2);
    for a in [0, 1] {
        for b in [0, 1] {
            let fpu_and_cmov = fcmov.evaluate(|leaf, sub, reg| {
                assert_eq!((leaf, sub, reg), (1, 0, Edx));
                Some(a | (b << 15))
            });
            assert_eq!(fpu_and_cmov, Some(a + b == 2));
            let hle_or_rtm = xtest.evaluate(|leaf, sub, reg| {
                assert_eq!((leaf, sub, reg), (7, 0, Ebx));
                Some((a << 4) | (b << 11))
            });
            assert_eq!(hle_or_rtm, Some(a + b != 0));
        }
    }
    for (op, flag, leaf, reg, bit) in [(0xbc, BMI1, 7, Ebx, 3), (0xbd, LZCNT, 0x80000001, Ecx, 5)] {
        let b = [0xf3, 15, op, 0xc1];
        one(query(DEFAULT, &b), leaf, 0, reg, bit);
        // Same bytes now represent ordinary BSF/BSR.
        assert!(query(DEFAULT.with_options(ALL_FEATURES & !flag), &b).is_none());
    }
    one(query(DEFAULT, &[0xd5, 0x44, 1, 0xc0]), 7, 1, Edx, 21);
    for bytes in [
        &[0x90][..],
        &[0xf0, 0xd5, 0x44, 1, 0xc0],
        &[0xf0, 0x0f, 0xc7, 0xf0],
    ] {
        assert!(query(DEFAULT, bytes).is_none());
    }
}
