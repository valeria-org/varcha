//! Boundaries of the independent XED inventory. The full comparison is
//! optional. These cases protect its reviewed policy decisions offline.
use varcha_core::{Error, Profile};
use varcha_x86::*;

fn mode(mode: u32) -> Profile {
    Profile { mode, ..DEFAULT }
}

fn strict(p: Profile) -> Profile {
    p.with_options(p.options | STRICT_ENCODING)
}

fn check(p: Profile, raw: &[u8], name: &str, canonical: &[u8]) {
    let (i, _) = decode_fields(p, raw, 0x1000, true).unwrap();
    assert_eq!(i.bytes, raw);
    assert_eq!(i.mnemonic, name);
    assert!(i.available);
    let (again, _) = decode_fields(p, canonical, 0x1000, true).unwrap();
    assert_eq!(again.code, i.code);
    assert_eq!(again.operands(), i.operands());
    assert_eq!(again.modifiers, i.modifiers);
    #[cfg(feature = "encode")]
    {
        let fresh = from_code(p, i.code, i.modifiers, i.operands()).unwrap();
        for src in [i, again, fresh] {
            let mut out = [0; 15];
            let n = encode(&src, 0x1000, &mut out).unwrap();
            assert_eq!(canonical, &out[..n]);
        }
    }
}

#[test]
fn vendor_interpretations_are_distinct() {
    let rdpru = &[0x0f, 0x01, 0xfd];
    let query = &[0xf3, 0x0f, 0x01, 0xfd];
    for m in [16, 32, 64] {
        let p = mode(m);
        check(strict(p), rdpru, "rdpru", rdpru);
        if m == 64 {
            check(
                strict(p),
                &[0xf3, 0x4f, 0x0f, 0x01, 0xfd],
                "rmpquery",
                query,
            );
        } else {
            let (i, _) = decode_fields(p, query, 0, true).unwrap();
            assert_eq!(i.mnemonic, "rmpquery");
            assert!(!i.available);
            assert!(diagnostics(&i, None).unwrap().invalid_mode);
            assert_eq!(
                decode_fields(strict(p), query, 0, true),
                Err(Error::Invalid)
            );
        }
    }
    let old = DEFAULT.with_extensions_hi(DEFAULT.extensions_hi | NO_PAUSE);
    check(old, &[0xf3, 0x47, 0x90], "xchg", &[0xf3, 0x41, 0x90]);
    check(DEFAULT, &[0xf3, 0x47, 0x90], "pause", &[0xf3, 0x90]);
}

#[test]
fn montmul_with_16_bit_addressing_is_structural_only() {
    let plain = &[0xf3, 0x0f, 0xa6, 0xc0][..];
    let address = &[0x67, 0xf3, 0x0f, 0xa6, 0xc0][..];
    for (p, bad, good) in [(mode(16), plain, address), (mode(32), address, plain)] {
        let (i, _) = decode_fields(p, bad, 0, true).unwrap();
        assert_eq!(i.mnemonic, "montmul");
        assert_eq!(i.bytes, bad);
        assert!(!i.available);
        assert_eq!(decode_fields(strict(p), bad, 0, true), Err(Error::Invalid));
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut [0; 15]), Err(Error::Profile));
        check(strict(p), good, "montmul", good);
    }
}

#[test]
fn reserved_hints_are_decodable_under_the_default_policy() {
    for m in [16, 32, 64] {
        let p = mode(m);
        for (raw, name) in [
            ([0x0f, 0x1f, 0xce], "reservednop"),
            ([0x0f, 0x1f, 0x18], "reservednop"),
            ([0x0f, 0x0d, 0x18], "prefetchw"),
            ([0x0f, 0x0d, 0x20], "prefetch"),
            ([0x0f, 0x0d, 0x28], "prefetch"),
            ([0x0f, 0x0d, 0x30], "prefetch"),
            ([0x0f, 0x0d, 0x38], "prefetch"),
        ] {
            check(p, &raw, name, &raw);
            assert_eq!(decode_fields(strict(p), &raw, 0, true), Err(Error::Invalid));
        }
        let assigned = &[0x0f, 0x1f, 0x00];
        check(strict(p), assigned, "nop", assigned);
    }
}

#[test]
fn canonical_encodings_keep_the_architectural_operands() {
    let mpx = mode(16).with_extensions_hi(DEFAULT.extensions_hi | MPX);
    for (prefix, op, name) in [
        (0xf3, 0x1a, "bndcl"),
        (0xf2, 0x1a, "bndcu"),
        (0xf2, 0x1b, "bndcn"),
    ] {
        let raw = [0x67, prefix, 0x0f, op, 0xca];
        check(strict(mpx), &raw, name, &raw[1..]);
    }
    check(
        DEFAULT,
        &[0x66, 0x48, 0x0f, 0x3a, 0x63, 8, 0],
        "pcmpistri",
        &[0x66, 0x0f, 0x3a, 0x63, 8, 0],
    );
    check(
        DEFAULT,
        &[0xc4, 0xe3, 0xf9, 0x63, 0xc1, 0],
        "vpcmpistri",
        &[0xc4, 0xe3, 0x79, 0x63, 0xc1, 0],
    );
    for m in [16, 32] {
        check(
            mode(m),
            &[0xc4, 0xe3, 0x49, 0x49, 0x10, 0xc1],
            "vpermil2pd",
            &[0xc4, 0xe3, 0x49, 0x49, 0x10, 0x41],
        );
    }
}
