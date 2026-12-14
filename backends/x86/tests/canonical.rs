//! Canonical bytes and original bytes are distinct contracts.
use varcha_core::{Effects, Error, Operand, Profile, Summary, Target};
use varcha_x86::*;

fn profile(mode: u32) -> Profile {
    Profile::new(Target::X86, mode).with_options(ALL_FEATURES)
}

fn check<'a>(
    p: Profile,
    bytes: &'a [u8],
    name: &str,
    encoded: &[u8],
) -> varcha_core::Instruction<'a> {
    let (i, _) = decode_fields(p, bytes, 0, true).unwrap();
    assert!(i.available);
    assert_eq!(i.mnemonic, name);
    assert_eq!(i.bytes, bytes);
    assert_eq!(
        decode_summary(p, bytes, 0, 9, true),
        Ok(Summary::from_instruction(&i, 9))
    );
    #[cfg(feature = "encode")]
    {
        let j = from_code(p, i.code, i.modifiers, i.operands()).unwrap();
        assert_eq!(j.bytes, []);
        let mut out = [0xaa; 15];
        let (n, f) = encode_fields(&j, 0, &mut out).unwrap();
        assert_eq!(&out[..n], encoded);
        let (fresh, fields) = decode_fields(p, encoded, 0, true).unwrap();
        assert_eq!(f, fields);
        assert_eq!(
            (fresh.code, fresh.modifiers, fresh.effects, fresh.operands()),
            (j.code, j.modifiers, j.effects, j.operands())
        );
    }
    #[cfg(not(feature = "encode"))]
    let _ = encoded;
    i
}

#[test]
fn explicit_nop_width_survives_checked_construction() {
    for mode in [16, 32, 64] {
        let p = profile(mode);
        let bare = check(p, &[0x90], "nop", &[0x90]);
        assert_eq!(bare.code, 24720);
        #[cfg(feature = "encode")]
        assert_eq!(nop(p).unwrap().code, bare.code);
        #[cfg(feature = "asm")]
        assert_eq!(
            select(p, Mnemonic::Nop, &[], Modifiers::NONE).unwrap().code,
            bare.code
        );
        let sized = check(p, &[0x66, 0x90], "nop", &[0x66, 0x90]);
        assert_eq!(sized.code, if mode == 16 { 73872 } else { 41104 });
        assert_eq!(sized.effects, Effects::default());
        assert_eq!(sized.operands(), []);
        #[cfg(feature = "format")]
        {
            let mut s = String::new();
            format(&sized, varcha_core::Syntax::Intel, &mut s).unwrap();
            assert_eq!(s, "nop");
        }
        let lock = decode_fields(p, &[0xf0, 0x66, 0x90], 0, true).unwrap().0;
        assert_eq!(lock.code, sized.code);
        assert!(!lock.available);
        assert_eq!(diagnostics(&lock, None).unwrap().lock, LockUse::Forbidden);
        let strict = p.with_options(p.options | STRICT_ENCODING);
        assert_eq!(
            decode_fields(strict, &[0xf0, 0x66, 0x90], 0, true),
            Err(Error::Invalid)
        );
        #[cfg(feature = "encode")]
        assert!(from_code(p, lock.code, lock.modifiers, &[]).is_err());
    }
    let q = check(DEFAULT, &[0x66, 0x4e, 0x90], "nop", &[0x48, 0x90]);
    assert_eq!(q.code, 139408);
    assert_eq!(width(&q), 64);
    assert_eq!(q.effects, Effects::default());
    #[cfg(feature = "encode")]
    for mode in [16, 32] {
        assert!(from_code(profile(mode), q.code, 0, &[]).is_err());
    }
    check(DEFAULT, &[0x66, 0x46, 0x90], "nop", &[0x66, 0x90]);
    check(DEFAULT, &[0x66, 0xf3, 0x48, 0x90], "pause", &[0xf3, 0x90]);
    let xchg = check(DEFAULT, &[0x66, 0x49, 0x90], "xchg", &[0x49, 0x90]);
    assert_eq!(
        xchg.operands(),
        [
            Register::gpr(8, 64).unwrap().operand(),
            Register::RAX.operand()
        ]
    );
    check(DEFAULT, &[0xd5, 0x08, 0x90], "nop", &[0xd5, 0x08, 0x90]);
    check(DEFAULT, &[0xd5, 0x18, 0x90], "xchg", &[0xd5, 0x18, 0x90]);
}

#[test]
fn mandatory_simd_prefix_and_address_selection_are_independent() {
    for mode in [16, 32, 64] {
        for (mandatory, name) in [(0x66, "movupd"), (0xf2, "movsd"), (0xf3, "movss")] {
            let original = [mandatory, 0x67, 15, 0x10, 8];
            let encoded = [0x67, mandatory, 15, 0x10, 8];
            let i = check(profile(mode), &original, name, &encoded);
            let Operand::Mem(m) = i.operands[1] else {
                panic!()
            };
            assert_eq!(i.modifiers, ADDR_OVERRIDE);
            assert_eq!(
                Register::from_id(m.base).unwrap().bits(),
                if mode == 32 { 16 } else { 32 }
            );
        }
    }
}

#[test]
fn intentional_prefix_and_rounding_differences() {
    // An explicit address-size modifier is preserved even on r/r operations.
    let rr = check(
        DEFAULT,
        &[0x66, 0x67, 0x4e, 0, 0xec],
        "add",
        &[0x67, 0x44, 0, 0xec],
    );
    assert_eq!(rr.modifiers, ADDR_OVERRIDE);
    // Exact W0 conversions ignore RC. Preserve the vector length.
    check(
        DEFAULT,
        &[0x62, 0xf1, 0x4f, 0x78, 0x2a, 0xd3],
        "vcvtsi2sd",
        &[0x62, 0xf1, 0x4f, 8, 0x2a, 0xd3],
    );
    check(
        DEFAULT,
        &[0x62, 0xf1, 0x7e, 0x9b, 0xe6, 0xd3],
        "vcvtdq2pd",
        &[0x62, 0xf1, 0x7e, 0xcb, 0xe6, 0xd3],
    );
}
