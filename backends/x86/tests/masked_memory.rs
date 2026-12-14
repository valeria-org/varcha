//! Offline checks of memory data participation. No sample is executed.
use varcha_core::{Error, Instruction, Operand, Profile};
use varcha_x86::{Register as R, *};

#[allow(dead_code)]
#[path = "../examples/check_decoder/fixture.rs"]
mod fixture;

fn read(mode: u32, raw: &[u8]) -> Instruction<'_> {
    let (i, _) = decode_fields(Profile { mode, ..DEFAULT }, raw, 0, true).unwrap();
    assert_eq!(i.bytes, raw);
    i
}

fn verify(i: &Instruction<'_>, bits: u8, mask: u64, active: u64) -> MemoryUse {
    let mut nominal = None;
    usage(i, |u| {
        if let Usage::Memory(m) = u {
            assert!(nominal.replace(m).is_none());
        }
    })
    .unwrap();
    let m = nominal.unwrap();
    let expected = MaskedMemoryUse {
        memory: m,
        element_bits: bits,
        active,
    };
    assert_eq!(masked_memory_use(i, mask), Ok(expected), "{}", i.mnemonic);
    #[cfg(feature = "encode")]
    {
        let copy = exact(i, i.operands()).unwrap();
        assert_eq!(masked_memory_use(&copy, mask), Ok(expected));
    }
    m
}

#[test]
fn packed_sign_bits_and_implicit_address() {
    for mode in [16, 32, 64] {
        let store = read(mode, &[0x0f, 0xf7, 0xd3]);
        let m = verify(&store, 8, 0x181, 0x81);
        assert_eq!(m.access, Access::ConditionalWrite);
        assert_eq!(m.address_bits, mode as u8);
        let di = match mode {
            16 => R::DI,
            32 => R::EDI,
            _ => R::RDI,
        };
        assert_eq!(
            m.virtual_address(0, |r, _, _| match r {
                R::DS => Some(20),
                r if r == di => Some(10),
                _ => None,
            }),
            Ok(30)
        );
        assert_eq!(
            m.effective_address(1, |_, _, _| Some(0)),
            Err(Error::Operand)
        );
    }
    let store = read(64, &[0x64, 0xc5, 0xf9, 0xf7, 0xd3]);
    assert_eq!(verify(&store, 8, 1 << 15, 1 << 15).segment, Some(R::FS));
    verify(&read(64, &fixture::hex("c462092c10")), 32, 0xfa, 10);
    verify(&read(64, &fixture::hex("c462898c10")), 64, 0xfa, 2);
}

#[test]
fn vsib_lane_count_accounts_for_both_widths() {
    for (hex, data, index, active) in [
        ("67c4e2cd9054a101", 64, 32, 15),
        ("67c4226d934cc500", 32, 64, 15),
        ("62f2fd0b9054a101", 64, 32, 3),
        ("62427d43a15c8f01", 32, 64, 255),
        ("6242fd43a25c8f01", 64, 32, 255),
    ] {
        let raw = fixture::hex(hex);
        let i = read(64, &raw);
        assert_eq!(verify(&i, data, u64::MAX, active).vsib_bits, index);
        verify(&i, data, 0, 0);
        verify(&i, data, active + 1, 0);
    }
    let raw = fixture::hex("62f2fd0b9054a101");
    let i = read(64, &raw);
    let m = verify(&i, 64, 6, 2);
    // rcx + xmm4.i32[1] * 4 + 8. Lanes 2 and 3 cannot participate.
    assert_eq!(
        m.virtual_address(1, |r, j, w| match (r, j, w) {
            (R::DS, 0, 0) => Some(0),
            (R::RCX, 0, 0) => Some(0x100),
            (r, 1, 32) if r == R::xmm(4).unwrap() => Some(0xffff_fffe),
            _ => None,
        }),
        Ok(0x100)
    );
}

#[test]
fn sparse_data_selection() {
    for (hex, bits, mask, active) in [
        ("62f14c9d585001", 32, 8, 1),
        ("62f14c9d585001", 32, 16, 0), // m32 broadcast
        ("62f17e8b105001", 32, 2, 0),
        ("62f17e8b105001", 32, 1, 1),    // scalar
        ("62f27dab1a5001", 32, 0x90, 9), // repeated m128
        ("62f2fdcb885001", 64, 0x84, 3),
        ("62f2fd4b8b5001", 64, 0x84, 3), // expand, compress
        ("62f27d4b635001", 8, 1 << 63, 1),
        ("62f27d4b635001", 8, u64::MAX, u64::MAX),
        ("62f17fcb6f5001", 8, 1 << 63, 1 << 63),
        ("62d24d0b8f5001", 8, 0x8100, 0x8100), // bit shuffle
        ("62d3cd0bce5001a5", 64, 0x100, 2),
        ("62d3cd1bce5001a5", 64, 0x100, 1), // GFNI matrices
        ("62f24f0b725001", 32, 0xf0, 0),    // BF16 upper half comes from a register
        ("62f24f4b525001", 32, 1 << 15, 15),
        ("62f24f0b9b5001", 32, 2, 0), // four-input dot products
    ] {
        let raw = fixture::hex(hex);
        let i = read(64, &raw);
        verify(&i, bits, mask, active);
        verify(&i, bits, 0, 0);
    }
}

#[test]
fn availability_and_rejections() {
    for hex in ["90", "62f14c08585001", "62f14c8d58d0"] {
        assert_eq!(
            masked_memory_use(&read(64, &fixture::hex(hex)), 0),
            Err(Error::Unsupported)
        );
    }
    let raw = fixture::hex("62f14c9d585001");
    let mut i = read(64, &raw);
    let expected = masked_memory_use(&i, 8).unwrap();
    i.mnemonic = "";
    assert_eq!(masked_memory_use(&i, 8), Ok(expected));
    let unavailable = DEFAULT.with_extensions_hi(0).with_options(0);
    let (disabled, _) = decode_fields(unavailable, &raw, 0, true).unwrap();
    assert!(!disabled.available);
    assert_eq!(masked_memory_use(&disabled, 0), Err(Error::Profile));
    i.profile = unavailable;
    assert_eq!(masked_memory_use(&i, 0), Err(Error::Profile));
    i.profile = DEFAULT;
    let Operand::Mem(ref mut m) = i.operands[2] else {
        panic!()
    };
    m.width = 128;
    assert_eq!(masked_memory_use(&i, 1), Err(Error::Operand));
    let mut store = read(64, &[0x62, 0xf2, 0xfd, 0x4b, 0x8b, 0x50, 1]);
    store.modifiers |= ZEROING;
    assert_eq!(masked_memory_use(&store, 0), Err(Error::Operand));
}
