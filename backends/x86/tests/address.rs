//! Address arithmetic uses data supplied by the caller, with no machine state.
use varcha_core::{Error, Memory, Profile};
use varcha_x86::{Register as R, *};

fn first(p: Profile, bytes: &[u8], ip: u64) -> MemoryUse {
    let (i, _) = decode_fields(p, bytes, ip, true).unwrap();
    let mut result = None;
    usage(&i, |entry| {
        if let Usage::Memory(m) = entry {
            result.get_or_insert(m);
        }
    })
    .unwrap();
    result.unwrap()
}

#[test]
fn effective_offset_wraps_before_segment_addition() {
    // mov eax, fs:[ebx + edx*4 - 8]
    let m = first(DEFAULT, &[0x64, 0x67, 0x8b, 0x44, 0x93, 0xf8], 0);
    let mut requests = Vec::new();
    let values = |r, lane, bits| {
        assert_eq!((lane, bits), (0, 0));
        match r {
            R::EBX => Some(0xffff_fffc),
            R::EDX => Some(4),
            R::FS => Some(0x7fff_0000_0000),
            _ => None,
        }
    };
    assert_eq!(m.effective_address(0, values), Ok(4));
    let address = m.virtual_address(0, |r, lane, bits| {
        requests.push(r);
        values(r, lane, bits)
    });
    assert_eq!(address, Ok(0x7fff_0000_0004));
    assert_eq!(requests, [R::EBX, R::EDX, R::FS]);
    for missing in requests {
        assert_eq!(
            m.virtual_address(0, |r, l, b| if r == missing {
                None
            } else {
                values(r, l, b)
            }),
            Err(Error::Context)
        );
    }
    assert_eq!(m.virtual_address(1, values), Err(Error::Operand));

    let p = Profile {
        mode: 16,
        ..DEFAULT
    };
    let m = first(p, &[0x01, 0x0b], 0);
    assert_eq!(
        m.virtual_address(0, |r, _, _| match r {
            R::BP => Some(0xfff0),
            R::DI => Some(0x18),
            R::SS => Some(0x10000),
            _ => None,
        }),
        Ok(0x10008)
    );
}

#[test]
fn resolved_targets_and_byte_indices() {
    for (bytes, ip, expected) in [
        (&[0x8b, 5, 0xfc, 0xff, 0xff, 0xff][..], 0x1000, 0x1002),
        (&[0x67, 0x8b, 5, 0x10, 0, 0, 0], 0xffff_ffff_ffff_fff0, 7),
    ] {
        let m = first(DEFAULT, bytes, ip);
        assert_eq!(
            m.effective_address(0, |_, _, _| panic!("resolved")),
            Ok(expected)
        );
        assert_eq!(
            m.virtual_address(0, |reg, _, _| (reg == R::DS).then_some(0)),
            Ok(expected)
        );
    }
    let xlat = first(DEFAULT, &[0xd7], 0);
    assert_eq!(
        xlat.effective_address(0, |reg, _, _| match reg {
            R::RBX => Some(u64::MAX - 2),
            R::AL => Some(0xffff_ff08),
            _ => None,
        }),
        Ok(5)
    );
}

#[test]
fn vsib_sign_extension_lane_bounds_and_scale() {
    let mut m = first(
        DEFAULT,
        &[0x62, 0xf2, 0x7d, 9, 0xa0, 0x34, 0xcd, 0, 0, 0, 0],
        0,
    );
    assert_eq!(m.vsib_bits, 32);
    let xmm1 = R::xmm(1).unwrap();
    let lane = |r, n, bits| ((r, n, bits) == (xmm1, 3, 32)).then_some(0xa123_0000_ffff_fffe);
    assert_eq!(m.effective_address(3, lane), Ok((-16i64) as u64));
    assert_eq!(m.effective_address(2, lane), Err(Error::Context));
    assert_eq!(m.effective_address(4, lane), Err(Error::Operand));
    m.vsib_bits = 64;
    assert_eq!(
        m.effective_address(2, |_, _, _| Some(0)),
        Err(Error::Operand)
    );
    assert_eq!(
        m.effective_address(1, |_, _, _| Some(0x1_0000_0000)),
        Ok(0x8_0000_0000)
    );
    m.address_bits = 32;
    assert_eq!(m.effective_address(1, |_, _, _| Some(0x1_0000_0000)), Ok(0));
    m.vsib_bits = 16;
    assert_eq!(
        m.effective_address(0, |_, _, _| Some(0)),
        Err(Error::Operand)
    );
}

#[test]
fn mib_pointer_is_read_separately_from_the_address() {
    let p = Profile {
        extensions_hi: DEFAULT.extensions_hi | MPX,
        ..DEFAULT
    };
    for op in [0x1a, 0x1b] {
        let bytes = [0x0f, op, 0x8c, 0xf2, 0x78, 0x56, 0x34, 0x12];
        let (i, _) = decode_fields(p, &bytes, 0, true).unwrap();
        let mut pointer_read = false;
        let mut address = None;
        let summary = usage(&i, |entry| match entry {
            Usage::Register(r) if r.register == R::RSI => {
                assert_eq!(r.access, Access::Read);
                pointer_read = true;
            }
            Usage::Memory(m) => address = Some(m),
            _ => (),
        })
        .unwrap();
        assert!(pointer_read);
        assert_ne!(summary.unknown & UNKNOWN_MEMORY, 0);
        let m = address.unwrap();
        assert_eq!(m.memory.index, 0);
        assert_eq!(
            m.effective_address(0, |r, _, _| (r == R::RDX).then_some(0x1000)),
            Ok(0x1234_6678)
        );
    }
}

#[cfg(feature = "encode")]
#[test]
fn reversed_word_pairs_preserve_default_ss_and_zero_scale_means_one() {
    use varcha_core::Operand;
    let p = Profile {
        mode: 16,
        ..DEFAULT
    };
    for base in [0, R::SI.id(), R::DI.id()] {
        let expected = 0x10000 + 4 + if base != 0 { 8 } else { 0 };
        let m = Memory {
            base,
            index: R::BP.id(),
            scale: 0,
            width: 16,
            ..Memory::default()
        };
        let i = mov(p, R::AX.operand(), Operand::Mem(m)).unwrap();
        let mut bytes = [0; 15];
        let n = encode(&i, 0, &mut bytes).unwrap();
        let decoded = first(p, &bytes[..n], 0);
        let mut original = None;
        usage(&i, |entry| {
            if let Usage::Memory(u) = entry {
                original = Some(u)
            }
        })
        .unwrap();
        for m in [original.unwrap(), decoded] {
            assert_eq!(m.segment, Some(R::SS));
            assert_eq!(
                m.virtual_address(0, |r, _, _| match r {
                    R::BP => Some(4),
                    R::SI | R::DI => Some(8),
                    R::SS => Some(0x10000),
                    _ => None,
                }),
                Ok(expected)
            );
        }
    }
}

#[test]
fn undocumented_knights_corner_form_keeps_its_encoded_vsib() {
    let p = DEFAULT.with_extensions_hi(DEFAULT.extensions_hi | KNC);
    let bytes = [0x62, 0xf2, 0x79, 0x0b, 0xb0, 0x54, 0xa1, 1];
    let m = first(p, &bytes, 0);
    assert_eq!(
        (m.access, m.vsib_bits, m.segment),
        (Access::Address, 32, None)
    );
    assert_eq!(
        m.effective_address(0, |r, n, bits| match (r, n, bits) {
            (R::RCX, 0, 0) => Some(12),
            (v, 0, 32) if v == R::zmm(4).unwrap() => Some(0xffff_ffff),
            _ => None,
        }),
        Ok(12)
    );
}

#[test]
fn rejects_inconsistent_expressions() {
    let m = R::RAX.memory(0, 32);
    for (mem, bits, vsib, seg) in [
        (m, 8, 0, None),
        (m, 32, 0, None),
        (Memory { scale: 3, ..m }, 64, 0, None),
        (
            Memory {
                target: Some(10),
                scale: 2,
                ..Memory::default()
            },
            64,
            0,
            None,
        ),
        (m, 64, 0, Some(R::RBX)),
        (m, 64, 32, None),
        (
            Memory {
                target: Some(10),
                ..m
            },
            64,
            0,
            None,
        ),
        (
            Memory {
                index: R::RCX.id(),
                scale: 3,
                ..m
            },
            64,
            0,
            None,
        ),
        (
            Memory {
                index: R::RCX.id(),
                ..m
            },
            64,
            32,
            None,
        ),
        (
            Memory {
                index: R::xmm(0).unwrap().id(),
                ..m
            },
            64,
            0,
            None,
        ),
        (R::FS.memory(0, 8), 64, 0, None),
    ] {
        assert_eq!(
            virtual_address(mem, bits, vsib, seg, 0, |_, _, _| panic!(
                "invalid expression requested data"
            )),
            Err(Error::Operand)
        );
    }
}
