//! LLVM MC 21.1.0 examples with independently stated footprints and register roles.
#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use varcha_arm::{
    sve::{
        self, Address,
        Element::*,
        Extend, Policy,
        mem::{self, PrefetchAddress as Hint, Transfer},
    },
    *,
};
use varcha_core::{
    Error, Instruction,
    Operand::{Imm, Mem, Reg},
    Profile, State,
};

const FULL: Profile = A64.with_options(SVE2 | F64MM).with_extensions(ext::SVE2P1);

fn one(bytes: &[u8; 4]) -> Instruction<'_> {
    let (i, state) = decode(FULL, bytes, 0, State::default(), true).unwrap();
    assert!(i.available);
    assert_eq!(i.bytes, bytes);
    assert_eq!(state, State::default());
    i
}

#[test]
fn hints() {
    let p = one(&[0xe4, 0x6f, 0xe0, 0x85]);
    let s = sve::info(&p).unwrap();
    assert_eq!(p.mnemonic, "prfd");
    assert_eq!((p.effects.reads, p.effects.writes), (2, 0));
    assert_eq!(
        (s.prefetch, s.registers, s.policy),
        (Some(4), 0, Policy::Filter)
    );
    assert_eq!(
        (s.gpr_read, s.predicate_read, s.memory_bits),
        (1 << 31, 8, 64)
    );
    assert_eq!(s.address, Address::Scaled);
    let [Imm(4), Reg(131), Mem(m)] = p.operands() else {
        panic!()
    };
    assert_eq!((m.base, m.displacement), (SP, -32));
    assert_eq!(s.byte_offset(384, m.displacement), Some(-1536));
    assert_eq!(s.transfer_bytes(384), Some(0));
    assert_eq!(s.footprint(384), None);

    let i = one(&[0xa9, 0x5f, 0x76, 0xc4]);
    let s = sve::info(&i).unwrap();
    assert_eq!(s.prefetch, Some(9));
    assert!(s.non_temporal);
    assert_eq!(
        (
            s.vector_read,
            s.vector_written,
            s.gpr_read,
            s.predicate_read
        ),
        (1 << 22, 0, 1 << 29, 128)
    );
    assert_eq!(
        (s.address, s.address_bits, s.extend),
        (Address::VectorOffset, 64, Extend::Sxtw)
    );
    let Mem(m) = i.operands[2] else { panic!() };
    assert_eq!((m.base, m.index, m.scale, m.width), (61, 118, 4, 32));
    let i = one(&[0xef, 0xfb, 0x9f, 0x84]);
    let s = sve::info(&i).unwrap();
    assert_eq!(s.prefetch, Some(15));
    assert_eq!(
        (s.address, s.address_bits, s.vector_read, s.gpr_read),
        (Address::VectorBase, 32, 1 << 31, 0)
    );
    let Mem(m) = i.operands[2] else { panic!() };
    assert_eq!(m.displacement, 62);
    let b = sve::info(&one(&[0xe6, 0xc3, 0x13, 0x84])).unwrap();
    assert_eq!(
        (b.prefetch, b.address, b.gpr_read),
        (Some(6), Address::Scalar, 1 << 31 | 1 << 19)
    );
}

#[test]
fn replication() {
    let i = one(&[0xfd, 0x87, 0xff, 0x84]);
    let s = sve::info(&i).unwrap();
    assert_eq!(
        (
            s.replicate_bytes,
            s.element_bits[0],
            s.memory_bits,
            s.address
        ),
        (4, 64, 32, Address::Immediate)
    );
    assert!(s.signed_load);
    assert_eq!(s.transfer_bytes(2048), Some(4));
    assert_eq!(s.byte_offset(2048, 252), None);
    let Mem(m) = i.operands[2] else { panic!() };
    assert_eq!((m.base, m.displacement, m.width), (SP, 252, 32));
    let i = one(&[0x20, 0x28, 0xa8, 0xa4]);
    let s = sve::info(&i).unwrap();
    assert_eq!(s.feature, SVE | F64MM);
    assert_eq!(
        (s.replicate_bytes, s.footprint(256), s.transfer_bytes(128)),
        (32, Some(32), None)
    );
    let Mem(m) = i.operands[2] else { panic!() };
    assert_eq!(m.displacement, -256);
    let i = one(&[0xff, 0x0f, 0x9e, 0xa5]);
    let s = sve::info(&i).unwrap();
    assert_eq!(
        (s.replicate_bytes, s.address, s.footprint(128)),
        (16, Address::Scalar, Some(16))
    );
    assert_eq!(
        (s.gpr_read, s.predicate_read, s.vector_written),
        (3 << 30, 8, 1 << 31)
    );
    let Mem(m) = i.operands[2] else { panic!() };
    assert_eq!((m.index, m.scale, m.width), (62, 8, 64));
}

#[test]
fn quadword_lanes_and_lists() {
    let i = one(&[0xff, 0x37, 0x18, 0xa5]);
    let s = sve::info(&i).unwrap();
    assert_eq!(
        (s.element_bits, s.memory_bits, s.divisor),
        ([128, 0, 0, 0], 32, 4)
    );
    assert_eq!(
        (s.transfer_bytes(512), s.byte_offset(512, -8)),
        (Some(16), Some(-128))
    );
    let i = one(&[0xe2, 0x44, 0xcb, 0xe5]);
    let s = sve::info(&i).unwrap();
    assert_eq!(
        (s.divisor, s.vector_read, s.gpr_read, s.memory_bits),
        (2, 4, 1 << 7 | 1 << 11, 64)
    );
    assert_eq!((i.effects.reads, i.effects.writes), (3, 4));

    let i = one(&[0xfe, 0xff, 0x98, 0xa5]);
    let s = sve::info(&i).unwrap();
    assert_eq!((s.feature, s.extensions), (SVE2, ext::SVE2P1));
    assert_eq!(
        (s.streaming_feature, s.streaming_extensions),
        (SME2, ext::SME2P1)
    );
    assert_eq!(
        (s.registers, s.vector_written, s.memory_bits),
        (4, 0xc0000003, 128)
    );
    assert_eq!(s.byte_offset(384, -32), Some(-1536));
    assert_eq!(s.transfer_bytes(384), Some(192));
    assert_eq!(i.operands[1], Imm(4));
    assert_eq!((i.effects.reads, i.effects.writes), (12, 1));
    let i = one(&[0x3f, 0x10, 0xa5, 0xe4]);
    let s = sve::info(&i).unwrap();
    assert_eq!(
        (s.registers, s.vector_read, s.memory_bits),
        (3, 0x80000003, 128)
    );
    let Mem(m) = i.operands[3] else { panic!() };
    assert_eq!((m.base, m.index, m.scale), (33, 37, 16));
    assert_eq!((i.effects.reads, i.effects.writes), (5, 8));
}

#[test]
fn quadword_vector_addresses() {
    let i = one(&[0x28, 0xb8, 0x1f, 0xc4]);
    let s = sve::info(&i).unwrap();
    assert_eq!(
        (s.memory_bits, s.address_bits, s.element_bits[0]),
        (128, 64, 128)
    );
    assert_eq!(
        (s.address, s.gpr_read, s.vector_read, s.vector_written),
        (Address::VectorScalar, 0, 2, 256)
    );
    assert!(!s.non_temporal && !s.first_fault);
    assert_eq!((s.transfer_bytes(384), s.footprint(384)), (Some(48), None));
    let Mem(m) = i.operands[2] else { panic!() };
    assert_eq!((m.index, m.base, m.scale), (XZR, 97, 1));
    let i = one(&[0xe8, 0x3b, 0x27, 0xe4]);
    let s = sve::info(&i).unwrap();
    assert_eq!(
        (
            s.gpr_read,
            s.vector_read,
            s.vector_written,
            s.predicate_read
        ),
        (128, 1 << 31 | 256, 0, 64)
    );
}

#[test]
fn profile_and_catalog() {
    let profiles = [
        A64,
        A64.with_options(SVE),
        A64.with_options(SVE2),
        A64.with_options(SME),
        A64.with_options(SME2).with_extensions(ext::SME2P1),
        FULL,
        FULL.with_extensions(ext::SVE2P2),
        FULL.with_extensions(ext::SVE2P3),
        A64.with_options(SME2).with_extensions(ext::SME2P3),
        A64.with_extensions(ext::SVE2P1),
        A64.with_options(SME2).with_extensions(ext::SVE2P1),
    ];
    let mut keys = std::collections::BTreeSet::new();
    let mut totals = [0; 11];
    for transfer in mem::forms() {
        let i = transfer.example().unwrap();
        let shape = mem::Shape::of(&i).unwrap();
        assert_eq!(
            Transfer::named(&i.mnemonic.to_ascii_uppercase(), shape),
            Some(transfer)
        );
        assert_eq!(Transfer::of(&i), Some(transfer));
        assert!(keys.insert(i.code));
        assert!(i.available && i.bytes.is_empty());
        assert_eq!(i.advance, 4);
        let wire = i.code.to_le_bytes();
        for (k, p) in profiles.iter().enumerate() {
            let item = decode(*p, &wire, 0, State::default(), true).unwrap().0;
            totals[k] += usize::from(item.available);
            assert_eq!(sve::info(&i), sve::info(&item));
            #[cfg(feature = "encode")]
            assert_eq!(
                encode(&item, 4, &mut []),
                if item.available {
                    Err(Error::Capacity(4))
                } else {
                    Err(Error::Profile)
                }
            );
        }
        #[cfg(feature = "asm")]
        {
            let m = sve::info(&i).unwrap();
            let Mem(address) = *i.operands().last().unwrap() else {
                panic!()
            };
            let index = (address.index != 0).then_some(address.index);
            assert_eq!(transfer.memory(address.base, index, 0), Ok(address));
            let pg = (m.policy != Policy::None).then_some(0);
            let fresh = transfer.build(i.profile, 0, 0, pg, address).unwrap();
            assert_eq!(fresh, i);
            let mut raw = [0; 4];
            assert_eq!(encode(&fresh, 8, &mut raw), Ok(4));
            assert_eq!(raw, wire);
        }
    }
    assert_eq!(keys.len(), 427);
    assert_eq!(totals, [0, 378, 397, 152, 164, 427, 427, 427, 164, 0, 152]);
    assert!(Transfer::from_code(0x0400_0000).is_none());
    assert!(Transfer::from_code(0xa400_0001).is_none());
    assert_eq!(
        check_profile(A32.with_extensions(ext::SVE2P1)),
        Err(Error::Profile)
    );
}

#[test]
fn reserved_and_short() {
    for w in [
        0x841f_c000u32,
        0xa41f_0000,
        0xa43f_0000,
        0xa51f_8000,
        0xa4bf_8000,
        0xe47f_0000,
        0xe51f_4000,
        0x85c0_0010,
        0xc460_8010,
    ] {
        assert!(
            decode(FULL, &w.to_le_bytes(), 0, State::default(), true).is_err(),
            "{w:08x}"
        );
    }
    for n in 0..4 {
        let b = &[0x28, 0xb8, 0x1f, 0xc4][..n];
        assert_eq!(
            decode(FULL, b, 0, State::default(), false),
            Err(Error::NeedMore(4 - n))
        );
        assert_eq!(
            decode(FULL, b, 0, State::default(), true),
            Err(Error::Truncated)
        );
    }
}

#[test]
fn typed_selection() {
    let mut keys = std::collections::BTreeSet::new();
    for size in [B, H, S, D] {
        for lane in [B, H, S, D] {
            for sign in [false, true] {
                if let Ok(f) = Transfer::replicate(lane, size, sign) {
                    keys.insert(f.code());
                }
            }
        }
        for index in [false, true] {
            for octa in [false, true] {
                keys.insert(Transfer::replicate_block(size, octa, index).code());
            }
        }
        for addr in [
            Hint::Scaled,
            Hint::Scalar,
            Hint::VectorBase(S),
            Hint::VectorBase(D),
        ] {
            keys.insert(Transfer::prefetch(size, addr).unwrap().code());
        }
        for lanes in [S, D] {
            for extend in [Extend::None, Extend::Uxtw, Extend::Sxtw] {
                if let Ok(f) = Transfer::prefetch(size, Hint::Offset { lanes, extend }) {
                    keys.insert(f.code());
                }
            }
        }
    }
    for store in [false, true] {
        keys.insert(Transfer::quad_vector(store).code());
        for index in [false, true] {
            for size in [S, D] {
                keys.insert(Transfer::quad_lanes(size, store, index).unwrap().code());
            }
            for count in 2..=4 {
                keys.insert(Transfer::quad_list(count, store, index).unwrap().code());
            }
        }
    }
    let expected: std::collections::BTreeSet<_> = mem::forms()
        .filter(|f| {
            let d = sve::info(&f.example().unwrap()).unwrap();
            d.replicate_bytes != 0 || d.prefetch.is_some() || d.extensions != 0
        })
        .map(|f| f.code())
        .collect();
    assert_eq!(keys, expected);
    assert_eq!(keys.len(), 90);
    assert_eq!(Transfer::replicate(S, S, true), Err(Error::Operand));
    assert_eq!(Transfer::quad_lanes(B, true, false), Err(Error::Operand));
    assert_eq!(Transfer::quad_list(5, true, false), Err(Error::Operand));
    assert_eq!(
        Transfer::prefetch(B, Hint::VectorBase(B)),
        Err(Error::Operand)
    );
}

#[cfg(feature = "asm")]
#[test]
fn checked_edits() {
    let f = Transfer::prefetch(D, Hint::Scaled).unwrap();
    assert_eq!(f.memory(SP, None, 32), Err(Error::Range));
    let m = f.memory(SP, None, -32).unwrap();
    let mut i = f.build(FULL, 0, 4, Some(3), m).unwrap();
    i.operands[0] = Imm(16);
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Range));
    i.operands[0] = Imm(7);
    let mut b = [0; 4];
    assert_eq!(encode(&i, 8, &mut b), Ok(4));
    assert_eq!(b, [0xe7, 0x6f, 0xe0, 0x85]);
    let f = Transfer::replicate(D, S, true).unwrap();
    assert_eq!(f.memory(32, None, -4), Err(Error::Range));
    assert_eq!(f.memory(32, None, 254), Err(Error::Alignment));
    assert_eq!(f.memory(32, None, 256), Err(Error::Range));
    assert_eq!(f.memory(XZR, None, 0), Err(Error::Operand));
    assert_eq!(f.memory(SP, Some(32), 0), Err(Error::Operand));
    let f = Transfer::quad_list(4, false, false).unwrap();
    assert_eq!(f.memory(SP, None, -28).unwrap().width, 128);
    assert_eq!(f.memory(SP, None, -31), Err(Error::Alignment));
    assert_eq!(f.memory(SP, None, 32), Err(Error::Range));
    let m = f.memory(SP, None, -32).unwrap();
    let mut i = f.build(FULL, 0, 30, Some(7), m).unwrap();
    i.operands[1] = Imm(3);
    assert_eq!(encode(&i, 0, &mut b), Err(Error::Operand));
    assert_eq!(b, [0xe7, 0x6f, 0xe0, 0x85]);
    assert_eq!(f.build(FULL, 0, 30, None, m), Err(Error::Operand));
    assert_eq!(f.build(FULL, 0, 30, Some(8), m), Err(Error::Range));
    assert_eq!(
        f.build(A64.with_options(SVE2), 0, 30, Some(7), m),
        Err(Error::Profile)
    );
    let f = Transfer::quad_list(3, true, true).unwrap();
    assert_eq!(f.memory(32, Some(XZR), 0), Err(Error::Operand));
    assert_eq!(f.memory(32, None, 0), Err(Error::Operand));
    assert_eq!(f.memory(32, Some(97), 0), Err(Error::Operand));
    let f = Transfer::quad_vector(false);
    assert_eq!(f.memory(32, Some(XZR), 0), Err(Error::Operand));
    assert_eq!(f.memory(97, Some(XZR), 0).unwrap().scale, 1);
    let f = Transfer::replicate_block(H, true, false);
    assert_eq!(f.memory(33, None, 224).unwrap().width, 16);
    assert_eq!(f.memory(33, None, -288), Err(Error::Range));
    assert_eq!(f.memory(33, None, 16), Err(Error::Alignment));
}
