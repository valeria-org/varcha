//! LLVM MC examples and independent checks of vector-address effects.
use varcha_arm::{
    sve::{self, Address, Extend, Policy},
    *,
};
use varcha_core::{Error, Instruction, Memory, Operand::Mem, Profile, State};

const FULL: Profile = A64.with_options(SVE2);

fn one(bytes: &[u8]) -> Instruction<'_> {
    let i = decode(FULL, bytes, 0, State::default(), true).unwrap().0;
    assert!(i.available);
    assert_eq!(i.bytes, bytes);
    assert_eq!(check_move(&i), Ok(()));
    #[cfg(feature = "encode")]
    {
        let mut b = [0; 4];
        assert_eq!(encode(&i, 0x1000, &mut []), Err(Error::Capacity(4)));
        assert_eq!(encode(&i, 0x1000, &mut b), Ok(4));
        assert_eq!(b, bytes);
    }
    i
}

fn address(i: &Instruction<'_>) -> Memory {
    let Mem(m) = i.operands[2] else {
        panic!("expected a three-operand transfer")
    };
    m
}

#[test]
fn vector_offsets_and_first_fault() {
    let i = one(&[0x61, 0x48, 0x24, 0x85]);
    assert_eq!(i.mnemonic, "ld1w");
    assert_eq!(i.modifiers, SCALABLE | INDEXED);
    assert_eq!(
        address(&i),
        Memory {
            base: 35,
            index: 100,
            scale: 4,
            width: 32,
            ..Default::default()
        }
    );
    let f = sve::info(&i).unwrap();
    assert_eq!(f.address, Address::VectorOffset);
    assert_eq!(f.address_bits, 32);
    assert_eq!(f.extend, Extend::Uxtw);
    assert_eq!(f.vector_read, 1 << 4);
    assert_eq!(f.vector_written, 1 << 1);
    assert_eq!(f.gpr_read, 1 << 3);
    assert_eq!(f.predicate_read, 1 << 2);
    assert_eq!(f.policy, Policy::Zero);
    assert!(!f.ffr_read && !f.ffr_written && !f.first_fault);
    assert_eq!(f.footprint(512), None);
    assert_eq!(f.transfer_bytes(512), Some(64));
    let first = one(&[0xe6, 0x24, 0xe8, 0xc4]);
    let f = sve::info(&first).unwrap();
    assert_eq!(f.address_bits, 64);
    assert_eq!(f.extend, Extend::Sxtw);
    assert_eq!(f.memory_bits, 16);
    assert_eq!(address(&first).scale, 2);
    assert!(f.ffr_read && f.ffr_written && f.first_fault);
    assert!(f.signed_load);
    assert_eq!(f.vector_read, 1 << 6 | 1 << 8);
    assert_eq!(f.vector_written, 1 << 6);
    assert_eq!(f.gpr_read, 1 << 7);
    assert_eq!(first.effects.reads, 7);
    assert_eq!(f.footprint(512), None);
    assert_eq!(f.transfer_bytes(512), Some(16));
    assert_eq!(f.transfer_bytes(128), Some(4));
    assert_eq!(f.transfer_bytes(192), None);
    // Offset sign extension and data sign extension are independent.
    let f = sve::info(&one(&[0xff, 0x5b, 0x40, 0x84])).unwrap();
    assert_eq!(f.gpr_read, 1 << 31);
    assert_eq!(f.extend, Extend::Sxtw);
    assert!(!f.signed_load);
    let f = sve::info(&one(&[0x40, 0x3d, 0, 0xc5])).unwrap();
    assert!(f.signed_load);
    assert_eq!(f.extend, Extend::Uxtw);
    assert_eq!(f.vector_read, 1);
    assert_eq!(f.vector_written, 1);
}

#[test]
fn vector_bases_and_stores() {
    let store = one(&[0xa2, 0xac, 0x7f, 0xe4]);
    assert_eq!(store.modifiers, SCALABLE);
    assert_eq!(store.effects.reads, 3);
    assert_eq!(store.effects.writes, 4);
    assert_eq!(
        address(&store),
        Memory {
            base: 101,
            displacement: 31,
            width: 8,
            ..Default::default()
        }
    );
    let f = sve::info(&store).unwrap();
    assert_eq!(f.address, Address::VectorBase);
    assert_eq!(f.vector_read, 1 << 2 | 1 << 5);
    assert_eq!(f.vector_written, 0);
    assert_eq!(f.gpr_read, 0);
    assert_eq!(f.policy, Policy::Filter);
    assert_eq!(f.predicate_read, 1 << 3);
    assert_eq!(f.transfer_bytes(256), Some(8));
    assert_eq!(f.byte_offset(256, 31), None);
    let first = one(&[0x22, 0xf4, 0xbf, 0xc5]);
    assert_eq!(address(&first).displacement, 248);
    let f = sve::info(&first).unwrap();
    assert_eq!(f.address_bits, 64);
    assert!(f.first_fault);
    assert_eq!(f.vector_read, 1 << 1 | 1 << 2);
    assert_eq!(f.transfer_bytes(2048), Some(256));
    let raw = one(&[0x8b, 0xa9, 0xa3, 0xe5]);
    let f = sve::info(&raw).unwrap();
    assert_eq!(f.extend, Extend::None);
    assert_eq!(f.gpr_read, 1 << 12);
    assert_eq!(f.vector_read, 1 << 3 | 1 << 11);
    assert_eq!(address(&raw).scale, 8);
}

#[test]
fn non_temporal_and_contiguous() {
    let nt = one(&[0x61, 0xa8, 4, 0x85]);
    let f = sve::info(&nt).unwrap();
    assert_eq!(nt.modifiers, SCALABLE | INDEXED);
    assert_eq!(
        address(&nt),
        Memory {
            base: 99,
            index: 36,
            scale: 1,
            width: 32,
            ..Default::default()
        }
    );
    assert_eq!(f.address, Address::VectorScalar);
    assert!(f.non_temporal);
    assert!(!f.first_fault && !f.ffr_read && !f.ffr_written);
    assert_eq!(f.feature, SVE2);
    assert_eq!(f.gpr_read, 16);
    assert_eq!(f.vector_read, 8);
    let disabled = decode(A64.with_options(SVE), nt.bytes, 0, State::default(), true)
        .unwrap()
        .0;
    assert!(!disabled.available);
    assert_eq!(sve::info(&disabled), Some(f));
    #[cfg(feature = "encode")]
    assert_eq!(encode(&disabled, 0, &mut []), Err(Error::Profile));
    let zr = one(&[0xe0, 0x3f, 0x9f, 0xe5]);
    assert_eq!(address(&zr).index, XZR);
    let f = sve::info(&zr).unwrap();
    assert_eq!(f.gpr_read, 0);
    assert_eq!(f.vector_read, 1 << 31 | 1);
    let cont = sve::info(&one(&[0x00, 0xe0, 0x00, 0xa4])).unwrap();
    assert!(cont.non_temporal);
    assert_eq!(cont.feature, SVE);
    assert_eq!(cont.address_bits, 0);
    assert_eq!(cont.transfer_bytes(512), cont.footprint(512));
    assert_eq!(cont.footprint(512), Some(64));
    let ext = sve::info(&one(&[0xff, 0xbf, 0x88, 0xa4])).unwrap();
    assert!(ext.signed_load);
    assert!(!ext.non_temporal);
    assert_eq!(ext.transfer_bytes(512), Some(32));
    let group = sve::info(&one(&[0x3e, 0xf1, 0xf8, 0xe4])).unwrap();
    assert_eq!(group.transfer_bytes(2048), Some(1024));
    assert_eq!(group.transfer_bytes(2048), group.footprint(2048));
}

#[test]
fn reserved_and_truncated() {
    // Reserved equal-width sign extension, invalid scatter lane width
    // and byte-scaled vector offsets in the neighboring hint space.
    for word in [0x8500_0041u32, 0xc580_0041, 0xe5c0_8041, 0xe420_a041] {
        assert!(decode(FULL, &word.to_le_bytes(), 0, State::default(), true).is_err());
    }
    let bytes = [0xe6, 0x24, 0xe8, 0xc4];
    for n in 0..4 {
        assert_eq!(
            decode(FULL, &bytes[..n], 0, State::default(), false),
            Err(Error::NeedMore(4 - n))
        );
        assert_eq!(
            decode(FULL, &bytes[..n], 0, State::default(), true),
            Err(Error::Truncated)
        );
    }
}

#[cfg(feature = "asm")]
#[test]
fn all_typed_arrangements() {
    use sve::{Element::*, VectorAddress::*, assemble, p, z};
    let mut ids = std::collections::BTreeSet::new();
    let mut loads = 0;
    let mut stores = 0;
    let mut firsts = 0;
    let modes = [
        Immediate,
        Scalar,
        Offset {
            extend: Extend::None,
            scaled: false,
        },
        Offset {
            extend: Extend::None,
            scaled: true,
        },
        Offset {
            extend: Extend::Uxtw,
            scaled: false,
        },
        Offset {
            extend: Extend::Uxtw,
            scaled: true,
        },
        Offset {
            extend: Extend::Sxtw,
            scaled: false,
        },
        Offset {
            extend: Extend::Sxtw,
            scaled: true,
        },
    ];
    for elem in [B, H, S, D] {
        for mem in [B, H, S, D] {
            for mode in modes {
                let mut m = Memory {
                    width: 8 << mem as u8,
                    ..Default::default()
                };
                match mode {
                    Immediate => {
                        m.base = 99;
                        m.displacement = 31 << mem as u8;
                    }
                    Scalar => {
                        m.base = 99;
                        m.index = 36;
                        m.scale = 1;
                    }
                    Offset { scaled, .. } => {
                        m.base = 35;
                        m.index = 100;
                        m.scale = if scaled { 1 << mem as u8 } else { 1 };
                    }
                }
                for (load, signed, first) in [
                    (true, false, false),
                    (true, false, true),
                    (true, true, false),
                    (true, true, true),
                    (false, false, false),
                ] {
                    let selected = if load {
                        elem.gather(mem, mode, signed, first)
                    } else {
                        elem.scatter(mem, mode)
                    };
                    let valid = matches!(elem, S | D)
                        && mem as u8 <= elem as u8
                        && (!signed || mem != elem)
                        && !(first && mode == Scalar)
                        && !(matches!(
                            mode,
                            Offset {
                                extend: Extend::None,
                                ..
                            }
                        ) && elem != D)
                        && !(matches!(mode, Offset { scaled: true, .. }) && mem == B);
                    assert_eq!(selected.is_ok(), valid);
                    let Ok(op) = selected else { continue };
                    assert!(ids.insert(op.code()));
                    loads += usize::from(load);
                    stores += usize::from(!load);
                    firsts += usize::from(first);
                    let args = [z(1).unwrap(), p(2).unwrap(), Mem(m)];
                    let i = assemble(FULL, 0x1000, op, &args).unwrap();
                    assert_eq!(i.operands(), args);
                    let f = sve::info(&i).unwrap();
                    assert_eq!(f.first_fault, first);
                    assert_eq!(f.non_temporal, mode == Scalar);
                    assert_eq!(f.signed_load, signed);
                    assert_eq!(f.address_bits, 8 << elem as u8);
                    assert_eq!(f.memory_bits, m.width);
                    assert_eq!(f.transfer_bytes(128), Some((16 >> elem as u8) << mem as u8));
                    assert_eq!(f.footprint(128), None);
                    assert_eq!(f.ffr_read, first);
                    assert_eq!(f.ffr_written, first);
                    assert_eq!(f.gpr_written, 0);
                    assert_eq!(f.vector_written, if load { 2 } else { 0 });
                    let mut out = [0; 4];
                    encode(&i, 0x2000, &mut out).unwrap();
                    let round = one(&out);
                    assert_eq!(sve::info(&round), Some(f));
                    assert_eq!(sve::Op::of(&round), Some(op));
                }
            }
        }
    }
    assert_eq!((ids.len(), loads, stores, firsts), (185, 140, 45, 64));
}

#[cfg(feature = "encode")]
#[test]
fn edits_and_classes() {
    let mut raw = [0xaa; 4];
    let mut i = one(&[0x22, 0xf4, 0xbf, 0xc5]);
    for (n, error) in [
        (-8, Error::Range),
        (1, Error::Alignment),
        (249, Error::Range),
        (i64::MAX, Error::Range),
    ] {
        let mut m = address(&i);
        m.displacement = n;
        i.operands[2] = Mem(m);
        assert_eq!(encode(&i, 0, &mut raw), Err(error));
    }
    let mut i = one(&[0xe6, 0x24, 0xe8, 0xc4]);
    let m = address(&i);
    for bad in [
        Memory { scale: 1, ..m },
        Memory { width: 32, ..m },
        Memory { base: 99, ..m },
        Memory { base: XZR, ..m },
        Memory { index: 36, ..m },
        Memory { index: 128, ..m },
        Memory {
            target: Some(0),
            ..m
        },
        Memory {
            displacement: 1,
            ..m
        },
    ] {
        i.operands[2] = Mem(bad);
        assert_eq!(encode(&i, 0, &mut raw), Err(Error::Operand));
    }
    assert_eq!(raw, [0xaa; 4]);
    i.operands[2] = Mem(Memory {
        base: SP,
        index: 127,
        ..m
    });
    assert_eq!(encode(&i, 0, &mut raw), Ok(4));
    assert_eq!(raw, [0xe6, 0x27, 0xff, 0xc4]);
}

#[cfg(feature = "format")]
#[test]
fn semantic_parts() {
    use varcha_core::printing::{Printer, Role};
    for (bytes, expected) in [
        (
            [0xe6, 0x24, 0xe8, 0xc4],
            "ldff1sh {z6.d}, p1/z, [x7, z8.d, sxtw #1]",
        ),
        ([0xa2, 0xac, 0x7f, 0xe4], "st1b {z2.s}, p3, [z5.s, #31]"),
        ([0xe0, 0x3f, 0x9f, 0xe5], "stnt1d {z0.d}, p7, [z31.d]"),
    ] {
        let mut out = String::new();
        let mut parts = vec![];
        render(
            &one(&bytes),
            &mut Printer::new(
                &mut out,
                Default::default(),
                None,
                Some(&mut |part| parts.push(part)),
            ),
        )
        .unwrap();
        assert_eq!(out, expected);
        let bracket = out.find('[').unwrap();
        for part in parts.into_iter().filter(|p| {
            p.offset > bracket
                && matches!(
                    p.role,
                    Role::Register | Role::Immediate | Role::Displacement
                )
        }) {
            assert_eq!(part.operand, Some(2));
        }
    }
}
