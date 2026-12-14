//! Power ISA 3.1C Book II §4.5 and Book III §5.4.1.
use varcha_core::{
    Error, Instruction, Memory,
    Operand::{Imm, Mem, Reg},
    Profile, State,
};
use varcha_power::{
    integer::{self, AtomicFunction as Fc, AtomicOp, atomic_info, effects},
    *,
};

const P9: Profile = PPC64.with_options(POWER9);
fn bytes(p: Profile, w: u32) -> [u8; 4] {
    if p.options & LITTLE_ENDIAN == 0 {
        w.to_be_bytes()
    } else {
        w.to_le_bytes()
    }
}
fn one<'a>(p: Profile, b: &'a [u8]) -> Instruction<'a> {
    let (i, state) = decode(p, b, 0x1000, State::default(), true).unwrap();
    assert_eq!(state, State::default());
    assert_eq!((i.bytes, i.advance), (b, 4));
    let enc = integer::encoding(&i).unwrap();
    assert_eq!(enc.fixed_mask, 0xfc00_07ff);
    assert_eq!(i.code, enc.fixed_bits);
    assert_eq!(enc.operand_masks[0], 0x03e0_0000);
    #[cfg(feature = "encode")]
    {
        let mut out = [0xdd; 4];
        if i.available {
            assert_eq!(encode(&i, 0x2000, &mut []), Err(Error::Capacity(4)));
            assert_eq!(encode(&i, 0x2000, &mut out), Ok(4));
            assert_eq!(out.as_slice(), b);
        } else {
            assert!(encode(&i, 0x2000, &mut out).is_err());
            assert_eq!(out, [0xdd; 4]);
        }
    }
    #[cfg(feature = "asm")]
    {
        let built = integer::from_code(p, i.ip, i.code, i.operands());
        if i.available {
            assert_eq!(built.unwrap(), Instruction { bytes: &[], ..i });
        } else {
            assert!(built.is_err());
        }
    }
    i
}

#[test]
fn guarded_indexed_transfers() {
    // Primary opcode and extended selectors from Book III pp. 1097–1098.
    let rows = [
        (0x7c00_06aa, "lbzcix", 8),
        (0x7c00_066a, "lhzcix", 16),
        (0x7c00_062a, "lwzcix", 32),
        (0x7c00_06ea, "ldcix", 64),
        (0x7c00_07aa, "stbcix", 8),
        (0x7c00_076a, "sthcix", 16),
        (0x7c00_072a, "stwcix", 32),
        (0x7c00_07ea, "stdcix", 64),
    ];
    for base in [PPC32, PPC64] {
        for p in [base, base.with_options(LITTLE_ENDIAN)] {
            for (fixed, name, width) in rows {
                if width == 64 && p.mode == 32 {
                    assert!(matches!(
                        decode(p, &bytes(p, fixed), 0, State::default(), true),
                        Err(Error::Unsupported)
                    ));
                    continue;
                }
                let load = name.starts_with('l');
                for (rt, ra, rb) in [
                    (0u32, 0u32, 0u32),
                    (31, 31, 31),
                    (2, 0, 4),
                    (2, 4, 0),
                    (2, 4, 6),
                ] {
                    let wire = bytes(p, fixed | rt << 21 | ra << 16 | rb << 11);
                    let i = one(p, &wire);
                    assert!(i.available);
                    assert_eq!((i.mnemonic, i.code), (name, fixed));
                    assert_eq!(
                        i.modifiers,
                        CACHE_INHIBITED | if ra == 0 { ZERO_BASE } else { 0 }
                    );
                    assert_eq!(
                        i.operands(),
                        [
                            Reg(rt as u16),
                            Mem(Memory {
                                base: ra as u16,
                                index: rb as u16,
                                scale: 1,
                                width,
                                ..Default::default()
                            })
                        ]
                    );
                    assert_eq!(
                        (i.effects.reads, i.effects.writes),
                        if load { (2, 1) } else { (1, 2) }
                    );
                    let e = effects(&i).unwrap();
                    let address = (1 << rb) | if ra == 0 { 0 } else { 1 << ra };
                    assert_eq!(e.gpr_read, address | if load { 0 } else { 1 << rt });
                    assert_eq!(e.gpr_written, if load { 1 << rt } else { 0 });
                    assert_eq!(atomic_info(&i), None);
                    let enc = integer::encoding(&i).unwrap();
                    assert_eq!(enc.operand_masks[1], 0x001f_f800);
                    #[cfg(feature = "asm")]
                    {
                        use integer::IndexedOp::*;
                        let op = match name {
                            "lbzcix" => Lbzcix,
                            "lhzcix" => Lhzcix,
                            "lwzcix" => Lwzcix,
                            "ldcix" => Ldcix,
                            "stbcix" => Stbcix,
                            "sthcix" => Sthcix,
                            "stwcix" => Stwcix,
                            "stdcix" => Stdcix,
                            _ => unreachable!(),
                        };
                        let made =
                            integer::indexed(p, i.ip, op, rt as u8, ra as u8, rb as u8, false)
                                .unwrap();
                        assert_eq!(made, Instruction { bytes: &[], ..i });
                        assert!(integer::indexed(p, 0, op, 1, 2, 3, true).is_err());
                    }
                }
                assert!(matches!(
                    decode(p, &bytes(p, fixed | 1), 0, State::default(), true),
                    Err(Error::Invalid)
                ));
            }
        }
    }
}

#[test]
fn odd_targets_and_function_meanings() {
    // Book II p. 1009 allows RT=31, RT=RA and wrapping RT+1/RT+2.
    // LLVM 23.1.5's assembler instead enforces even RT on both LATs.
    let i = one(P9, &[0x7f, 0xff, 0x84, 0x8c]); // lwat r31,r31,16
    let a = atomic_info(&i).unwrap();
    assert_eq!(
        (a.function, a.implicit_read),
        (Fc::CompareAndSwapNotEqual, 3)
    );
    assert_eq!(effects(&i).unwrap().gpr_read, 0x8000_0003);
    assert_eq!(effects(&i).unwrap().gpr_written, 0x8000_0000);
    let j = one(P9, &[0x7f, 0xe0, 0x04, 0xcc]); // ldat r31,0,0
    assert_eq!(effects(&j).unwrap().gpr_read, 1);
    let load = one(P9, &[0x7c, 0x60, 0xc4, 0xcc]); // ldat r3,0,24
    let store = one(P9, &[0x7c, 0x60, 0xc5, 0xcc]); // stdat r3,0,24
    assert_eq!(atomic_info(&load).unwrap().function, Fc::IncrementBounded);
    assert_eq!(atomic_info(&store).unwrap().function, Fc::StoreTwin);
    let dec = one(P9, &[0x7c, 0x64, 0xe4, 0x8c]); // lwat r3,r4,28
    let a = atomic_info(&dec).unwrap();
    assert_eq!(
        (a.function, a.read_offset, a.read_bytes, a.write_bytes),
        (Fc::DecrementBounded, -4, 8, 4)
    );
    for (n, f) in [
        Fc::Add,
        Fc::Xor,
        Fc::Or,
        Fc::And,
        Fc::MaximumUnsigned,
        Fc::MaximumSigned,
        Fc::MinimumUnsigned,
        Fc::MinimumSigned,
        Fc::Swap,
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(Fc::from_code(AtomicOp::Lwat, n as u8), Some(f));
        assert_eq!(
            Fc::from_code(AtomicOp::Stwat, n as u8),
            (n < 8).then_some(f)
        );
    }
    assert_eq!(Fc::from_code(AtomicOp::Ldat, 25), Some(Fc::IncrementEqual));
    assert_eq!(Fc::from_code(AtomicOp::Stdat, 25), None);
    for n in 0..4 {
        assert!(matches!(
            decode(P9, &i.bytes[..n], 0, State::default(), true),
            Err(Error::Truncated)
        ));
        assert!(matches!(
            decode(P9, &i.bytes[..n], 0, State::default(), false),
            Err(Error::NeedMore(_))
        ));
    }
    #[cfg(feature = "format")]
    for (ins, expected) in [
        (i, "lwat r31, r31, 16"),
        (j, "ldat r31, 0, 0"),
        (store, "stdat r3, 0, 24"),
        (one(PPC64, &[0x7c, 0x20, 0x06, 0x2a]), "lwzcix r1, 0, r0"),
        (one(PPC64, &[0x7c, 0x22, 0x1f, 0xea]), "stdcix r1, r2, r3"),
    ] {
        for aliases in [false, true] {
            let mut s = String::new();
            format_aliases(&ins, aliases, &mut s).unwrap();
            assert_eq!(s, expected);
        }
    }
}

#[cfg(feature = "asm")]
#[test]
fn checked_edits_and_reconstruction() {
    use integer::atomic;
    for (op, function) in [
        (AtomicOp::Stwat, Fc::Swap),
        (AtomicOp::Lwat, Fc::StoreTwin),
        (AtomicOp::Stdat, Fc::IncrementBounded),
    ] {
        assert!(atomic(P9, 0, op, 3, 4, function).is_err());
    }
    for (t, a) in [(32, 1), (1, 32)] {
        assert!(atomic(P9, 0, AtomicOp::Lwat, t, a, Fc::Add).is_err());
    }
    let i = atomic(P9, 0, AtomicOp::Lwat, 3, 4, Fc::Add).unwrap();
    let mut out = [0xaa; 4];
    for fc in [9, 31, 32, u64::MAX] {
        let mut bad = i;
        bad.operands[2] = Imm(fc);
        assert!(encode(&bad, 0, &mut out).is_err());
        assert_eq!(out, [0xaa; 4]);
        assert!(integer::from_code(P9, 0, i.code, bad.operands()).is_err());
    }
    let Mem(m) = i.operands[1] else { panic!() };
    for bad in [
        Memory { width: 64, ..m },
        Memory {
            displacement: 1,
            ..m
        },
        Memory {
            target: Some(0),
            ..m
        },
        Memory {
            index: 2,
            scale: 1,
            ..m
        },
    ] {
        assert!(integer::from_code(P9, 0, i.code, &[Reg(3), Mem(bad), Imm(0)]).is_err());
    }
    let mut changed = i;
    changed.operands[2] = Imm(16);
    assert_eq!(encode(&changed, 0, &mut out), Err(Error::Operand)); // stale conditional metadata
    let fresh = integer::from_code(P9, 0, i.code, changed.operands()).unwrap();
    assert_eq!(fresh.modifiers, ATOMIC_MEMORY | CONDITIONAL_STORE);
    assert_eq!(encode(&fresh, 0, &mut out), Ok(4));
    assert_eq!(out, [0x7c, 0x64, 0x84, 0x8c]);
    let e = effects(&fresh).unwrap();
    assert_eq!(e.gpr_read, 0x30);
    assert_eq!(e.gpr_written, 8);
}

#[test]
fn defined_and_reserved_fc_and_wrapping_registers() {
    // Figures 4.2 and 4.3. Loads have 13 defined functions, stores 9.
    let rows = [
        (0x7c00_048c, "lwat", AtomicOp::Lwat, 4u8, true),
        (0x7c00_04cc, "ldat", AtomicOp::Ldat, 8, true),
        (0x7c00_058c, "stwat", AtomicOp::Stwat, 4, false),
        (0x7c00_05cc, "stdat", AtomicOp::Stdat, 8, false),
    ];
    for (fixed, name, op, bytes_per_element, load) in rows {
        for p in [PPC32, PPC64, PPC64.with_options(POWER8)] {
            assert!(matches!(
                decode(p, &bytes(p, fixed), 0, State::default(), true),
                Err(Error::Unsupported)
            ));
        }
        let bits = u16::from(bytes_per_element) * 8;
        assert_eq!(op.element_bits(), bits);
        for opts in [
            POWER9,
            POWER10,
            POWER9 | LITTLE_ENDIAN,
            POWER10 | LITTLE_ENDIAN,
        ] {
            let p = PPC64.with_options(opts);
            assert!(matches!(
                decode(p, &bytes(p, fixed | 1), 0, State::default(), true),
                Err(Error::Invalid)
            ));
            for rt in 0..32u32 {
                for ra in [0, rt, 31] {
                    let mut defined = 0;
                    for fc in 0..32u32 {
                        let wire = bytes(p, fixed | rt << 21 | ra << 16 | fc << 11);
                        let i = one(p, &wire);
                        assert_eq!((i.code, i.mnemonic), (fixed, name));
                        assert_eq!(
                            i.operands(),
                            [
                                Reg(rt as u16),
                                Mem(Memory {
                                    base: ra as u16,
                                    width: bits,
                                    ..Default::default()
                                }),
                                Imm(fc.into())
                            ]
                        );
                        assert_eq!(
                            integer::encoding(&i).unwrap().operand_masks,
                            [0x03e0_0000, 0x001f_0000, 0x0000_f800, 0, 0]
                        );
                        let e = effects(&i).unwrap();
                        let usable = fc < 8 || fc == 24 || load && matches!(fc, 8 | 16 | 25 | 28);
                        assert_eq!(i.available, usable);
                        assert_eq!(i.modifiers & ATOMIC_MEMORY, ATOMIC_MEMORY);
                        assert_eq!(i.modifiers & ZERO_BASE != 0, ra == 0);
                        assert_eq!(
                            i.modifiers
                                & (READ_RESERVATION | WRITE_RESERVATION | GPR_PAIR | RECORD),
                            0
                        );
                        assert_eq!(i.effects.written | i.effects.read | i.effects.undefined, 0);
                        if !usable {
                            assert_eq!(atomic_info(&i), None);
                            assert_eq!(i.effects, Default::default());
                            assert_eq!(e, Default::default());
                            continue;
                        }
                        defined += 1;
                        let a = atomic_info(&i).unwrap();
                        assert_eq!(a.op, op);
                        assert_eq!(a.function.code(), fc as u8);
                        assert_eq!(
                            a.read_offset,
                            if fc == 28 {
                                -(bytes_per_element as i8)
                            } else {
                                0
                            }
                        );
                        assert_eq!(
                            a.read_bytes,
                            bytes_per_element * if fc >= 24 { 2 } else { 1 }
                        );
                        assert_eq!(
                            a.write_bytes,
                            bytes_per_element * if !load && fc == 24 { 2 } else { 1 }
                        );
                        let conditional = matches!(fc, 4..=7 | 16 | 24 | 25 | 28);
                        assert_eq!(a.conditional_write, conditional);
                        assert_eq!(i.modifiers & CONDITIONAL_STORE != 0, conditional);
                        assert_eq!(
                            (i.effects.reads, i.effects.writes),
                            if load { (2, 3) } else { (3, 2) }
                        );
                        let addr = if ra == 0 { 0 } else { 1 << ra };
                        let mut inputs = 0u32;
                        if load && fc <= 16 {
                            inputs |= 1 << ((rt + 1) % 32);
                        }
                        if fc == 16 {
                            inputs |= 1 << ((rt + 2) % 32);
                        }
                        assert_eq!(a.implicit_read, inputs);
                        assert_eq!(e.gpr_read, addr | inputs | if load { 0 } else { 1 << rt });
                        assert_eq!(e.gpr_written, if load { 1 << rt } else { 0 });
                        #[cfg(feature = "asm")]
                        assert_eq!(
                            integer::atomic(p, i.ip, op, rt as u8, ra as u8, a.function).unwrap(),
                            Instruction { bytes: &[], ..i }
                        );
                    }
                    assert_eq!(defined, if load { 13 } else { 9 });
                }
            }
        }
    }
}
