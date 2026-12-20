//! A32 synchronization and Thumb exclusive/ordered addressing constraints.
use varcha_arm::{
    atomic::{self, Operation::*, Order::*},
    *,
};
use varcha_core::{
    Error,
    Operand::{Mem, Reg},
    State,
};

fn thumb(word: u32) -> [u8; 4] {
    word.rotate_left(16).to_le_bytes()
}

#[test]
fn all_a_profile_doubleword_register_fields() {
    // DDI 0597, LD[A|R]EXD and ST[L|R]EXD. Only T1 exposes Rt2.
    // Each store status must avoid the base and both data registers.
    for (p, expected) in [(A32, [2758, 5402, 544]), (THUMB, [88620, 50644, 0])] {
        let mut counts = [0; 3];
        for rn in 0u32..16 {
            for rt in 0u32..16 {
                for rt2 in if p == A32 { rt + 1..rt + 2 } else { 0..16 } {
                    for ordered in [false, true] {
                        // 16 marks a load with no status operand.
                        for rd in 0u32..=16 {
                            let load = rd == 16;
                            let bytes = if p == A32 {
                                let op = if ordered { 0x0e90 } else { 0x0f90 };
                                let regs = if load {
                                    1 << 20 | rt << 12 | 15
                                } else {
                                    rd << 12 | rt
                                };
                                (0xe1a0_0000 | rn << 16 | op | regs).to_le_bytes()
                            } else {
                                let op = if ordered { 0xf0 } else { 0x70 };
                                let regs = if load { 1 << 20 | 15 } else { rd };
                                thumb(0xe8c0_0000 | rn << 16 | rt << 12 | rt2 << 8 | op | regs)
                            };
                            let result = decode(p, &bytes, 0, State::default(), true);
                            if p == A32 && rt == 15 {
                                assert_eq!(result.unwrap_err(), Error::Invalid);
                                counts[2] += 1;
                                continue;
                            }
                            let (i, _) = result.unwrap();
                            let valid = rn < 15
                                && rt < 15
                                && rt2 < 15
                                && (p == THUMB || rt & 1 == 0)
                                && if load {
                                    rt != rt2
                                } else {
                                    rd < 15 && ![rt, rt2, rn].contains(&rd)
                                };
                            assert_eq!(i.available, valid, "{i:?}");
                            let meta = atomic::info(&i).unwrap();
                            assert_eq!(meta.constrained, !valid);
                            assert_eq!(meta.conditional_write, !load);
                            assert_eq!(meta.elements, 2);
                            counts[usize::from(!valid)] += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(counts, expected);
    }
}

#[test]
fn condition_and_it_slots() {
    // LLVM MC 21.1.0, ite eq / ldrexeq r1,[sp,#1020] / stlexhne r9,r7,[r2].
    let bytes = [0x0c, 0xbf, 0x5d, 0xe8, 0xff, 0x1f, 0xc2, 0xe8, 0xd9, 0x7f];
    for p in [THUMB, THUMB.with_options(M_PROFILE | MVE)] {
        let (it, first) = decode(p, &bytes, 0x100, State::default(), true).unwrap();
        let (load, second) = decode(p, &bytes[2..], 0x102, first, true).unwrap();
        let (store, last) = decode(p, &bytes[6..], 0x106, second, true).unwrap();
        assert_eq!(
            (it.code, first.a, second.a, last),
            (0xbf01, 12, 24, State::default())
        );
        assert_eq!((condition(&load), condition(&store)), (Some(0), Some(1)));
        assert_eq!((load.effects.read, store.effects.read), (ZF, ZF));
        assert_eq!((load.effects.reads, load.effects.writes), (2, 1));
        assert_eq!((store.effects.reads, store.effects.writes), (2, 5));
        assert!(
            matches!(load.operands[1], Mem(m) if m.base == 13 && m.displacement == 1020 && m.width == 32)
        );
        assert_eq!(store.operands[0], Reg(9));
        assert_eq!(store.operands[1], Reg(7));
        let m = atomic::info(&store).unwrap();
        assert_eq!(m.operation, StoreExclusive);
        assert!(m.conditional_write);
        assert_eq!(
            (m.order, m.effective_order, m.element_bits, m.elements),
            (Release, Release, 16, 1)
        );
        assert_eq!(check_move(&load), Err(Error::Context));
        for n in 2..6 {
            assert_eq!(
                decode(p, &bytes[2..n], 0x102, first, false).unwrap_err(),
                // A complete first halfword is needed to determine length.
                Error::NeedMore(if n < 4 { 4 - n } else { 6 - n })
            );
            assert_eq!(
                decode(p, &bytes[2..n], 0x102, first, true).unwrap_err(),
                Error::Truncated
            );
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0x5a; 10];
            assert_eq!(
                encode_group(&[it, store, load], 0x200, &mut out),
                Err(Error::Context)
            );
            assert_eq!(
                encode_group(&[it, load], 0x200, &mut out),
                Err(Error::Context)
            );
            assert_eq!(out, [0x5a; 10]);
            assert_eq!(encode_group(&[it, load, store], 0x200, &mut out), Ok(10));
            assert_eq!(out, bytes);
        }
        #[cfg(feature = "format")]
        for (i, expected) in [
            (it, "ite eq"),
            (load, "ldrexeq r1, [sp, #1020]"),
            (store, "stlexhne r9, r7, [r2]"),
        ] {
            let mut text = String::new();
            format(&i, Default::default(), &mut text).unwrap();
            assert_eq!(text, expected);
        }
    }
    let p = THUMB.with_options(M_PROFILE | MVE);
    let s = State { a: 0, b: 8 };
    assert_eq!(
        decode(p, &bytes[2..], 0x102, s, true).unwrap_err(),
        Error::Context
    );
    let a = 0x11b4_2e9fu32.to_le_bytes();
    let (i, _) = decode(A32, &a, 0, State::default(), true).unwrap();
    assert_eq!((condition(&i), i.effects.read), (Some(1), ZF));
    assert_eq!((i.effects.reads, i.effects.writes), (4, 3));
    let m = atomic::info(&i).unwrap();
    assert_eq!(
        (m.operation, m.order, m.element_bits, m.elements),
        (LoadExclusive, Acquire, 32, 2)
    );
    assert!(matches!(i.operands[2], Mem(m) if m.base == 4 && m.width == 64));
    #[cfg(feature = "asm")]
    {
        let gt = recondition(&i, Condition32::Gt).unwrap();
        assert_eq!(gt.effects.read, NF | VF | ZF);
        let mut out = [0; 4];
        assert_eq!(encode(&gt, 0, &mut out), Ok(4));
        assert_eq!(out, 0xc1b4_2e9fu32.to_le_bytes());
    }
}

#[test]
fn neighboring_selectors_and_m_profile() {
    let m = THUMB.with_options(M_PROFILE);
    for word in [
        0xe841_f000,
        0xe84e_f380,
        0xe840_f140,
        0xe847_f3c0, // TT, TTA, TTT, TTAT
        0xe8d0_f001,
        0xe8d0_f011, // TBB and TBH
        0xe8c0_0f6f,
        0xe8d0_0fbf, // reserved size combinations
    ] {
        if let Ok((i, _)) = decode(m, &thumb(word), 0, State::default(), true) {
            assert!(atomic::info(&i).is_none());
        }
    }
    for word in [0xf194_3f9fu32, 0xe194_3d9f, 0xe1b4_2c9f] {
        assert!(decode(A32, &word.to_le_bytes(), 0, State::default(), true).is_err());
    }
    for word in [0xe8d4_237f, 0xe8c4_2377, 0xe8d4_23ff, 0xe8c4_23f7] {
        let bytes = thumb(word);
        let (i, _) = decode(m, &bytes, 0, State::default(), true).unwrap();
        assert!(!i.available);
        assert_eq!(i.bytes, bytes);
        assert_eq!(atomic::info(&i).unwrap().elements, 2);
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut [0; 4]), Err(Error::Profile));
    }
    // SP can be a base in both profiles. SP as data or status requires Armv8-A.
    for word in [0xe853_df00, 0xe8c2_dfaf, 0xe843_1d00, 0xe8c3_1fed] {
        let bytes = thumb(word);
        for p in [THUMB, m, THUMB.with_options(M_PROFILE | MVE)] {
            let (i, _) = decode(p, &bytes, 0, State::default(), true).unwrap();
            assert_eq!(i.available, p == THUMB);
            assert_eq!(atomic::info(&i).unwrap().constrained, p != THUMB);
        }
    }
}

#[test]
fn register_and_fixed_field_constraints() {
    for (p, bytes) in [
        (A32, 0xe194_3f9eu32.to_le_bytes()), // bits in the unused Rt field
        (A32, 0xe184_ec93u32.to_le_bytes()),
        (THUMB, thumb(0xe854_3e00)),
        (THUMB, thumb(0xe8d4_3f4e)),
        (THUMB, thumb(0xe8c4_3eaf)),
    ] {
        let (i, _) = decode(p, &bytes, 0, State::default(), true).unwrap();
        assert_eq!(i.bytes, bytes);
        assert_eq!(i.modifiers, ATOMIC_SBO);
        assert!(!i.available && atomic::info(&i).unwrap().constrained);
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut [0; 4]), Err(Error::Operand));
    }
    for (p, bytes) in [
        (A32, 0xe1b4_3e9fu32.to_le_bytes()), // odd start
        (A32, 0xe1b4_ee9fu32.to_le_bytes()), // implied PC
        (A32, 0xe1a4_3e92u32.to_le_bytes()), // status aliases second source
        (THUMB, thumb(0xe8d4_33ff)),         // equal load destinations
        (THUMB, thumb(0xe8c4_23f4)),         // status aliases base
        (THUMB, thumb(0xe8c4_23f3)),         // status aliases second source
        (THUMB, thumb(0xe8cf_23f7)),         // PC base
    ] {
        let (i, _) = decode(p, &bytes, 0, State::default(), true).unwrap();
        assert_eq!(i.modifiers, 0);
        assert!(!i.available && atomic::info(&i).unwrap().constrained);
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut [0; 4]), Err(Error::Operand));
    }
    // T32 stores can use duplicate source registers.
    let bytes = thumb(0xe8c2_77f5);
    let (i, _) = decode(THUMB, &bytes, 0, State::default(), true).unwrap();
    assert!(i.available && !atomic::info(&i).unwrap().constrained);
    assert_eq!((i.effects.reads, i.effects.writes), (6, 9));
}

#[test]
#[cfg(feature = "asm")]
fn assembly_and_invalid_edits() {
    use atomic::{Form, Size};
    use varcha_core::Memory;
    let f = Form {
        operation: LoadExclusive,
        order: Acquire,
        size: Size::PairWord,
    };
    let args = [
        Reg(3),
        Reg(11),
        Mem(Memory {
            base: 4,
            width: 64,
            ..Memory::default()
        }),
    ];
    assert!(atomic::assemble(A32, 0, f, &args).is_err());
    let mut out = [0; 4];
    let (pair, next) = atomic::assemble_thumb(THUMB, 2, State { a: 0xc4, b: 0 }, f, &args).unwrap();
    assert_eq!(pair.effects.read, NF | VF | ZF);
    assert_eq!(next.a, 0xc8);
    assert_eq!(encode(&pair, 2, &mut out), Ok(4));
    assert_eq!(out, thumb(0xe8d4_3bff));
    assert_eq!(
        atomic::assemble_thumb(THUMB.with_options(M_PROFILE), 0, State::default(), f, &args)
            .unwrap_err(),
        Error::Profile
    );
    assert_eq!(
        atomic::assemble_thumb(
            THUMB.with_options(M_PROFILE | MVE),
            0,
            State { a: 0, b: 8 },
            Form {
                size: Size::Word,
                ..f
            },
            &[
                Reg(1),
                Mem(Memory {
                    base: 3,
                    width: 32,
                    ..Memory::default()
                })
            ]
        )
        .unwrap_err(),
        Error::Context
    );
    let bytes = thumb(0xe85d_1fff);
    let (mut i, _) = decode(THUMB, &bytes, 0, State::default(), true).unwrap();
    for (off, err) in [
        (-4, Error::Range),
        (1024, Error::Range),
        (2, Error::Alignment),
        (1021, Error::Alignment),
    ] {
        let Mem(mem) = &mut i.operands[1] else {
            panic!()
        };
        mem.displacement = off;
        assert_eq!(encode(&i, 0, &mut out), Err(err));
        assert_eq!(out, thumb(0xe8d4_3bff));
    }
    let arm = 0xe1b4_2e9fu32.to_le_bytes();
    let (mut a, _) = decode(A32, &arm, 0, State::default(), true).unwrap();
    a.operands[1] = Reg(6);
    assert_eq!(encode(&a, 0, &mut out), Err(Error::Operand));
    assert_eq!(out, thumb(0xe8d4_3bff));
}
