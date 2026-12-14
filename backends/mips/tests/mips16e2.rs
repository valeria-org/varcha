//! MD01172 revision 01.00, chapter 2. Compare the field diagrams and
//! architectural register numbers independently of the production masks.
use varcha_core::{
    Error, Flow, Instruction, Memory,
    Operand::{Imm, Index, Mem, Reg, Signed},
    Profile, State,
};
#[cfg(any(feature = "asm", feature = "info"))]
use varcha_mips::mips16::e2;
use varcha_mips::{mips16::e2::Form, *};

fn bytes(p: Profile, word: u32) -> [u8; 4] {
    if p.options & BIG_ENDIAN == 0 {
        word.rotate_left(16).to_le_bytes()
    } else {
        word.to_be_bytes()
    }
}
fn orders(p: Profile) -> [Profile; 2] {
    [p, p.with_options(p.options | BIG_ENDIAN)]
}
fn example(p: Profile, word: u32) -> Instruction<'static> {
    let wire = bytes(p, word);
    let (i, state) = decode(p, &wire, 0x1002, State::default(), true)
        .unwrap_or_else(|e| panic!("{word:08x}: {e:?}"));
    assert_eq!(i.bytes, wire);
    assert_eq!(i.advance, 4);
    assert_eq!(i.flow, Flow::Next);
    assert_eq!(state, State::default());
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 4];
        assert_eq!(encode(&i, 0xffff_fffe, &mut out), Ok(4));
        assert_eq!(out, wire);
        let fresh = mips16::checked(&i, State::default()).unwrap().0;
        assert!(fresh.bytes.is_empty());
        #[cfg(feature = "asm")]
        assert_eq!(
            mips16::from_code(p, i.ip, i.code, i.operands()).unwrap(),
            fresh
        );
        fresh
    }
    #[cfg(not(feature = "encode"))]
    {
        let mut owned = Instruction::new(p, i.ip, &[], i.code, i.mnemonic);
        owned.advance = 4;
        owned.effects = i.effects;
        owned.modifiers = i.modifiers;
        for (n, o) in i.operands().iter().enumerate() {
            owned.operands[n] = match *o {
                Reg(r) => Reg(r),
                Imm(x) => Imm(x),
                Signed(x) => Signed(x),
                Index(x) => Index(x),
                Mem(m) => Mem(m),
                _ => panic!(),
            };
        }
        owned
    }
}

#[test]
fn profile_boundaries_and_slot_state() {
    assert_eq!(Form::ALL.len(), 50);
    assert_eq!(Form::ALL.iter().filter(|f| f.requires_mt()).count(), 8);
    let base = MIPS32.with_options(MIPS16);
    for f in Form::ALL {
        let p = if f.requires_mt() {
            MIPS32E2_MT
        } else {
            MIPS32E2
        };
        assert_eq!(Form::from_code(f.code()), Some(*f));
        for p in orders(p) {
            let wire = bytes(p, f.code());
            assert_eq!(example(p, f.code()), f.example(p, 0x1002).unwrap());
            for n in 0..4 {
                let missing = if n < 2 { 2 - n } else { 4 - n };
                assert_eq!(
                    decode(p, &wire[..n], 2, State::default(), false),
                    Err(Error::NeedMore(missing))
                );
                assert_eq!(
                    decode(p, &wire[..n], 2, State::default(), true),
                    Err(Error::Truncated)
                );
            }
            let (_, s) = decode(p, &bytes(p, 0xe8200000), 0, State::default(), true).unwrap();
            assert_eq!(decode(p, &wire, 2, s, true), Err(Error::Context));
            let original = base.with_options(MIPS16 | p.options & BIG_ENDIAN);
            assert!(decode(original, &wire, 2, State::default(), true).is_err());
            assert_eq!(
                decode(original, &bytes(p, 0x65000000), 2, s, true),
                Err(Error::Context)
            );
            if f.requires_mt() {
                let non_mt = MIPS32E2.with_options(MIPS32E2.options | p.options & BIG_ENDIAN);
                assert_eq!(
                    decode(non_mt, &wire, 2, State::default(), true),
                    Err(Error::Unsupported)
                );
            }
        }
    }
    for p in [
        MIPS32.with_options(MIPS16E2),
        MIPS32.with_options(MIPS16 | MIPS16E2_MT),
        MIPS32.with_options(MIPS32E2.options | R6),
        MIPS64.with_options(MIPS32E2.options),
        MIPS32.with_options(MIPS32E2.options | MICROMIPS),
    ] {
        assert_eq!(
            decode(p, &[0; 2], 0, State::default(), true),
            Err(Error::Profile)
        );
    }
    // Existing EXTEND forms, including SHIFT and LWSP, retain their keys.
    for word in [
        0xf0100011, 0xf0003000, 0xf7c03002, 0xf0003003, 0xf0009010, 0xf000d001, 0xf2226a14,
    ] {
        let mut expected = example(base, word);
        expected.profile = MIPS32E2_MT;
        assert_eq!(example(MIPS32E2_MT, word), expected);
    }
    for w in [
        0xf20090c0, 0xf00890c0, 0xf01090c0, 0xf00890e0, 0xf200d080, 0xf0013006, 0xf0203036,
        0xf0003008, 0xf0003104, 0xf1013010, 0xf0003018, 0xf0403114, 0xf006672c, 0xf0466700,
        0xf1266700, 0xf00031ac, 0xf020e000,
    ] {
        assert!(
            decode(
                MIPS32E2_MT,
                &bytes(MIPS32E2_MT, w),
                0,
                State::default(),
                true
            )
            .is_err(),
            "{w:08x}"
        );
    }
}

#[test]
fn immediate_and_gp_fields() {
    // GP and logical immediate fields, pp. 14, 15, 37-40, 42, 43, 63, 66, 69, 70, 80.
    let p = MIPS32E2;
    assert_eq!(
        example(p, 0xf0100220).operands(),
        &[Reg(2), Reg(28), Signed(-32768)]
    );
    assert_eq!(
        example(p, 0xf7ef023f).operands(),
        &[Reg(2), Reg(28), Signed(32767)]
    );
    for (id, width, reg, load) in [
        (0x9220, 32, 2, true),
        (0x9140, 16, 17, true),
        (0x9060, 8, 16, true),
        (0x9380, 16, 3, true),
        (0x94a0, 8, 4, true),
        (0xd520, 32, 5, false),
        (0xd640, 16, 6, false),
        (0xd760, 8, 7, false),
    ] {
        let i = example(p, 0xf7ff001f | id);
        assert_eq!(
            i.operands(),
            &[
                Reg(reg),
                Mem(Memory {
                    width,
                    base: 28,
                    displacement: -1,
                    ..Default::default()
                })
            ]
        );
        assert_eq!(
            (i.effects.reads, i.effects.writes),
            if load { (2, 1) } else { (1, 2) }
        );
    }
    for id in [0x6a20, 0x6a40, 0x6a60, 0x6a80] {
        let i = example(p, 0xf2220014 | id);
        assert_eq!(i.operands(), &[Reg(2), Imm(0x1234)]);
        assert_eq!(i.effects.reads, u8::from(id != 0x6a20));
        assert_eq!(i.effects.writes, 1);
    }
    assert_eq!(
        example(p, 0xf06067ed).operands(),
        &[Reg(7), Index(13), Imm(3)]
    );
    assert_eq!(example(p, 0xf01f30ac).operands(), &[Reg(5), Index(31)]);
}

#[test]
fn bit_field_matrix() {
    // EXT pp. 31-32. INS pp. 33-36. Bit 21 selects a register even
    // when the encoded source is zero (GPR 16 rather than constant zero).
    const G: [u16; 8] = [16, 17, 2, 3, 4, 5, 6, 7];
    let mut valid = 0;
    let mut excluded = 0;
    for p in orders(MIPS32E2) {
        for (base, source_count) in [(0xf0203008, 8), (0xf0203004, 8), (0xf0003004, 1)] {
            for src in 0..source_count {
                for dst in 0..8 {
                    for pos in 0..32 {
                        for end in 0..32 {
                            let word = base | src << 8 | dst << 5 | pos << 22 | end << 16;
                            let ext = base & 8 != 0;
                            if if ext { pos + end > 31 } else { pos > end } {
                                assert_eq!(
                                    decode(p, &bytes(p, word), 0, State::default(), true),
                                    Err(Error::Invalid)
                                );
                                excluded += 1;
                                continue;
                            }
                            let size = if ext { end + 1 } else { end - pos + 1 };
                            let rs = if source_count == 1 {
                                0
                            } else {
                                G[src as usize]
                            };
                            let rt = G[dst as usize];
                            let i = example(p, word);
                            assert_eq!(
                                i.operands(),
                                &[Reg(rt), Reg(rs), Imm(pos.into()), Imm(size.into())]
                            );
                            assert_eq!(i.effects.reads, if ext || size == 32 { 2 } else { 3 });
                            assert_eq!(i.effects.writes, 1);
                            #[cfg(feature = "asm")]
                            assert_eq!(
                                bit_field(
                                    p,
                                    i.ip,
                                    if ext { BitField::Ext } else { BitField::Ins },
                                    rt as u8,
                                    rs as u8,
                                    pos as u8,
                                    size as u8
                                ),
                                Ok(i)
                            );
                            valid += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!((valid, excluded), (143616, 134912));
}

#[test]
fn packed_offsets_and_address_operands() {
    for p in orders(MIPS32E2) {
        for offset in -256i64..=255 {
            let high = ((offset as u32) & 0x1e0) << 16;
            let fields = high | (offset as u32 & 31);
            for (id, reg, base) in [
                (0xf00392c0, Reg(2), 3),
                (0xf003d2c0, Reg(2), 3),
                (0xf00392e0, Reg(2), 3),
                (0xf01392e0, Reg(2), 3),
                (0xf003d2e0, Reg(2), 3),
                (0xf013d2e0, Reg(2), 3),
                (0xf01fd3a0, Imm(31), 3),
                (0xf000d380, Imm(0), 3),
            ] {
                let i = example(p, id | fields);
                let width = if matches!(reg, Reg(_)) { 32 } else { 0 };
                assert_eq!(
                    i.operands(),
                    &[
                        reg,
                        Mem(Memory {
                            width,
                            base,
                            displacement: offset,
                            ..Default::default()
                        })
                    ]
                );
                #[cfg(feature = "asm")]
                if matches!(id, 0xf00392c0 | 0xf003d2c0) {
                    let op = if id == 0xf00392c0 {
                        Reservation::Ll
                    } else {
                        Reservation::Sc
                    };
                    assert_eq!(reservation(p, i.ip, op, 2, 3, offset as i16), Ok(i));
                }
            }
        }
    }
}

#[cfg(feature = "info")]
#[test]
fn merger_reservation_barrier_and_control_effects() {
    use e2::{AddressUse, Barrier, Condition, Control, Merge, Reservation as R, detail};
    let p = MIPS32E2_MT;
    let effect = |w| detail(&example(p, w)).unwrap();
    for p in orders(p) {
        for (w, left, load) in [
            (0xf00392e0, true, true),
            (0xf01392e0, false, true),
            (0xf003d2e0, true, false),
            (0xf013d2e0, false, false),
        ] {
            let i = example(p, w);
            let d = detail(&i).unwrap();
            let a = mips16::access(&i).unwrap();
            assert_eq!(d.merge, if left { Merge::Left } else { Merge::Right });
            let forward = left == (p.options & BIG_ENDIAN == 0);
            assert_eq!(
                d.merge_bytes,
                if forward { [1, 2, 3, 4] } else { [4, 3, 2, 1] }
            );
            assert_eq!(
                (d.minimum_read, d.minimum_written),
                if load { (1, 0) } else { (0, 1) }
            );
            assert_eq!(
                (a.memory_read, a.memory_written),
                if load { (4, 0) } else { (0, 4) }
            );
            assert_eq!(
                (a.gpr_read, a.gpr_written),
                if load { (12, 4) } else { (12, 0) }
            );
        }
    }
    let sc = example(p, 0xf003d2c0);
    assert_eq!(
        (sc.effects.reads, sc.effects.writes, sc.modifiers),
        (1, 3, CONDITIONAL_WRITE | RESERVATION)
    );
    assert_eq!(detail(&sc).unwrap().minimum_written, 0);
    assert_eq!(mips16::access(&sc).unwrap().memory_written, 4);
    assert_eq!(detail(&sc).unwrap().reservation, R::StoreConditional);
    assert_eq!(effect(0xf00392c0).reservation, R::LoadLinked);
    assert_eq!(effect(0xf1403018).reservation, R::WaitForClear);
    assert_eq!(effect(0xf0c03010).barrier, Barrier::Execution);
    for n in 0..32 {
        let d = effect(0xf0003014 | n << 22);
        assert_eq!((d.barrier, d.sync_type), (Barrier::Memory, n as u8));
    }
    for (w, kind, hint) in [
        (0xf01dd3a0, AddressUse::Cache, 29),
        (0xf017d380, AddressUse::Prefetch, 23),
    ] {
        let d = effect(w);
        assert_eq!((d.address_use, d.hint), (kind, hint));
        let a = mips16::access(&example(p, w)).unwrap();
        assert_eq!((a.gpr_read, a.memory_read, a.memory_written), (8, 0, 0));
    }
    for (w, reg, select) in [
        (0xf006670c, 12, 0),
        (0xf003674c, 12, 0),
        (0xf0266701, 1, 1),
        (0xf0236741, 1, 1),
        (0xf0226740, 0, 1),
        (0xf0276700, 0, 1),
    ] {
        let d = effect(w);
        assert_eq!(
            (d.control, d.register, d.select),
            (Control::ReadWriteCp0, reg, select)
        );
    }
    for op in 0..2 {
        for reg in 0..32 {
            for sel in 0..8 {
                let d = effect(0xf0006740 | op << 16 | reg | sel << 21);
                assert_eq!((d.register, d.select), (reg as u8, sel as u8));
                assert_eq!(
                    d.control,
                    if op == 0 {
                        Control::ReadCp0
                    } else {
                        Control::WriteCp0
                    }
                );
            }
        }
    }
    let hw = effect(0xf01f30ac);
    assert_eq!((hw.control, hw.register), (Control::ReadHardware, 31));
    for (w, cond, test, mask) in [
        (0xf023328a, Condition::Nonzero, 4, 24),
        (0xf0003286, Condition::Zero, 4, 16),
        (0xf000321a, Condition::Nonzero, 24, 1 << 24),
        (0xf0203216, Condition::Zero, 24, (1 << 24) | (1 << 16)),
    ] {
        let i = example(p, w);
        let d = detail(&i).unwrap();
        assert_eq!(i.modifiers, CONDITIONAL_WRITE);
        assert_eq!(
            (d.condition, d.condition_register, d.conditional_gpr),
            (cond, test, 4)
        );
        assert_eq!(mips16::access(&i).unwrap().gpr_read, mask);
    }
}

#[cfg(feature = "asm")]
#[test]
fn constructor_edits_reject_impossible_fields() {
    let p = MIPS32E2;
    let make = |form, args: &[varcha_core::Operand<'_>]| e2::assemble(p, 0, form, args);
    assert_eq!(addiu(p, 0x1002, 2, 28, -32768), Ok(example(p, 0xf0100220)));
    for imm in [0, 1, 65535] {
        let i = make(Form::Lui, &[Reg(2), Imm(imm)]).unwrap();
        assert!(i.bytes.is_empty());
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Capacity(4)));
    }
    assert_eq!(make(Form::Lui, &[Reg(2), Imm(65536)]), Err(Error::Range));
    assert!(make(Form::Dmt, &[]).is_err());
    assert!(make(Form::Rdhwr, &[Reg(2), Reg(1)]).is_err());
    assert!(make(Form::Mtc0, &[Reg(2), Index(32), Imm(0)]).is_err());
    assert!(make(Form::Mtc0, &[Reg(2), Index(31), Imm(8)]).is_err());
    assert!(make(Form::InsZero, &[Reg(2), Reg(16), Imm(0), Imm(1)]).is_err());
    assert!(make(Form::MovnZero, &[Reg(2), Reg(16), Reg(3)]).is_err());
    assert!(make(Form::Di, &[Reg(2)]).is_err());
    for (pos, size) in [(0, 33), (32, 1), (0, 0), (31, 2)] {
        assert!(bit_field(p, 0, BitField::Ext, 2, 3, pos, size).is_err());
        assert!(bit_field(p, 0, BitField::Ins, 2, 0, pos, size).is_err());
    }
    let mem = Memory {
        width: 32,
        base: 3,
        ..Default::default()
    };
    let mut i = make(Form::Ll, &[Reg(2), Mem(mem)]).unwrap();
    for bad in [
        Memory { width: 8, ..mem },
        Memory {
            displacement: 256,
            ..mem
        },
        Memory {
            displacement: -257,
            ..mem
        },
        Memory { base: 31, ..mem },
        Memory {
            target: Some(0),
            ..mem
        },
    ] {
        i.operands[1] = Mem(bad);
        let mut out = [0xaa; 4];
        assert!(encode(&i, 0, &mut out).is_err());
        assert_eq!(out, [0xaa; 4]);
    }
    i.operands[1] = Mem(mem);
    i.operands[3] = Imm(4);
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Operand));
}
