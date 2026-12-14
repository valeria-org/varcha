//! Frozen LLVM MC 21.1.0 examples and independent Arm operand rules.
#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use varcha_arm::{
    mte::{self, Address::*, Block, DataWrite, Op::*, Tags},
    *,
};
use varcha_core::{Error, Flow, Instruction, Operand::Mem, Profile, State};
#[cfg(feature = "asm")]
use varcha_core::{
    Memory,
    Operand::{Imm, Reg},
};

const P: Profile = A64.with_options(MTE2);

fn read(p: Profile, bytes: &[u8]) -> Instruction<'_> {
    let (i, state) = decode(p, bytes, 0x1000, State::default(), true).unwrap();
    assert_eq!(state, State::default());
    i
}

#[test]
fn standalone_encoding_catalog() {
    let mut keys = std::collections::BTreeSet::new();
    for (word, op, _shown) in [
        (0x9182_0420u32, Addg, "addg x0, x1, #32, #1"),
        (0xd1bf_3fff, Subg, "subg sp, sp, #1008, #15"),
        (0x9ac1_03ff, Subp, "subp xzr, sp, x1"),
        (0xbadf_003f, Subps, "cmpp x1, sp"),
        (0x9adf_13ff, Irg, "irg sp, sp"),
        (0x9adf_17ff, Gmi, "gmi xzr, sp, xzr"),
        (0xd960_2020, Ldg, "ldg x0, [x1, #32]"),
        (0xd920_2420, Stg(PostIndex), "stg x0, [x1], #32"),
        (0xd920_2820, Stg(Offset), "stg x0, [x1, #32]"),
        (0xd920_2c20, Stg(PreIndex), "stg x0, [x1, #32]!"),
        (0xd960_2420, Stzg(PostIndex), "stzg x0, [x1], #32"),
        (0xd960_2820, Stzg(Offset), "stzg x0, [x1, #32]"),
        (0xd960_2c20, Stzg(PreIndex), "stzg x0, [x1, #32]!"),
        (0xd9a0_2420, St2g(PostIndex), "st2g x0, [x1], #32"),
        (0xd9a0_2820, St2g(Offset), "st2g x0, [x1, #32]"),
        (0xd9a0_2c20, St2g(PreIndex), "st2g x0, [x1, #32]!"),
        (0xd9e0_2420, Stz2g(PostIndex), "stz2g x0, [x1], #32"),
        (0xd9e0_2820, Stz2g(Offset), "stz2g x0, [x1, #32]"),
        (0xd9e0_2c20, Stz2g(PreIndex), "stz2g x0, [x1, #32]!"),
        (0x6881_07e0, Stgp(PostIndex), "stgp x0, x1, [sp], #32"),
        (0x6901_07e0, Stgp(Offset), "stgp x0, x1, [sp, #32]"),
        (0x6981_07e0, Stgp(PreIndex), "stgp x0, x1, [sp, #32]!"),
        (0xd9e0_0020, Ldgm, "ldgm x0, [x1]"),
        (0xd9a0_0020, Stgm, "stgm x0, [x1]"),
        (0xd920_0020, Stzgm, "stzgm x0, [x1]"),
    ] {
        let raw = word.to_le_bytes();
        let i = read(P, &raw);
        assert!(i.available);
        assert!(keys.insert(op.code()));
        assert_eq!(mte::Op::of(&i), Some(op));
        assert_eq!(mte::Op::from_code(op.code()), Some(op));
        assert_eq!(mte::Op::from_code(word), None);
        assert_eq!(i.mnemonic, op.mnemonic());
        assert_eq!((i.flow, i.advance), (Flow::Next, 4));
        assert_eq!(load::Op::of(&i), None);
        let f = mte::info(&i).unwrap();
        assert_eq!(f.op, op);
        assert_eq!(f.privileged, op.options() == MTE2);
        assert_eq!(f.reads_exclude, matches!(op, Addg | Subg | Irg));
        assert!(!f.constrained);
        let base = read(A64, &raw);
        assert!(!base.available);
        assert_eq!(mte::info(&base), Some(f));
        assert_eq!(base.bytes, raw);
        assert_eq!(
            read(A64.with_options(MTE), &raw).available,
            op.options() == MTE
        );
        #[cfg(feature = "format")]
        {
            let mut out = String::new();
            format(&base, Default::default(), &mut out).unwrap();
            assert_eq!(out, _shown);
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 4];
            assert_eq!(encode(&base, 0, &mut []), Err(Error::Profile));
            assert_eq!(encode(&i, 0, &mut []), Err(Error::Capacity(4)));
            assert_eq!(encode(&i, 0x1000, &mut out), Ok(4));
            assert_eq!(out, raw);
            assert_eq!(encode(&i, 0x4000, &mut out), Ok(4));
            assert_eq!(out, raw);
        }
        #[cfg(feature = "asm")]
        {
            let rebuilt = op.assemble(P, i.ip, i.operands()).unwrap();
            assert_eq!(
                Instruction {
                    bytes: &raw,
                    ..rebuilt
                },
                i
            );
            assert_eq!(op.assemble(A64, 0, i.operands()), Err(Error::Profile));
        }
    }
    assert_eq!(keys.len(), 25);
    for op in mte::forms() {
        assert!(keys.remove(&op.code()));
        let i = op.example();
        assert!(i.available && i.bytes.is_empty());
        assert_eq!(mte::info(&i).unwrap().op, op);
        #[cfg(feature = "asm")]
        assert_eq!(op.assemble(i.profile, 0, i.operands()), Ok(i));
    }
    assert!(keys.is_empty());
}

#[test]
fn effect_masks_separate_tags_from_data() {
    for (word, reads, writes, gpr_read, gpr_written, tags, block, data, width, bytes) in [
        (
            0xd960_2020u32,
            3,
            1,
            3,
            1,
            Tags::Load,
            Block::One,
            DataWrite::None,
            0,
            Some(0),
        ),
        (
            0xd920_2820,
            1,
            2,
            3,
            0,
            Tags::Store,
            Block::One,
            DataWrite::None,
            0,
            Some(0),
        ),
        (
            0xd960_2c20,
            1,
            2,
            3,
            2,
            Tags::Store,
            Block::One,
            DataWrite::Zero,
            128,
            Some(16),
        ),
        (
            0xd9a0_2420,
            1,
            2,
            3,
            2,
            Tags::Store,
            Block::Two,
            DataWrite::None,
            0,
            Some(0),
        ),
        (
            0xd9e0_2820,
            1,
            2,
            3,
            0,
            Tags::Store,
            Block::Two,
            DataWrite::Zero,
            256,
            Some(32),
        ),
        (
            0x6981_07e0,
            3,
            4,
            0x80000003,
            1 << 31,
            Tags::StoreAddress,
            Block::One,
            DataWrite::Pair,
            64,
            Some(16),
        ),
        (
            0xd9e0_0020,
            2,
            1,
            2,
            1,
            Tags::LoadPacked,
            Block::Gmid,
            DataWrite::None,
            0,
            Some(0),
        ),
        (
            0xd9a0_0020,
            1,
            2,
            3,
            0,
            Tags::StorePacked,
            Block::Gmid,
            DataWrite::None,
            0,
            Some(0),
        ),
        (
            0xd920_0020,
            1,
            2,
            3,
            0,
            Tags::StoreLowNibble,
            Block::Dczid,
            DataWrite::Zero,
            0,
            None,
        ),
    ] {
        let raw = word.to_le_bytes();
        let i = read(P, &raw);
        assert_eq!((i.effects.reads, i.effects.writes), (reads, writes));
        let f = mte::info(&i).unwrap();
        assert_eq!((f.gpr_read, f.gpr_written), (gpr_read, gpr_written));
        assert_eq!(
            (f.tags, f.block, f.data_write, f.written_bytes()),
            (tags, block, data, bytes)
        );
        let Some(Mem(m)) = i.operands().last() else {
            panic!()
        };
        assert_eq!(m.width, width);
        if f.privileged {
            assert_eq!(f.granules(), None);
        }
    }
    for (word, mask, write, flags) in [
        (0xbadf_003fu32, 0x80000002, 0, NZCV),
        (0x9ac1_03ff, 0x80000002, 0, 0),
        (0x9adf_17ff, 1 << 31, 0, 0),
        (0x9adf_13ff, 1 << 31, 1 << 31, 0),
        (0xd1bf_3fff, 1 << 31, 1 << 31, 0),
        (0x9182_0420, 2, 1, 0),
        (0xd960_03ff, 1 << 31, 0, 0),
    ] {
        let raw = word.to_le_bytes();
        let i = read(P, &raw);
        let f = mte::info(&i).unwrap();
        assert_eq!(
            (f.gpr_read, f.gpr_written, i.effects.written),
            (mask, write, flags)
        );
    }
}

#[test]
fn reserved_fixed_fields_and_profile_boundaries() {
    for p in [
        A32.with_options(MTE),
        THUMB.with_options(MTE2),
        A64.with_options(MTE | BIG_ENDIAN),
    ] {
        assert_eq!(check_profile(p), Err(Error::Profile));
    }
    assert!(check_profile(P.with_options(MTE | MTE2 | NO_FP | NO_ASIMD)).is_ok());
    let raw = 0xd960_2020u32.to_le_bytes();
    for n in 0..4 {
        assert!(decode(P, &raw[..n], 0, State::default(), true).is_err());
    }
    for base in [0xd920_0020, 0xd9a0_0020, 0xd9e0_0020] {
        for imm in 1..512u32 {
            let word = base | imm << 12;
            assert_eq!(
                decode(P, &word.to_le_bytes(), 0, State::default(), true),
                Err(Error::Invalid)
            );
        }
    }
    for base in [0x9182_0420u32, 0xd182_0420] {
        for field in 1..4 {
            let raw = (base | field << 14).to_le_bytes();
            let i = read(P, &raw);
            assert!(!i.available);
            assert_eq!(i.bytes, raw);
            assert_eq!(i.modifiers, MTE_SBZ);
            let f = mte::info(&i).unwrap();
            assert!(f.constrained);
            #[cfg(feature = "encode")]
            assert_eq!(encode(&i, 0, &mut []), Err(Error::Operand));
            #[cfg(feature = "asm")]
            {
                let fresh = f.op.assemble(P, 0, i.operands()).unwrap();
                let mut out = [0; 4];
                encode(&fresh, 0, &mut out).unwrap();
                assert_eq!(out, base.to_le_bytes());
            }
        }
    }
    for word in [0x9ac2_0820u32, 0x9ac2_0c20, 0xd900_0020, 0x6940_0422] {
        assert_eq!(mte::info(&read(P, &word.to_le_bytes())), None);
    }
}

#[test]
#[cfg(feature = "asm")]
fn checked_construction_edits_and_overlap() {
    // The MTE store pseudocode reads its inputs before base writeback.
    // In particular, STGP does not inherit STP's overlap constraint.
    for (op, args, word) in [
        (
            Stgp(PostIndex),
            vec![
                Reg(33),
                Reg(34),
                Mem(Stgp(PostIndex).memory(33, 16).unwrap()),
            ],
            0x6880_8821u32,
        ),
        (
            Stgp(PreIndex),
            vec![
                Reg(XZR),
                Reg(XZR),
                Mem(Stgp(PreIndex).memory(SP, -1024).unwrap()),
            ],
            0x69a0_7fff,
        ),
        (
            Stg(PreIndex),
            vec![Reg(33), Mem(Stg(PreIndex).memory(33, 0).unwrap())],
            0xd920_0c21,
        ),
        (
            Stg(PostIndex),
            vec![Reg(SP), Mem(Stg(PostIndex).memory(SP, 0).unwrap())],
            0xd920_07ff,
        ),
        (Irg, vec![Reg(SP), Reg(SP)], 0x9adf_13ff),
        (Subps, vec![Reg(XZR), Reg(33), Reg(SP)], 0xbadf_003f),
    ] {
        let i = op.assemble(P, 0, &args).unwrap();
        let mut out = [0; 4];
        encode(&i, 0, &mut out).unwrap();
        assert_eq!(out, word.to_le_bytes());
        if op == Irg {
            assert_eq!(i.operands[2], Reg(XZR))
        }
    }
    for op in [Addg, Subg] {
        let build = |d, n, b, t| op.assemble(P, 0, &[Reg(d), Reg(n), Imm(b), Imm(t)]);
        assert_eq!(build(XZR, 32, 0, 0), Err(Error::Operand));
        assert_eq!(build(32, XZR, 0, 0), Err(Error::Operand));
        assert_eq!(build(SP, SP, 4, 0), Err(Error::Alignment));
        assert_eq!(build(32, 32, 1024, 0), Err(Error::Range));
        assert_eq!(build(32, 32, 16, 16), Err(Error::Range));
        let mut i = build(SP, SP, 1008, 15).unwrap();
        i.operands[2] = Imm(16);
        let mut out = [0; 4];
        encode(&i, 0, &mut out).unwrap();
        assert_eq!(read(P, &out).operands, i.operands);
        i.operands[2] = Imm(!15);
        assert_eq!(mte::info(&i), None);
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Range));
    }
    for (op, bad) in [
        (Irg, [Reg(XZR), Reg(32), Reg(XZR)]),
        (Irg, [Reg(SP), Reg(32), Reg(SP)]),
        (Gmi, [Reg(SP), Reg(32), Reg(32)]),
        (Subp, [Reg(XZR), Reg(SP), Reg(XZR)]),
        (Subps, [Reg(32), Reg(XZR), Reg(32)]),
        (Subps, [Reg(0), Reg(32), Reg(32)]),
    ] {
        assert_eq!(op.assemble(P, 0, &bad), Err(Error::Operand));
    }
    for op in mte::forms() {
        let mut i = op.example();
        if let Some(slot) = i.operands().iter().position(|o| matches!(o, Mem(_))) {
            let Mem(m) = i.operands[slot] else { panic!() };
            assert_eq!(op.memory(XZR, 0), Err(Error::Operand));
            for bad in [
                Memory { width: 7, ..m },
                Memory { scale: 1, ..m },
                Memory { index: SP, ..m },
                Memory { base: XZR, ..m },
                Memory {
                    target: Some(0),
                    ..m
                },
                Memory {
                    displacement: 1,
                    ..m
                },
            ] {
                i.operands[slot] = Mem(bad);
                assert!(mte::info(&i).is_none());
                let mut out = [0xaa; 4];
                assert!(encode(&i, 0, &mut out).is_err());
                assert_eq!(out, [0xaa; 4]);
            }
            if op.address().is_some() {
                let limit = if matches!(op, Stgp(_)) { 1024 } else { 4096 };
                assert_eq!(op.memory(SP, limit), Err(Error::Range));
                assert_eq!(op.memory(SP, -limit - 16), Err(Error::Range));
                i.operands[slot] = Mem(op.memory(34, -limit).unwrap());
                let mut out = [0; 4];
                encode(&i, 0, &mut out).unwrap();
                assert_eq!(read(P, &out).operands, i.operands);
            } else {
                assert_eq!(op.memory(SP, 16), Err(Error::Operand));
            }
        }
        let mut malformed = op.example();
        malformed.modifiers ^= WRITEBACK;
        assert_eq!(encode(&malformed, 0, &mut []), Err(Error::Operand));
    }
}

#[test]
#[cfg(feature = "format")]
fn preferred_and_explicit_operands() {
    use varcha_core::printing::{Options, Part, Printer, Role};
    for (word, preferred, base, slots) in [
        (0xbadf_003fu32, "cmpp x1, sp", "subps xzr, x1, sp", [1, 2]),
        (0x9adf_13ff, "irg sp, sp", "irg sp, sp, xzr", [0, 1]),
    ] {
        let raw = word.to_le_bytes();
        let i = read(P, &raw);
        for no_aliases in [false, true] {
            let mut s = String::new();
            let mut seen = Vec::new();
            let mut report = |p: Part| {
                if p.role == Role::Register {
                    seen.push(p.operand.unwrap())
                }
            };
            render(
                &i,
                &mut Printer::new(
                    &mut s,
                    Options {
                        no_aliases,
                        ..Default::default()
                    },
                    None,
                    Some(&mut report),
                ),
            )
            .unwrap();
            assert_eq!(s, if no_aliases { base } else { preferred });
            if no_aliases {
                assert_eq!(seen, [0, 1, 2]);
            } else {
                assert_eq!(seen, slots);
            }
        }
    }
}

#[test]
#[cfg(feature = "asm")]
fn all_register_roles() {
    let mut count = 0;
    for op in mte::forms() {
        let triples = matches!(op, Subp | Subps | Irg | Gmi | Stgp(_));
        for n in 0..32u32 {
            for d in 0..32 {
                for m in 0..if triples { 32 } else { 1 } {
                    let word =
                        op.code() | d | n << 5 | m << if matches!(op, Stgp(_)) { 10 } else { 16 };
                    let raw = word.to_le_bytes();
                    let i = read(P, &raw);
                    let built = op.assemble(P, 0, i.operands()).unwrap();
                    let mut out = [0; 4];
                    encode(&built, 0, &mut out).unwrap();
                    assert_eq!(out, raw);
                    let expected = |r: u32, sp: bool| {
                        if r != 31 {
                            1u32 << r
                        } else if sp {
                            1u32 << 31
                        } else {
                            0
                        }
                    };
                    let base = expected(n, true);
                    let (reads, writes) = match op {
                        Addg | Subg => (base, expected(d, true)),
                        Subp | Subps => (base | expected(m, true), expected(d, false)),
                        Irg | Gmi => (base | expected(m, false), expected(d, op == Irg)),
                        Ldg => (base | expected(d, false), expected(d, false)),
                        Ldgm => (base, expected(d, false)),
                        _ => {
                            let rs = if matches!(op, Stgp(_)) {
                                expected(m, false)
                            } else {
                                0
                            };
                            let rt = expected(d, !matches!(op, Stgp(_) | Stgm | Stzgm));
                            let update = if matches!(op.address(), Some(PostIndex | PreIndex)) {
                                base
                            } else {
                                0
                            };
                            (base | rs | rt, update)
                        }
                    };
                    let f = mte::info(&i).unwrap();
                    assert_eq!((f.gpr_read, f.gpr_written), (reads, writes), "{word:08x}");
                    count += 1;
                }
            }
        }
    }
    assert_eq!(count, 247_808);
}
