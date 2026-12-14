//! Offline A64 memory operation tests. Sequence bytes were assembled by
//! LLVM MC 21.1.0, except the separately pinned LLVM SETGO witnesses.
#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use varcha_arm::{
    mops::{self, Access::*, Form, Operation::*, Registers, Sequence, Stage::*},
    *,
};
use varcha_core::{Error, Flow, Instruction, Profile, State};

const FULL: Profile = A64.with_options(MTE).with_extensions(ext::MOPS_GO);
const BASE: Profile = A64.with_extensions(ext::MOPS);
const FORWARD: [u8; 12] = [
    0xb6, 5, 0x1b, 0x19, 0xb6, 5, 0x5b, 0x19, 0xb6, 5, 0x9b, 0x19,
];

fn read(p: Profile, bytes: &[u8]) -> Instruction<'_> {
    let (i, state) = decode(p, bytes, 0, State::default(), true).unwrap();
    assert_eq!(state, State::default());
    i
}

#[test]
fn profiles_and_catalog() {
    let mut keys = std::collections::BTreeSet::new();
    let mut by_profile = [0; 6];
    for f in mops::forms() {
        assert!(keys.insert(f.code()));
        assert_eq!(Form::from_code(f.code()), Some(f));
        assert_eq!(Form::from_code(f.code() | 1), None);
        assert_eq!(Form::named(&f.mnemonic().to_ascii_uppercase()), Some(f));
        assert_eq!(
            Form::new(f.operation(), f.stage(), f.read_access(), f.write_access()),
            Ok(f)
        );
        let example = f.example();
        assert_eq!(example.mnemonic, f.mnemonic());
        assert_eq!(example.advance, 4);
        assert!(example.bytes.is_empty() && example.available);
        let r = mops::info(&example).unwrap().registers;
        assert_eq!((r.destination, r.count), (0, 2));
        let data = (f.code() | 0x0001_0040).to_le_bytes();
        for (n, p) in [
            A64,
            BASE,
            BASE.with_options(MTE),
            A64.with_extensions(ext::MOPS_GO),
            FULL,
            FULL.with_options(MTE2 | NO_FP | NO_ASIMD),
        ]
        .into_iter()
        .enumerate()
        {
            let i = read(p, &data);
            assert_eq!(Form::of(&i), Some(f));
            assert_eq!(i.operands, example.operands);
            assert_eq!(mops::info(&i), mops::info(&example));
            assert_eq!(i.flow, Flow::Next);
            assert_eq!(i.modifiers, WRITEBACK);
            assert_eq!(i.bytes, data);
            by_profile[n] += usize::from(i.available);
            #[cfg(feature = "encode")]
            {
                let mut out = [0xcc; 4];
                if i.available {
                    assert_eq!(encode(&i, 0, &mut out), Ok(4));
                    assert_eq!(out, data);
                    assert_eq!(encode(&i, 4, &mut out), Err(Error::Context));
                } else {
                    assert_eq!(encode(&i, 0, &mut out), Err(Error::Profile));
                    assert_eq!(out, [0xcc; 4]);
                }
            }
            #[cfg(feature = "asm")]
            if i.available {
                let built = f.assemble(p, 0, i.operands()).unwrap();
                assert_eq!(
                    i,
                    Instruction {
                        bytes: &data,
                        ..built
                    }
                );
                assert_eq!(f.build(p, 0, r), Ok(built));
            } else {
                assert_eq!(f.assemble(p, 0, i.operands()), Err(Error::Profile));
            }
        }
    }
    assert_eq!(keys.len(), 132);
    assert_eq!(by_profile, [0, 108, 120, 108, 132, 132]);
    for p in [A32, THUMB] {
        assert_eq!(
            check_profile(p.with_extensions(ext::MOPS)),
            Err(Error::Profile)
        );
        assert_eq!(
            check_profile(p.with_extensions(ext::MOPS_GO)),
            Err(Error::Profile)
        );
    }
    assert_eq!(Form::new(Copy, Main, None, Normal), Err(Error::Operand));
    assert_eq!(
        Form::new(SetTagged, Main, Some(Normal), Normal),
        Err(Error::Operand)
    );
    assert_eq!(Form::named("cpy"), None);
    assert_eq!(Form::named("setgo"), None);
}

#[test]
fn effects_and_execution_options() {
    for (bytes, op, read, write, rg, read_regs, ptrs) in [
        (
            FORWARD,
            CopyForward,
            Some(Normal),
            Normal,
            Registers {
                destination: 22,
                count: 13,
                source: Some(27),
            },
            0x0840_2000,
            0x0840_0000,
        ),
        (
            [
                0x40, 0x64, 1, 0x1d, 0x40, 0x64, 0x41, 0x1d, 0x40, 0x64, 0x81, 0x1d,
            ],
            Copy,
            Some(Unprivileged),
            NonTemporal,
            Registers {
                destination: 0,
                count: 2,
                source: Some(1),
            },
            7,
            3,
        ),
        (
            [
                0xf2, 0x34, 0xdf, 0x19, 0xf2, 0x74, 0xdf, 0x19, 0xf2, 0xb4, 0xdf, 0x19,
            ],
            Set,
            None,
            UnprivilegedNonTemporal,
            Registers {
                destination: 18,
                count: 7,
                source: Some(31),
            },
            0x40080,
            0x40000,
        ),
        (
            [
                0xc8, 0x27, 0xd5, 0x1d, 0xc8, 0x67, 0xd5, 0x1d, 0xc8, 0xa7, 0xd5, 0x1d,
            ],
            SetTagged,
            None,
            NonTemporal,
            Registers {
                destination: 8,
                count: 30,
                source: Some(21),
            },
            0x4020_0100,
            0x100,
        ),
        (
            [
                0x43, 0, 0xdf, 0x1d, 0x43, 0x40, 0xdf, 0x1d, 0x43, 0x80, 0xdf, 0x1d,
            ],
            SetTags,
            None,
            Normal,
            Registers {
                destination: 3,
                count: 2,
                source: None,
            },
            12,
            8,
        ),
    ] {
        let group = mops::decode_group(FULL, &bytes, 0x2000, true).unwrap();
        let start = Form::new(op, Prologue, read, write).unwrap();
        for (index, i) in group.iter().enumerate() {
            let m = mops::info(i).unwrap();
            assert_eq!(m.form, start.with_stage([Prologue, Main, Epilogue][index]));
            assert_eq!(m.registers, rg);
            assert_eq!(
                (m.gpr_read, m.gpr_written),
                (read_regs, ptrs | 1 << rg.count)
            );
            assert_eq!(m.option_b_only, if index == 0 { 0 } else { ptrs });
            assert_eq!(m.reads_data, read.is_some());
            assert_eq!(m.writes_data, op != SetTags);
            assert_eq!(m.writes_tags, matches!(op, SetTagged | SetTags));
            assert_eq!(m.granule, if m.writes_tags { 16 } else { 1 });
            assert!(!m.constrained);
            let f = i.effects;
            assert_eq!(
                (f.reads, f.writes),
                match op {
                    CopyForward | Copy => (6, 5),
                    Set | SetTagged => (6, 3),
                    SetTags => (2, 3),
                }
            );
            let state = if op == Copy { NF | CF } else { CF };
            if index == 0 {
                assert_eq!((f.written, f.cleared, f.read), (state, NZCV & !state, 0));
            } else {
                assert_eq!((f.written, f.cleared, f.read), (0, 0, state));
            }
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 12];
            assert_eq!(encode_group(&group, 0x4000, &mut out), Ok(12));
            assert_eq!(out, bytes);
        }
        #[cfg(feature = "asm")]
        {
            let mut made = start.sequence(FULL, 0x2000, rg).unwrap();
            for (j, m) in made.iter_mut().enumerate() {
                assert_eq!(m.ip, 0x2000 + 4 * j as u64);
                assert!(m.bytes.is_empty());
                assert_eq!(
                    *m,
                    Instruction {
                        bytes: &[],
                        ..group[j]
                    }
                );
            }
            let mut out = [0; 12];
            assert_eq!(encode_group(&made, 0x4000, &mut out), Ok(12));
            assert_eq!(out, bytes);
        }
    }
}

#[test]
fn sequence_state_and_short_reads() {
    for len in 0..12 {
        let b = &FORWARD[..len];
        assert_eq!(mops::decode_group(FULL, b, 0, true), Err(Error::Truncated));
        assert_eq!(
            mops::decode_group(FULL, b, 0, false),
            Err(Error::NeedMore(12 - len))
        );
    }
    assert_eq!(
        mops::decode_group(FULL, &FORWARD, 2, true),
        Err(Error::Alignment)
    );
    assert_eq!(
        mops::decode_group(FULL, &FORWARD, u64::MAX - 7, true),
        Err(Error::Overflow)
    );
    assert_eq!(
        mops::decode_group(A32, &FORWARD, 0, true),
        Err(Error::Profile)
    );
    let g = mops::decode_group(FULL, &FORWARD, 0, true).unwrap();
    let [p, m, e] = g;
    let nop = read(FULL, &[0x1f, 0x20, 3, 0xd5]);
    assert_eq!(mops::group_len(&nop), Ok(0));
    assert_eq!(mops::group_len(&p), Ok(3));
    assert_eq!(mops::group_len(&e), Err(Error::Context));
    assert_eq!(mops::group_len(&m), Err(Error::Context));
    for i in g {
        assert_eq!(check_move(&i), Err(Error::Context));
    }
    let idle = Sequence::default();
    let after_p = idle.advance(&p).unwrap();
    let after_m = after_p.advance(&m).unwrap();
    assert_eq!(idle.advance(&nop), Ok(idle));
    assert_eq!(idle.advance(&m), Err(Error::Context));
    assert_eq!(idle.advance(&e), Err(Error::Context));
    assert_eq!(after_p.advance(&nop), Err(Error::Context));
    assert_eq!(after_p.advance(&e), Err(Error::Context));
    assert_eq!(after_m.advance(&m), Err(Error::Context));
    assert_eq!(after_p.finish(), Err(Error::Context));
    assert_eq!(after_m.finish(), Err(Error::Context));
    assert_eq!(after_p.next(), Some((4, Form::of(&m).unwrap())));
    assert_eq!(after_m.next(), Some((8, Form::of(&e).unwrap())));
    assert_eq!(after_m.advance(&e), Ok(idle));
    assert!(
        mops::decode_group(A64, &FORWARD, 0, true)
            .unwrap()
            .iter()
            .all(|i| !i.available)
    );
    for wrong in [
        Instruction { profile: BASE, ..m },
        Instruction { ip: 8, ..m },
        Instruction {
            code: m.code ^ 0x1000,
            ..m
        },
        Instruction {
            code: m.code ^ 0x0400_0000,
            ..m
        },
    ] {
        assert_eq!(after_p.advance(&wrong), Err(Error::Context));
    }
    for n in [0, 1, 2, 4] {
        assert_eq!(mops::check_group(&[p, m, e, nop][..n]), Err(Error::Context));
    }
    assert_eq!(mops::check_group(&[nop, nop, nop]), Err(Error::Context));
}

// Arm's 2026-03 AARCHMRS memset_go diagram, cross-checked against the
// CHECK-ENCODING lines of llvm/test/MC/AArch64/arm-mops-go.s at
// llvm-project commit 603ba84fb4e24cc474eff3688ec3a5a7136fc832.
#[test]
fn setgo_reference_encodings() {
    for (name, byte) in [
        ("setgop", 0),
        ("setgom", 0x40),
        ("setgoe", 0x80),
        ("setgopn", 0x20),
        ("setgomn", 0x60),
        ("setgoen", 0xa0),
        ("setgopt", 0x10),
        ("setgomt", 0x50),
        ("setgoet", 0x90),
        ("setgoptn", 0x30),
        ("setgomtn", 0x70),
        ("setgoetn", 0xb0),
    ] {
        let wire = [0x43, byte, 0xdf, 0x1d];
        let i = read(FULL, &wire);
        let f = Form::named(name).unwrap();
        assert_eq!(Form::of(&i), Some(f));
        assert_eq!((f.extensions(), f.options()), (ext::MOPS_GO, MTE));
        assert_eq!(i.mnemonic, name);
        assert!(i.available);
        let r = mops::info(&i).unwrap().registers;
        assert_eq!(
            r,
            Registers {
                destination: 3,
                count: 2,
                source: None
            }
        );
        #[cfg(feature = "asm")]
        assert_eq!(
            i,
            Instruction {
                bytes: &wire,
                ..f.build(FULL, 0, r).unwrap()
            }
        );
        #[cfg(feature = "format")]
        {
            let mut shown = String::new();
            format(&i, Default::default(), &mut shown).unwrap();
            assert_eq!(shown, format!("{name} [x3]!, x2!"));
        }
    }
}

#[test]
fn all_register_roles_and_reserved_bits() {
    // All d/n/s combinations for a representative stage of each family.
    let mut counted = (0, 0);
    for (base, copy, go) in [
        (0x1900_0400u32, true, false),
        (0x1d40_0400, true, false),
        (0x19c0_8400, false, false),
        (0x1dc0_0400, false, false),
        (0x1ddf_4000, false, true),
    ] {
        for d in 0..32 {
            for n in 0..32 {
                for s in (if go { 31 } else { 0 })..32 {
                    let word = base | s << 16 | n << 5 | d;
                    let raw = word.to_le_bytes();
                    let i = read(FULL, &raw);
                    let ok = d != 31 && n != 31 && d != n && s != d && s != n && (!copy || s != 31);
                    let info = mops::info(&i).unwrap();
                    assert_eq!(!info.constrained, ok, "{word:08x}");
                    assert_eq!(i.available, ok);
                    counted.0 += usize::from(ok);
                    counted.1 += usize::from(!ok);
                    #[cfg(feature = "encode")]
                    {
                        let mut out = [0xcc; 4];
                        if ok {
                            assert_eq!(encode(&i, 0, &mut out), Ok(4));
                            assert_eq!(out, raw);
                        } else {
                            assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
                            assert_eq!(out, [0xcc; 4]);
                        }
                    }
                }
            }
        }
    }
    assert_eq!(counted, (110670, 21426));

    let invalid = |word: u32| {
        assert_eq!(
            decode(FULL, &word.to_le_bytes(), 0, State::default(), true),
            Err(Error::Invalid),
            "{word:08x}"
        );
    };
    for f in mops::forms() {
        for sz in 1..4 {
            invalid(f.code() | sz << 30 | 0x10040);
        }
    }
    for op in [0x19c0_0400, 0x1dc0_0400, 0x1ddf_0000] {
        for flags in 12..16 {
            invalid(op | 0x10040 | flags << 12);
        }
    }
}

#[test]
fn setgo_should_be_one() {
    // All five Rs bits are marked should_be_mask in Arm AARCHMRS build 751.
    for rs in 0..31u32 {
        for phase in 0..12 {
            let word = 0x1dc0_0040 | rs << 16 | phase << 12;
            let bytes = word.to_le_bytes();
            let i = read(FULL, &bytes);
            assert!(!i.available);
            assert_eq!(i.bytes, bytes);
            assert_eq!(i.modifiers, WRITEBACK | MOPS_SBO);
            assert_eq!(i.operands().len(), 2);
            assert!(mops::info(&i).unwrap().constrained);
            assert_eq!(Sequence::default().advance(&i), Err(Error::Operand));
            #[cfg(feature = "encode")]
            assert_eq!(encode(&i, 0, &mut []), Err(Error::Operand));
            #[cfg(feature = "asm")]
            {
                let f = Form::of(&i).unwrap();
                let made = f.assemble(FULL, 0, i.operands()).unwrap();
                let mut out = [0; 4];
                assert_eq!(encode(&made, 0, &mut out), Ok(4));
                assert_eq!(u32::from_le_bytes(out), word | (31 << 16));
            }
        }
    }
}

#[cfg(feature = "encode")]
#[test]
fn sequence_edits_are_transactional() {
    use varcha_core::Operand::{Mem, Reg};
    let mut group = mops::decode_group(FULL, &FORWARD, 0, true).unwrap();
    let mut out = [0xaa; 12];
    assert_eq!(
        encode_group(&group, 8, &mut out[..11]),
        Err(Error::Capacity(12))
    );
    assert_eq!(encode_group(&group, 2, &mut out), Err(Error::Alignment));
    assert_eq!(
        encode_group(&group, u64::MAX - 7, &mut out),
        Err(Error::Overflow)
    );
    let unavailable = mops::decode_group(A64, &FORWARD, 0, true).unwrap();
    assert_eq!(encode_group(&unavailable, 0, &mut out), Err(Error::Profile));
    group[1].operands[2] = Reg(33);
    assert_eq!(encode_group(&group, 0, &mut out), Err(Error::Context));
    group[0].operands[2] = Reg(33);
    group[2].operands[2] = Reg(33);
    let valid = group[2];
    let Mem(m) = valid.operands[0] else { panic!() };
    for arg in [
        Mem(varcha_core::Memory { width: 8, ..m }),
        Mem(varcha_core::Memory { index: 63, ..m }),
        Mem(varcha_core::Memory {
            displacement: 1,
            ..m
        }),
        Mem(varcha_core::Memory { scale: 1, ..m }),
        Mem(varcha_core::Memory {
            target: Some(0),
            ..m
        }),
        Mem(varcha_core::Memory { base: SP, ..m }),
        Reg(m.base),
    ] {
        group[2].operands[0] = arg;
        assert_eq!(mops::info(&group[2]), None);
        assert_eq!(encode_group(&group, 0, &mut out), Err(Error::Operand));
    }
    group[2] = valid;
    group[2].operands[4] = Reg(32);
    assert_eq!(encode_group(&group, 0, &mut out), Err(Error::Operand));
    group[2] = valid;
    group[2].modifiers = u64::MAX;
    assert_eq!(encode_group(&group, 0, &mut out), Err(Error::Operand));
    group[2] = valid;
    assert_eq!(out, [0xaa; 12]);
    assert_eq!(encode_group(&group, 0x1000, &mut out), Ok(12));
    let edited = mops::decode_group(FULL, &out, 0x1000, true).unwrap();
    assert!(
        edited
            .iter()
            .all(|i| mops::info(i).unwrap().registers.count == 1)
    );
}

#[cfg(feature = "asm")]
#[test]
fn constructor_rejects_bad_shapes() {
    let f = Form::named("cpyfp").unwrap();
    let i = f.example();
    let r = mops::info(&i).unwrap().registers;
    assert_eq!(f.build(A32, 0, r), Err(Error::Profile));
    assert_eq!(f.build(BASE, 2, r), Err(Error::Alignment));
    assert_eq!(f.sequence(BASE, u64::MAX - 7, r), Err(Error::Overflow));
    assert_eq!(f.with_stage(Main).sequence(BASE, 0, r), Err(Error::Context));
    for wrong in [
        Registers {
            destination: 255,
            ..r
        },
        Registers { source: None, ..r },
        Registers {
            source: Some(31),
            ..r
        },
        Registers { count: 0, ..r },
        Registers { count: 255, ..r },
        Registers { count: 31, ..r },
    ] {
        assert_eq!(f.build(BASE, 0, wrong), Err(Error::Operand));
    }
    assert_eq!(f.assemble(BASE, 0, &i.operands[..2]), Err(Error::Operand));
    assert_eq!(f.assemble(BASE, 0, &i.operands), Err(Error::Operand));
    assert_eq!(
        Form::named("setgop").unwrap().build(FULL, 0, r),
        Err(Error::Operand)
    );
}

#[cfg(feature = "format")]
#[test]
fn semantic_register_slots() {
    use varcha_core::printing::{Options, Printer, Role};
    let mut text = String::new();
    let mut slots = Vec::new();
    let collect = &mut |p: varcha_core::printing::Part| {
        if p.role == Role::Register {
            slots.push(p.operand);
        }
    };
    let config = Options {
        uppercase_mnemonics: true,
        uppercase_registers: true,
        ..Options::default()
    };
    render(
        &read(BASE, &FORWARD),
        &mut Printer::new(&mut text, config, None, Some(collect)),
    )
    .unwrap();
    assert_eq!(text, "CPYFP [X22]!, [X27]!, X13!");
    assert_eq!(slots, [Some(0), Some(1), Some(2)]);
}
