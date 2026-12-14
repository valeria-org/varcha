//! LLVM MC 21.1.0 words and DDI0602 register and flag constraints.
#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use varcha_arm::{
    rcw::{self, Form, Operation::*, Order::*},
    *,
};
use varcha_core::{Error, Flow, Operand::Mem, Profile, State};

const P: Profile = A64.with_extensions(ext::THE | ext::D128);

#[test]
fn words_order_and_register_effects() {
    // word, text, effective order, operand read/write, physical register read/write
    for (word, expected, order, reads, writes, mask, changed) in [
        (
            0x1920_0881u32,
            "rcwcas x0, x1, [x4]",
            Relaxed,
            7,
            5,
            0x13,
            1,
        ),
        (
            0x59ff_0bff,
            "rcwscasal xzr, xzr, [sp]",
            Release,
            7,
            5,
            1 << 31,
            0,
        ),
        (
            0x19fe_0fe4,
            "rcwcaspal x30, xzr, x4, x5, [sp]",
            AcqRel,
            31,
            19,
            0xc000_0030,
            1 << 30,
        ),
        (
            0x59a2_0c7e,
            "rcwscaspa x2, x3, x30, xzr, [x3]",
            Acquire,
            31,
            19,
            0x4000_000c,
            12,
        ),
        (0x38bf_903f, "rcwclra xzr, xzr, [x1]", Relaxed, 5, 6, 2, 0),
        (
            0x7867_a0df,
            "rcwsswpl x7, xzr, [x6]",
            Release,
            5,
            6,
            0xc0,
            0,
        ),
        (
            0x59e7_a3e3,
            "rcwsswppal x3, x7, [sp]",
            AcqRel,
            7,
            7,
            0x8000_0088,
            0x88,
        ),
        (
            0x7821_b3e2,
            "rcwsset x1, x2, [sp]",
            Relaxed,
            5,
            6,
            0x8000_0002,
            4,
        ),
        (
            0x1964_b026,
            "rcwsetpl x6, x4, [x1]",
            Release,
            7,
            7,
            0x52,
            0x50,
        ),
    ] {
        let bytes = word.to_le_bytes();
        let (i, state) = decode(P, &bytes, 0x400, State::default(), true).unwrap();
        assert_eq!(state, State::default());
        assert_eq!(i.mnemonic, expected.split_whitespace().next().unwrap());
        assert_eq!((i.flow, i.advance, i.available), (Flow::Next, 4, true));
        assert_eq!((i.effects.reads, i.effects.writes), (reads, writes));
        assert!(atomic::info(&i).is_none());
        let meta = rcw::info(&i).unwrap();
        assert_eq!(meta.effective_order, order);
        assert_eq!((meta.gpr_read, meta.gpr_written), (mask, changed));
        assert_eq!(meta.tagchecked, !expected.ends_with("[sp]"));
        assert!(meta.conditional_write && !meta.constrained);
        let Mem(mem) = i.operands[if reads == 31 { 4 } else { 2 }] else {
            panic!()
        };
        assert_eq!((mem.width, meta.element_bits), (64, 64));
        assert_eq!(
            meta.elements,
            if reads == 31 || writes == 7 { 2 } else { 1 }
        );
        #[cfg(feature = "format")]
        {
            let mut shown = String::new();
            format(&i, Default::default(), &mut shown).unwrap();
            assert_eq!(shown, expected);
        }
        #[cfg(feature = "encode")]
        {
            assert!(check_move(&i).is_ok());
            let mut out = [0; 4];
            assert_eq!(encode(&i, u64::MAX - 3, &mut out), Ok(4));
            assert_eq!(out, bytes);
            assert_eq!(encode(&i, 0, &mut []), Err(Error::Capacity(4)));
        }
    }
}

#[test]
fn inventory_profiles_and_flags() {
    // Fixed selectors, expected operand order for X2, X4, [SP].
    let mut ids = std::collections::BTreeSet::new();
    for (base, operation, pair) in [
        (0x1922_0be4u32, CompareSwap, false),
        (0x1922_0fe4, CompareSwap, true),
        (0x3822_93e4, Clear, false),
        (0x1924_93e2, Clear, true),
        (0x3822_a3e4, Swap, false),
        (0x1924_a3e2, Swap, true),
        (0x3822_b3e4, Set, false),
        (0x1924_b3e2, Set, true),
    ] {
        for soft in [false, true] {
            for (bits, order) in [(0, Relaxed), (1, Release), (2, Acquire), (3, AcqRel)] {
                let word = base | bits << 22 | u32::from(soft) << 30;
                let bytes = word.to_le_bytes();
                let form = Form {
                    operation,
                    order,
                    soft,
                    pair,
                };
                assert!(ids.insert(form.code()));
                assert_eq!(Form::from_code(form.code()), Some(form));
                assert_eq!(Form::from_code(word), None);
                for (p, enabled) in [
                    (P, true),
                    (A64, false),
                    (A64.with_extensions(ext::THE), !pair),
                    (A64.with_extensions(ext::D128), false),
                    (A64.with_options(LSE128 | LRCPC2), false),
                ] {
                    let i = decode(p, &bytes, 0, State::default(), true).unwrap().0;
                    assert_eq!(Form::of(&i), Some(form));
                    assert_eq!(i.available, enabled);
                    let e = i.effects;
                    assert_eq!((e.read, e.undefined), (0, 0));
                    // MemAtomicRCW and RCWCheck, normal completion.
                    let (written, cleared, set) = match (operation == CompareSwap, soft) {
                        (true, false) => (NF | ZF, VF, CF),
                        (true, true) => (NF | ZF | CF, VF, 0),
                        (false, false) => (ZF, NF | VF, CF),
                        (false, true) => (ZF | CF, NF | VF, 0),
                    };
                    assert_eq!((e.written, e.cleared, e.set), (written, cleared, set));
                    assert_eq!(written | cleared | set, NZCV);
                    assert_eq!(rcw::info(&i).unwrap().extensions, form.extensions());
                    #[cfg(feature = "encode")]
                    {
                        let mut out = [0x55; 4];
                        if enabled {
                            assert_eq!(encode(&i, 0, &mut out), Ok(4));
                            assert_eq!(out, bytes);
                        } else {
                            assert_eq!(encode(&i, 0, &mut out), Err(Error::Profile));
                            assert_eq!(out, [0x55; 4]);
                        }
                    }
                    #[cfg(feature = "asm")]
                    {
                        let built = form.assemble(p, 0, 2, 4, 31);
                        let args = &i.operands[..if pair && operation == CompareSwap {
                            5
                        } else {
                            3
                        }];
                        let explicit = rcw::assemble(p, 0, form, args);
                        if enabled {
                            let expected = varcha_core::Instruction { bytes: &[], ..i };
                            assert_eq!(built, Ok(expected));
                            assert_eq!(explicit, Ok(expected));
                        } else {
                            assert_eq!(built, Err(Error::Profile));
                            assert_eq!(explicit, Err(Error::Profile));
                        }
                    }
                }
            }
        }
    }
    assert_eq!(ids.len(), 64);
    assert_eq!(rcw::forms().len(), 64);
    assert_eq!(ids, rcw::forms().map(Form::code).collect());
}

#[test]
fn reserved_constrained_and_acquire_suppression() {
    for word in [
        0x1921_0c00u32,
        0x19fe_0c1f,
        0x5960_0c01,
        0x193f_9001,
        0x5920_a01f,
        0x59ff_b01f,
    ] {
        assert_eq!(
            decode(P, &word.to_le_bytes(), 0, State::default(), true),
            Err(Error::Invalid)
        );
    }
    for word in [0x1920_9000u32, 0x59f2_a012, 0x197e_b01e] {
        let b = word.to_le_bytes();
        let i = decode(P, &b, 0, State::default(), true).unwrap().0;
        assert!(!i.available);
        assert!(rcw::info(&i).unwrap().constrained);
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Operand));
    }
    // A discarded old value suppresses acquire. Discarding just the
    // input value or the second register of CASP does not.
    for (word, order) in [
        (0x19bf_0801u32, Relaxed),
        (0x19a1_081f, Acquire),
        (0x78e1_b01f, Release),
        (0x78ff_b001, AcqRel),
        (0x19be_0c1e, Acquire),
    ] {
        let b = word.to_le_bytes();
        let i = decode(P, &b, 0, State::default(), true).unwrap().0;
        assert_eq!(rcw::info(&i).unwrap().effective_order, order);
    }
    for word in [0x383f_8001u32, 0x1921_8000, 0x38bf_c020] {
        let b = word.to_le_bytes();
        let i = decode(
            P.with_options(LSE128 | LRCPC),
            &b,
            0,
            State::default(),
            true,
        )
        .unwrap()
        .0;
        assert!(atomic::info(&i).is_some());
        assert!(rcw::info(&i).is_none());
    }
    for n in 0..4 {
        let b = 0x1920_0881u32.to_le_bytes();
        assert_eq!(
            decode(P, &b[..n], 0, State::default(), false),
            Err(Error::NeedMore(4 - n))
        );
        assert_eq!(
            decode(P, &b[..n], 0, State::default(), true),
            Err(Error::Truncated)
        );
    }
}

#[cfg(feature = "asm")]
#[test]
fn typed_edits_revalidate_every_operand() {
    use varcha_core::Operand::{self, Reg};
    let casp = Form {
        operation: CompareSwap,
        order: AcqRel,
        pair: true,
        soft: false,
    };
    for (a, b, n) in [(2, 1, 0), (3, 2, 0), (0, 32, 1), (255, 2, 1), (2, 0, 32)] {
        assert_eq!(casp.assemble(P, 0, a, b, n), Err(Error::Operand));
    }
    for p in [A32, THUMB, A64.with_options(BIG_ENDIAN)] {
        assert_eq!(casp.assemble(p, 0, 2, 4, 31), Err(Error::Profile));
    }
    assert_eq!(casp.assemble(P, 2, 2, 4, 31), Err(Error::Alignment));
    let i = casp.assemble(P, 0, 2, 4, 31).unwrap();
    let mut changed = i;
    changed.operands[0] = Reg(62);
    changed.operands[1] = Reg(XZR);
    let mut out = [0; 4];
    assert_eq!(encode(&changed, 4, &mut out), Ok(4));
    assert_eq!(out, 0x19fe_0fe4u32.to_le_bytes());
    assert_eq!(rcw::info(&changed).unwrap().gpr_written, 1 << 30);

    let Mem(m) = i.operands[4] else { panic!() };
    use varcha_core::Memory;
    for (slot, arg) in [
        (0, Reg(3)),
        (0, Reg(SP)),
        (0, Reg(XZR)),
        (1, Reg(34)),
        (2, Reg(65535)),
        (3, Reg(39)),
        (4, Mem(Memory { base: XZR, ..m })),
        (
            4,
            Mem(Memory {
                displacement: 8,
                ..m
            }),
        ),
        (4, Mem(Memory { index: 3, ..m })),
        (
            4,
            Mem(Memory {
                target: Some(0),
                ..m
            }),
        ),
        (4, Mem(Memory { width: 128, ..m })),
        (4, Operand::None),
    ] {
        let mut bad = i;
        bad.operands[slot] = arg;
        assert!(rcw::info(&bad).is_none());
        assert_eq!(
            rcw::assemble(P, 0, casp, &bad.operands),
            Err(Error::Operand)
        );
        let mut out = [0x88; 4];
        assert_eq!(encode(&bad, 8, &mut out), Err(Error::Operand));
        assert_eq!(out, [0x88; 4]);
    }
    let clr = Form {
        operation: Clear,
        ..casp
    };
    for (a, b) in [(31, 1), (2, 31), (15, 15)] {
        assert_eq!(clr.assemble(P, 0, a, b, 31), Err(Error::Operand));
    }
    let mut i = clr.assemble(P, 0, 3, 7, 31).unwrap();
    assert_eq!(rcw::assemble(P, 0, clr, &i.operands), Err(Error::Operand));
    i.operands[1] = Reg(35);
    assert!(rcw::info(&i).unwrap().constrained);
    assert_eq!(encode(&i, 4, &mut []), Err(Error::Operand));
    i.operands[1] = Reg(36);
    i.operands[3] = Reg(40);
    assert_eq!(encode(&i, 4, &mut []), Err(Error::Operand));
    i.operands[3] = Operand::None;
    i.modifiers = WRITEBACK;
    assert!(rcw::info(&i).is_none());
    assert_eq!(encode(&i, 4, &mut []), Err(Error::Operand));
}

#[cfg(feature = "format")]
#[test]
fn register_tokens_keep_memory_and_pair_links() {
    use varcha_core::printing::{Options, Printer, Role};
    for (word, expected, slots) in [
        (0x59ff_0bffu32, "rcwscasal xzr, xzr, [sp]", &[0, 1, 2][..]),
        (
            0x19fe_0fe4,
            "rcwcaspal x30, xzr, x4, x5, [sp]",
            &[0, 1, 2, 3, 4],
        ),
    ] {
        let b = word.to_le_bytes();
        let i = decode(P, &b, 0, State::default(), true).unwrap().0;
        for no_aliases in [false, true] {
            let mut out = String::new();
            let mut seen = Vec::new();
            render(
                &i,
                &mut Printer::new(
                    &mut out,
                    Options {
                        no_aliases,
                        ..Default::default()
                    },
                    None,
                    Some(&mut |part| {
                        if part.role == Role::Register {
                            seen.push(part.operand.unwrap())
                        }
                    }),
                ),
            )
            .unwrap();
            assert_eq!(out, expected);
            assert_eq!(seen, slots);
        }
    }
}
