//! A64 LSFE forms, order, effects and malformed operands. Example words from
//! llvm-mc 21.1.0, register and FP control rules from DDI0602.
#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use varcha_arm::{
    fpatomic::{self, Access::*, Form, Operation::*, Order, Precision::*},
    *,
};
use varcha_core::{
    Effects, Error, Flow,
    Operand::{Mem, Reg},
    Profile, State,
};

const P: Profile = A64.with_extensions(ext::LSFE);

#[test]
fn words_effects_and_order() {
    // word, text, precision, order, source, destination, base
    for (word, expected, precision, order, rs, rt, rn) in [
        (
            0x3c20_0041u32,
            "ldbfadd h0, h1, [x2]",
            Bf16,
            Order::Relaxed,
            0,
            Some(1),
            2,
        ),
        (
            0x7ca0_005f,
            "ldfadda h0, h31, [x2]",
            F16,
            Order::Acquire,
            0,
            Some(31),
            2,
        ),
        (
            0x7c20_805f,
            "stfadd h0, [x2]",
            F16,
            Order::Relaxed,
            0,
            None,
            2,
        ),
        (
            0x3cff_63ff,
            "ldbfmaxnmal h31, h31, [sp]",
            Bf16,
            Order::AcqRel,
            31,
            Some(31),
            31,
        ),
        (
            0x3c7f_e3ff,
            "stbfmaxnml h31, [sp]",
            Bf16,
            Order::Release,
            31,
            None,
            31,
        ),
        (
            0x7c63_43ff,
            "ldfmaxl h3, h31, [sp]",
            F16,
            Order::Release,
            3,
            Some(31),
            31,
        ),
        (
            0xbce0_50ff,
            "ldfminal s0, s31, [x7]",
            F32,
            Order::AcqRel,
            0,
            Some(31),
            7,
        ),
        (
            0xbc60_c1ff,
            "stfmaxl s0, [x15]",
            F32,
            Order::Release,
            0,
            None,
            15,
        ),
        (
            0xfc7f_801f,
            "stfaddl d31, [x0]",
            F64,
            Order::Release,
            31,
            None,
            0,
        ),
        (
            0xfce0_705f,
            "ldfminnmal d0, d31, [x2]",
            F64,
            Order::AcqRel,
            0,
            Some(31),
            2,
        ),
    ] {
        let bytes = word.to_le_bytes();
        let (i, state) = decode(P, &bytes, 0x400, State::default(), true).unwrap();
        assert_eq!(state, State::default());
        assert_eq!(
            (i.available, i.flow, i.advance, i.modifiers),
            (true, Flow::Next, 4, 0)
        );
        assert_eq!(i.mnemonic, expected.split_whitespace().next().unwrap());
        let meta = fpatomic::info(&i).unwrap();
        let regs = simd::effects(&i).unwrap();
        assert_eq!(
            (
                regs.vector_read,
                regs.vector_written,
                regs.gpr_read,
                regs.gpr_written
            ),
            (meta.v_read, meta.v_written, meta.gpr_read, 0)
        );
        assert_eq!(meta.form.precision, precision);
        assert_eq!(meta.form.access.order(), order);
        assert_eq!(meta.form.access.returns_old(), rt.is_some());
        assert_eq!(meta.extensions, ext::LSFE);
        assert_eq!(
            (meta.gpr_read, meta.v_read, meta.v_written),
            (1 << rn, 1 << rs, rt.map_or(0, |t| 1 << t))
        );
        assert_eq!(meta.tagchecked, rn != 31);
        assert!(meta.reads_fpcr && !meta.writes_fpsr);
        assert_eq!(i.operands[0], Reg(precision.view().reg(rs).unwrap()));
        let index = if let Some(t) = rt {
            assert_eq!(i.operands[1], Reg(precision.view().reg(t).unwrap()));
            assert_eq!(
                i.effects,
                Effects {
                    reads: 5,
                    writes: 6,
                    ..Effects::default()
                }
            );
            2
        } else {
            assert_eq!(
                i.effects,
                Effects {
                    reads: 3,
                    writes: 2,
                    ..Effects::default()
                }
            );
            1
        };
        let Mem(mem) = i.operands[index] else {
            panic!()
        };
        assert_eq!(
            (mem.base, mem.width),
            (if rn == 31 { SP } else { 32 + rn }, meta.element_bits)
        );
        assert_eq!(meta.element_bits, precision.view().element_bits());
        assert!(atomic::info(&i).is_none());
        #[cfg(feature = "format")]
        {
            let mut shown = String::new();
            format(&i, Default::default(), &mut shown).unwrap();
            assert_eq!(shown, expected);
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 4];
            check_move(&i).unwrap();
            assert_eq!(encode(&i, u64::MAX - 3, &mut out), Ok(4));
            assert_eq!(out, bytes);
            assert_eq!(encode(&i, 0, &mut []), Err(Error::Capacity(4)));
        }
    }
}

#[test]
fn selector_inventory_and_independent_feature() {
    let mut ids = std::collections::BTreeSet::new();
    for (size, precision) in [(0u32, Bf16), (1, F16), (2, F32), (3, F64)] {
        for (opcode, operation) in [(0, Add), (4, Max), (5, Min), (6, MaxNum), (7, MinNum)] {
            for (bits, access) in [
                (0x3c22_0020, Load),
                (0x3ca2_0020, LoadAcquire),
                (0x3c62_0020, LoadRelease),
                (0x3ce2_0020, LoadAcqRel),
                (0x3c22_803f, Store),
                (0x3c62_803f, StoreRelease),
            ] {
                let word = bits | size << 30 | opcode << 12;
                let b = word.to_le_bytes();
                let f = Form {
                    operation,
                    precision,
                    access,
                };
                assert_eq!(Form::from_code(f.code()), Some(f));
                assert_eq!(Form::from_code(word), None);
                assert!(ids.insert(f.code()));
                for (p, available) in [
                    (P, true),
                    (P.with_options(NO_ASIMD), true),
                    (A64, false),
                    (A64.with_options(NO_FP), false),
                    (A64.with_options(LSE128 | FP16 | BF16), false),
                ] {
                    let i = decode(p, &b, 0, State::default(), true).unwrap().0;
                    assert_eq!(Form::of(&i), Some(f));
                    assert_eq!(i.available, available);
                    assert_eq!(i.code, f.code());
                    #[cfg(feature = "encode")]
                    {
                        let mut out = [0x88; 4];
                        if available {
                            assert_eq!(encode(&i, 4, &mut out), Ok(4));
                            assert_eq!(out, b);
                        } else {
                            assert_eq!(encode(&i, 4, &mut out), Err(Error::Profile));
                            assert_eq!(out, [0x88; 4]);
                        }
                    }
                    #[cfg(feature = "asm")]
                    {
                        let rt = access.returns_old().then_some(0);
                        let built = f.assemble(p, 0, 2, rt, 1);
                        let explicit = fpatomic::assemble(
                            p,
                            0,
                            f,
                            &i.operands[..if rt.is_some() { 3 } else { 2 }],
                        );
                        if available {
                            let expected = varcha_core::Instruction { bytes: &[], ..i };
                            assert_eq!(built, Ok(expected));
                            assert_eq!(explicit, Ok(expected));
                            let op = simd::Op::of(&i).unwrap();
                            assert_eq!(simd::assemble(p, 0, op, i.operands()), Ok(expected));
                        } else {
                            assert_eq!(built, Err(Error::Profile));
                            assert_eq!(explicit, Err(Error::Profile));
                        }
                    }
                }
            }
        }
    }
    assert_eq!(ids.len(), 120);
    assert_eq!(fpatomic::forms().len(), 120);
    assert_eq!(ids, fpatomic::forms().map(Form::code).collect());
    for p in [
        P.with_options(NO_FP),
        P.with_options(BIG_ENDIAN),
        A32.with_extensions(ext::LSFE),
        THUMB.with_extensions(ext::LSFE),
    ] {
        assert_eq!(check_profile(p), Err(Error::Profile));
    }
}

#[test]
fn reserved_and_adjacent_fields() {
    // o3 = 1 forbids acquire and demands Rt=31. Values opc 1..3
    // are not LSFE operations with either setting of o3.
    for size in 0u32..4 {
        for order in 0..4 {
            for op in 0..16 {
                for rt in 0..32 {
                    let w = 0x3c20_0000 | size << 30 | order << 22 | op << 12 | rt;
                    let bytes = w.to_le_bytes();
                    let got = decode(P, &bytes, 0, State::default(), true);
                    if (1..=3).contains(&(op & 7)) || op >= 8 && (rt != 31 || order >= 2) {
                        assert_eq!(got, Err(Error::Invalid), "{w:08x}");
                    } else {
                        assert!(got.unwrap().0.available);
                    }
                }
            }
        }
    }
    for (w, name) in [
        (0xfc1f_83e0u32, "stur"),
        (0x3c40_0041, "ldur"),
        (0x3c60_6941, "ldr"),
        (0x3820_0041, "ldaddb"),
    ] {
        let bytes = w.to_le_bytes();
        // Adjacent load/store families can still have independent coverage gaps.
        match decode(P.with_options(LSE), &bytes, 0, State::default(), true) {
            Ok((i, _)) => {
                assert_eq!(i.mnemonic, name);
                assert_eq!(fpatomic::info(&i), None);
            }
            Err(Error::Unsupported) => {}
            other => panic!("{w:08x} {other:?}"),
        }
    }
    for n in 0..4 {
        let b = 0x3c20_0041u32.to_le_bytes();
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
fn edits_and_no_return_construction() {
    use varcha_core::{Memory, Operand};
    let form = Form {
        operation: MaxNum,
        precision: Bf16,
        access: LoadAcqRel,
    };
    let store = Form {
        access: StoreRelease,
        ..form
    };
    let i = form.assemble(P, 0, 31, Some(31), 31).unwrap();
    let j = store.assemble(P, 0, 31, None, 31).unwrap();
    assert_eq!(i.mnemonic, "ldbfmaxnmal");
    assert_eq!(j.mnemonic, "stbfmaxnml");
    for (rs, rt, rn) in [
        (0, None, 1),
        (32, Some(0), 0),
        (0, Some(32), 1),
        (1, Some(0), 255),
    ] {
        assert_eq!(form.assemble(P, 0, rs, rt, rn), Err(Error::Operand));
    }
    assert_eq!(store.assemble(P, 0, 1, Some(31), 1), Err(Error::Operand));
    assert_eq!(form.assemble(A32, 0, 1, Some(1), 1), Err(Error::Profile));
    assert_eq!(form.assemble(P, 1, 1, Some(1), 1), Err(Error::Alignment));
    assert_eq!(
        fpatomic::assemble(P, 0, store, &j.operands),
        Err(Error::Operand)
    );
    assert_eq!(
        fpatomic::assemble(P, 0, store, &i.operands[..3]),
        Err(Error::Operand)
    );
    let Mem(m) = i.operands[2] else { panic!() };
    let mut changed = i;
    changed.operands[0] = Reg(FpView::H.reg(1).unwrap());
    changed.operands[1] = Reg(FpView::H.reg(4).unwrap());
    changed.operands[2] = Mem(Memory { base: 32, ..m });
    let meta = fpatomic::info(&changed).unwrap();
    assert_eq!((meta.gpr_read, meta.v_read, meta.v_written), (1, 2, 16));
    let mut out = [0; 4];
    assert_eq!(encode(&changed, 4, &mut out), Ok(4));
    assert_eq!(out, 0x3ce1_6004u32.to_le_bytes());
    for (slot, arg) in [
        (0, Reg(65535)),
        (1, Reg(XZR)),
        (1, Reg(FpView::S.reg(1).unwrap())),
        (0, Reg(FpView::V4H.reg(31).unwrap())),
        (2, Mem(Memory { base: XZR, ..m })),
        (2, Mem(Memory { base: WSP, ..m })),
        (2, Mem(Memory { index: 3, ..m })),
        (2, Mem(Memory { width: 32, ..m })),
        (2, Mem(Memory { scale: 1, ..m })),
        (
            2,
            Mem(Memory {
                target: Some(0),
                ..m
            }),
        ),
        (
            2,
            Mem(Memory {
                displacement: 1,
                ..m
            }),
        ),
        (2, Operand::None),
        (4, Reg(0)),
    ] {
        let mut bad = i;
        bad.operands[slot] = arg;
        assert!(fpatomic::info(&bad).is_none());
        let mut out = [0x88; 4];
        assert_eq!(encode(&bad, 8, &mut out), Err(Error::Operand));
        assert_eq!(out, [0x88; 4]);
    }
    let mut bad = j;
    bad.modifiers = WRITEBACK;
    assert_eq!(encode(&bad, 0, &mut []), Err(Error::Operand));
    bad = j;
    bad.code &= !31;
    assert_eq!(encode(&bad, 0, &mut []), Err(Error::Operand));
    bad = j;
    bad.operands[2] = i.operands[1];
    assert_eq!(encode(&bad, 0, &mut []), Err(Error::Operand));
}

#[cfg(feature = "format")]
#[test]
fn tokens_preserve_scalar_register_31_and_memory() {
    use varcha_core::printing::{Options, Printer, Role};
    for (word, expected, slots) in [
        (0x3cff_63ffu32, "ldbfmaxnmal h31, h31, [sp]", &[0, 1, 2][..]),
        (0x3c7f_e3ff, "stbfmaxnml h31, [sp]", &[0, 1][..]),
    ] {
        let b = word.to_le_bytes();
        let i = decode(P, &b, 0, State::default(), true).unwrap().0;
        for no_aliases in [false, true] {
            let mut text = String::new();
            let mut seen = Vec::new();
            render(
                &i,
                &mut Printer::new(
                    &mut text,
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
            assert_eq!(text, expected);
            assert_eq!(seen, slots);
        }
    }
}
