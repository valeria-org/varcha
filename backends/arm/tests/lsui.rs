//! LSUI operand, qualification and ordering checks independent of formatting.
#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use varcha_arm::{
    lsui::{Form, Operation::*, Order::*, PairAddress::*, Size::*, forms, info},
    *,
};
use varcha_core::{
    Error, Instruction,
    Operand::{Mem, Reg},
    Profile, State,
};

const P: Profile = A64.with_extensions(ext::LSUI);

fn inspect(word: u32, test: impl FnOnce(Instruction<'_>)) {
    let b = word.to_le_bytes();
    let (i, state) = decode(P, &b, 0x400, State::default(), true).unwrap();
    assert_eq!(i.advance, 4);
    assert_eq!(i.bytes, b);
    assert_eq!(state, State::default());
    assert_eq!(i.modifiers & UNPRIVILEGED, UNPRIVILEGED);
    assert_eq!(
        (i.effects.read, i.effects.written, i.effects.undefined),
        (0, 0, 0)
    );
    test(i);
}

#[test]
fn catalog_and_profiles() {
    let mut ids = std::collections::BTreeSet::new();
    for f in forms() {
        let i = f.example();
        assert!(ids.insert(i.code));
        assert_eq!(i.code, f.code());
        assert_eq!(Form::of(&i), Some(f));
        assert_eq!(i.mnemonic, f.mnemonic());
        assert!(i.available && i.bytes.is_empty());
        assert_eq!(i.advance, 4);
        assert!(atomic::form(&i).is_none());
        assert!(load::Op::of(&i).is_none());
        assert!(rcw::Form::of(&i).is_none());
        assert!(mops::Form::of(&i).is_none());
        assert!(Form::from_code(f.code() | 1).is_none());
        if let Some(address) = f.pair_address() {
            assert_eq!(Form::pair(f.operation() == Load, f.vector(), address), f);
        } else {
            assert_eq!(
                Form::atomic(f.operation(), f.order(), f.atomic_size().unwrap()),
                Ok(f)
            );
        }
        let m = info(&i).unwrap();
        assert!(m.tagchecked && !m.constrained);
        assert_eq!(m.order, m.effective_order);
        assert_eq!(m.writeback, i.modifiers & WRITEBACK != 0);
        assert_eq!(m.non_temporal, f.pair_address() == Some(NonTemporal));
        let word = f.code()
            | 4 << 5
            | match f.operation() {
                Load | Store => 1 << 10,
                LoadExclusive => 0,
                _ => 2 << 16,
            };
        let b = word.to_le_bytes();
        for (profile, enabled) in [
            (P, true),
            (P.with_options(NO_ASIMD), true),
            (P.with_options(NO_FP), !f.vector()),
            (A64, false),
            (
                A64.with_options(LSE128 | LRCPC2)
                    .with_extensions(ext::LRCPC3 | ext::THE | ext::D128 | ext::LS64),
                false,
            ),
        ] {
            let got = decode(profile, &b, 0, State::default(), true).unwrap().0;
            assert_eq!(got.available, enabled, "{profile:?} {f:?}");
            assert_eq!(info(&got), Some(m));
            assert_eq!(got.operands, i.operands);
            assert_eq!(got.effects, i.effects);
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 4];
                if enabled {
                    assert_eq!(encode(&got, 0x8000, &mut out), Ok(4));
                    assert_eq!(out, b);
                } else {
                    assert_eq!(encode(&got, 0x8000, &mut out), Err(Error::Profile));
                    assert_eq!(out, [0; 4]);
                }
            }
        }
        #[cfg(feature = "asm")]
        {
            assert_eq!(f.assemble(P, 0, i.operands()), Ok(i));
            assert_eq!(f.assemble(A64, 0, i.operands()), Err(Error::Profile));
            if f.vector() {
                assert_eq!(
                    simd::assemble(P, 0, simd::Op::of(&i).unwrap(), i.operands()),
                    Ok(i)
                );
                assert_eq!(
                    f.assemble(P.with_options(NO_FP), 0, i.operands()),
                    Err(Error::Profile)
                );
            }
        }
        let mut edited = i;
        edited.profile = A32;
        assert!(info(&edited).is_none());
        edited.profile = Profile::new(varcha_core::Target::X86, 64);
        assert!(Form::of(&edited).is_none());
    }
    assert_eq!(ids.len(), 64);
    for p in [
        P.with_options(BIG_ENDIAN),
        A32.with_extensions(ext::LSUI),
        THUMB.with_extensions(ext::LSUI),
    ] {
        assert_eq!(check_profile(p), Err(Error::Profile));
    }
    for (op, order, size) in [
        (LoadExclusive, Release, Double),
        (StoreExclusive, Acquire, Word),
        (CompareSwap, Relaxed, Word),
        (CompareSwap, Acquire, PairWord),
        (Add, AcquirePc, Double),
        (Swap, Release, PairDouble),
        (Clear, Release, Byte),
        (Xor, Relaxed, Double),
        (Load, Relaxed, Double),
    ] {
        assert_eq!(Form::atomic(op, order, size), Err(Error::Operand));
    }
}

#[test]
fn zero_destination_and_dual_register_ordering() {
    // LDATXR uses unconditional acquire. Arithmetic and SWPT use Rt,
    // CAST uses Rs and CASPT retains acquire for the X30,XZR pair.
    for (word, name, order, effective, read, written) in [
        (0xc95f_ffff, "ldatxr", Acquire, Acquire, 1 << 31, 0),
        (0x895f_fc1f, "ldatxr", Acquire, Acquire, 1, 0),
        (0xc95f_7c1f, "ldtxr", Relaxed, Relaxed, 1, 0),
        (0xc9df_fc20, "casalt", AcqRel, Release, 3, 0),
        (0xc9c0_7c3f, "casat", Acquire, Acquire, 3, 1),
        (0x49de_fc20, "caspalt", AcqRel, AcqRel, 3 | 1 << 30, 1 << 30),
        (0x19a2_043f, "ldtadda", Acquire, Relaxed, 6, 0),
        (0x59e2_143f, "ldtclral", AcqRel, Release, 6, 0),
        (0x19ff_3420, "ldtsetal", AcqRel, AcqRel, 2, 1),
        (0x59ff_87ff, "swptal", AcqRel, Release, 1 << 31, 0),
        (0xc902_fc20, "stltxr", Release, Release, 3, 4),
        (0x891f_7fe4, "sttxr", Relaxed, Relaxed, 1 << 31 | 16, 0),
    ] {
        inspect(word, |i| {
            assert_eq!(i.mnemonic, name);
            let meta = info(&i).unwrap();
            assert!(i.available && !meta.constrained);
            assert_eq!((meta.order, meta.effective_order), (order, effective));
            assert_eq!((meta.gpr_read, meta.gpr_written), (read, written));
            assert_eq!(meta.tagchecked, word >> 5 & 31 != 31);
            assert_eq!(
                meta.conditional_write,
                matches!(meta.form.operation(), StoreExclusive | CompareSwap)
            );
        });
    }
}

#[test]
fn access_sizes_and_operands() {
    for (word, read, write, read_bytes, written_bytes) in [
        (0x895f_fc20, 2, 1, 4, 0),
        (0xc902_fc20, 2, 5, 0, 8),
        (0xc982_7c20, 7, 5, 8, 8),
        (0x4982_7c20, 31, 19, 16, 16),
        (0x1922_0420, 5, 6, 4, 4),
        (0x59e2_8420, 5, 6, 8, 8),
        (0xe842_0420, 4, 3, 16, 0),
        (0xe980_07e0, 3, 4, 0, 16),
        (0xedc0_7be1, 4, 3, 32, 0),
        (0xec00_7be1, 3, 4, 0, 32),
    ] {
        inspect(word, |i| {
            let meta = info(&i).unwrap();
            assert_eq!((i.effects.reads, i.effects.writes), (read, write));
            assert_eq!(
                (meta.read_bytes, meta.written_bytes),
                (read_bytes, written_bytes)
            );
            assert_eq!(
                meta.element_bits / 8 * meta.elements,
                read_bytes.max(written_bytes)
            );
            assert!(
                matches!(i.operands().last(),Some(Mem(m)) if m.width==u16::from(meta.element_bits))
            );
        });
    }
    inspect(0x49de_fc20, |i| {
        assert_eq!(&i.operands[..4], &[Reg(62), Reg(XZR), Reg(32), Reg(33)]);
    });
    inspect(0xc902_fc20, |i| {
        assert_eq!(&i.operands[..2], &[Reg(2), Reg(32)]);
    });
}

#[test]
fn overlap_constraints_and_should_be_one_fields() {
    for s in 0..32 {
        for t in 0..32 {
            for n in 0..32 {
                for base in [0x8900_7c00, 0xc900_fc00] {
                    let word = base | s << 16 | n << 5 | t;
                    inspect(word, |i| {
                        let bad = s == t || s == n && n != 31;
                        assert_eq!(i.available, !bad);
                        assert_eq!(info(&i).unwrap().constrained, bad);
                        assert_eq!(i.modifiers, UNPRIVILEGED);
                    });
                }
            }
        }
    }
    // Exclusive Rs (on load) and Rt2 are Should-Be-One. In contrast
    // CAST and CASPT require 11111 in bits 14:10.
    for field in 0..31 {
        for word in [
            0x895f_0020 | field << 10,
            0xc940_fc20 | field << 16,
            0x8902_0020 | field << 10,
        ] {
            inspect(word, |i| {
                assert!(!i.available);
                assert_eq!(i.modifiers, ATOMIC_SBO | UNPRIVILEGED);
                assert!(info(&i).unwrap().constrained);
                #[cfg(feature = "encode")]
                assert_eq!(encode(&i, i.ip, &mut []), Err(Error::Operand));
            });
        }
        for word in [0x4982_0020u32, 0xc982_8020] {
            let b = (word | field << 10).to_le_bytes();
            assert_eq!(
                decode(P, &b, 0, State::default(), true),
                Err(Error::Invalid)
            );
        }
    }
    for word in [0x4981_7c20u32, 0x49c2_fc21, 0x1920_2400, 0x5920_f400] {
        assert_eq!(
            decode(P, &word.to_le_bytes(), 0, State::default(), true),
            Err(Error::Invalid)
        );
    }
}

#[test]
fn pairs_displacements_overlap_and_masks() {
    for q in [false, true] {
        for load in [false, true] {
            for mode in [NonTemporal, Offset, PreIndex, PostIndex] {
                let f = Form::pair(load, q, mode);
                for units in -64i64..=63 {
                    for (n, t, t2) in [(31, 31, 1), (3, 3, 4), (30, 12, 30), (1, 4, 4), (7, 31, 31)]
                    {
                        let w = f.code() | (units as u32 & 127) << 15 | t2 << 10 | n << 5 | t;
                        inspect(w, |i| {
                            let wb = matches!(mode, PreIndex | PostIndex);
                            let overlap =
                                load && t == t2 || wb && !q && n != 31 && (n == t || n == t2);
                            let meta = info(&i).unwrap();
                            assert_eq!(meta.constrained, overlap);
                            assert_eq!(i.available, !overlap);
                            assert_eq!(meta.writeback, wb);
                            assert_eq!(meta.tagchecked, wb || n != 31);
                            assert_eq!(i.modifiers & POST_INDEX != 0, mode == PostIndex);
                            let Mem(m) = i.operands[2] else { panic!() };
                            assert_eq!(m.displacement, units * if q { 16 } else { 8 });
                            let data = (1 << t) | (1 << t2);
                            let gpr = if q { 0 } else { data & 0x7fff_ffff };
                            assert_eq!(meta.gpr_read, (1 << n) | if !load { gpr } else { 0 });
                            assert_eq!(
                                meta.gpr_written,
                                (if wb { 1 << n } else { 0 }) | if load { gpr } else { 0 }
                            );
                            assert_eq!(meta.vector_read, if q && !load { data } else { 0 });
                            assert_eq!(meta.vector_written, if q && load { data } else { 0 });
                            if q {
                                let v = simd::effects(&i).unwrap();
                                assert_eq!(
                                    (v.gpr_read, v.gpr_written, v.vector_read, v.vector_written),
                                    (
                                        meta.gpr_read,
                                        meta.gpr_written,
                                        meta.vector_read,
                                        meta.vector_written
                                    )
                                );
                            }
                            #[cfg(feature = "encode")]
                            {
                                let mut out = [0xcc; 4];
                                if overlap {
                                    assert_eq!(encode(&i, i.ip, &mut out), Err(Error::Operand));
                                    assert_eq!(out, [0xcc; 4]);
                                } else {
                                    assert_eq!(encode(&i, 0x8000, &mut out), Ok(4));
                                    assert_eq!(out, w.to_le_bytes());
                                }
                            }
                        });
                    }
                }
            }
        }
    }
}

#[cfg(feature = "asm")]
#[test]
fn checked_edits_validate_before_emitting() {
    use varcha_core::Operand;
    let f = Form::pair(true, true, PreIndex);
    let mut i = f.example();
    let Mem(m) = i.operands[2] else { panic!() };
    assert_eq!(f.assemble(P, 0, &[Reg(0); 6]), Err(Error::Operand));
    assert_eq!(f.assemble(P, 2, i.operands()), Err(Error::Alignment));
    i.operands[0] = simd::reg(FpView::Q, 31).unwrap();
    for (disp, err) in [
        (8, Error::Alignment),
        (-1040, Error::Range),
        (1024, Error::Range),
        (i64::MIN, Error::Range),
    ] {
        let mut bad = m;
        bad.displacement = disp;
        i.operands[2] = Mem(bad);
        assert_eq!(encode(&i, 0, &mut []), Err(err));
        assert_eq!(f.assemble(P, 0, i.operands()), Err(err));
    }
    let mut edited = m;
    edited.displacement = -1024;
    edited.base = SP;
    i.operands[2] = Mem(edited);
    let mut out = [0; 4];
    assert_eq!(encode(&i, 0x400, &mut out), Ok(4));
    assert_eq!(out, 0xede0_07ffu32.to_le_bytes());
    assert_eq!(info(&i).unwrap().vector_written, 1 << 31 | 2);
    for (slot, value) in [
        (0, Reg(XZR)),
        (0, Reg(u16::MAX)),
        (1, simd::reg(FpView::Q, 31).unwrap()),
        (
            2,
            Mem(varcha_core::Memory {
                width: 64,
                ..edited
            }),
        ),
        (
            2,
            Mem(varcha_core::Memory {
                base: XZR,
                ..edited
            }),
        ),
        (
            2,
            Mem(varcha_core::Memory {
                target: Some(0),
                ..edited
            }),
        ),
        (2, Mem(varcha_core::Memory { scale: 1, ..edited })),
        (3, Reg(32)),
        (1, Operand::None),
    ] {
        let mut bad = i;
        bad.operands[slot] = value;
        assert_eq!(encode(&bad, 0, &mut []), Err(Error::Operand));
    }
    i.modifiers ^= UNPRIVILEGED;
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Operand));
    assert_eq!(info(&i), None);
    let mut casp = Form::atomic(CompareSwap, Release, PairDouble)
        .unwrap()
        .example();
    casp.operands[0] = Reg(62);
    assert_eq!(encode(&casp, 0, &mut []), Err(Error::Operand));
    casp.operands[1] = Reg(XZR);
    assert_eq!(encode(&casp, 0, &mut out), Ok(4));
    assert_eq!(out, 0x499e_fc80u32.to_le_bytes());
    casp.operands[2] = Reg(33);
    assert_eq!(encode(&casp, 0, &mut []), Err(Error::Operand));
}

#[cfg(feature = "format")]
#[test]
fn preferred_store_aliases_keep_original_operand_numbers() {
    use varcha_core::printing::{Options, Printer, Role};
    for (word, expanded, preferred) in [
        (0x1922_043f, "ldtadd w2, wzr, [x1]", "sttadd w2, [x1]"),
        (0x5962_17ff, "ldtclrl x2, xzr, [sp]", "sttclrl x2, [sp]"),
        (0x1922_343f, "ldtset w2, wzr, [x1]", "sttset w2, [x1]"),
        (
            0x19a2_043f,
            "ldtadda w2, wzr, [x1]",
            "ldtadda w2, wzr, [x1]",
        ),
        (
            0x59e2_143f,
            "ldtclral x2, xzr, [x1]",
            "ldtclral x2, xzr, [x1]",
        ),
        (0x1922_843f, "swpt w2, wzr, [x1]", "swpt w2, wzr, [x1]"),
    ] {
        inspect(word, |i| {
            for no_aliases in [false, true] {
                let mut out = String::new();
                let mut slots = Vec::new();
                let mut observe = |part: varcha_core::printing::Part| {
                    if part.role == Role::Register {
                        slots.push(part.operand.unwrap());
                    }
                };
                render(
                    &i,
                    &mut Printer::new(
                        &mut out,
                        Options {
                            no_aliases,
                            ..Default::default()
                        },
                        None,
                        Some(&mut observe),
                    ),
                )
                .unwrap();
                assert_eq!(out, if no_aliases { expanded } else { preferred });
                assert_eq!(
                    slots,
                    if no_aliases || expanded == preferred {
                        &[0, 1, 2][..]
                    } else {
                        &[0, 2][..]
                    }
                );
            }
        });
    }
}
