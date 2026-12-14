#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use varcha_arm::{load::*, *};
#[cfg(feature = "asm")]
use varcha_core::Operand::Reg;
#[cfg(feature = "encode")]
use varcha_core::Operand::{Imm, Mem};
use varcha_core::{Error, State};

#[test]
fn memory_and_register_effects() {
    // Words checked independently against llvm-mc 21.1.0.
    for (word, regs_in, regs_out, in_bytes, out_bytes, mods) in [
        (0x3890_0fe2u32, 1 << 31, 1 << 31 | 4, 1, 0, WRITEBACK),
        (0x38cf_f4a4, 32, 16 | 32, 1, 0, WRITEBACK | POST_INDEX),
        (0x78e0_d8e8, 129, 256, 2, 0, INDEXED), // W0 index
        (0xb8bf_f81f, 1, 0, 4, 0, INDEXED),     // XZR destination and index
        (0x3881_38e7, 128, 128, 1, 0, UNPRIVILEGED),
        (0x7810_0bff, 1 << 31, 0, 0, 2, UNPRIVILEGED),
        (
            0x68e0_03ff,
            1 << 31,
            1 << 31 | 1,
            8,
            0,
            WRITEBACK | POST_INDEX,
        ),
        (0x285f_8c21, 2, 10, 8, 0, 0),
        (0xa820_03e0, 1 << 31 | 1, 0, 0, 16, 0),
        (0xf8a0_dbe0, 1 << 31 | 1, 0, 0, 0, INDEXED),
        (0xf89e_0058, 4, 0, 0, 0, 0),
        (0xd87f_ffe0, 0, 0, 0, 0, 0),
    ] {
        let bytes = word.to_le_bytes();
        let p = A64.with_options(NO_FP | NO_ASIMD);
        let (i, _) = decode(p, &bytes, 0, State::default(), true).unwrap();
        assert_eq!(i.modifiers, mods, "{i:?}");
        assert_eq!(
            i.effects.read
                | i.effects.written
                | i.effects.cleared
                | i.effects.set
                | i.effects.undefined,
            0
        );
        let prefetch = in_bytes == 0 && out_bytes == 0;
        assert_eq!(
            effects(&i),
            Some(Effects {
                gpr_read: regs_in,
                gpr_written: regs_out,
                read_bytes: in_bytes,
                written_bytes: out_bytes,
                prefetch,
                constrained: false,
            }),
            "{i:?}"
        );
        if prefetch {
            assert_eq!((i.effects.reads, i.effects.writes), (0, 0));
        }
    }
}

#[test]
fn reserved_selectors_overlaps_and_disjoint_extensions() {
    for w in [
        0xb9c0_0020u32,
        0xf9c0_0020,
        0x6840_0420,
        0x6800_0020, // unallocated
        0xf880_0820,
        0xf880_0c20,
        0xf880_0420, // PRFM has no unprivileged or writeback modes
        0x38a2_2820,
        0xf8a0_0820, // sub-word extension
    ] {
        assert_eq!(
            decode(A64, &w.to_le_bytes(), 0, State::default(), true),
            Err(Error::Invalid),
            "{w:08x}"
        );
    }
    let b = 0x6902_0420u32.to_le_bytes();
    let (stgp, _) = decode(A64, &b, 0, State::default(), true).unwrap();
    assert_eq!(stgp.mnemonic, "stgp");
    assert!(!stgp.available);
    assert_eq!(Op::of(&stgp), None);
    assert_eq!(effects(&stgp), None);
    let b = 0xe842_0420u32.to_le_bytes();
    let (ldtnp, _) = decode(A64, &b, 0, State::default(), true).unwrap();
    assert_eq!(ldtnp.mnemonic, "ldtnp");
    assert!(!ldtnp.available);
    assert!(lsui::info(&ldtnp).is_some());
    assert_eq!(Op::of(&ldtnp), None);
    let unprivileged = effects(&ldtnp).unwrap();
    assert_eq!(unprivileged.read_bytes, 16);
    assert_eq!(resolve_address(&ldtnp, Some(0), None), Err(Error::Profile));
    let b = 0xf822_0420u32.to_le_bytes();
    let (auth, _) = decode(A64, &b, 0, State::default(), true).unwrap();
    assert_eq!(auth.mnemonic, "ldraa");
    assert!(!auth.available);
    assert_eq!(Op::of(&auth), None);
    assert_eq!(effects(&auth).unwrap().read_bytes, 8);
    let b = 0x3c22_6820u32.to_le_bytes();
    let (simd, _) = decode(A64, &b, 0, State::default(), true).unwrap();
    assert_eq!(Op::of(&simd), None);
    // FP transfers have their own builder but share the address and GPR query.
    assert_eq!(
        effects(&simd),
        Some(Effects {
            gpr_read: 6,
            written_bytes: 1,
            ..Default::default()
        })
    );
    assert_eq!(
        resolve_address(&simd, Some(4), Some(9)).unwrap().address,
        13
    );
    // A64 instruction fetch is little-endian even on a big-endian data system.
    assert_eq!(
        decode(A64.with_options(BIG_ENDIAN), &b, 0, State::default(), true),
        Err(Error::Profile)
    );
    assert_eq!(
        decode(A64, &b, 2, State::default(), true),
        Err(Error::Alignment)
    );
    assert_eq!(
        decode(A64, &b[..3], 0, State::default(), true),
        Err(Error::Truncated)
    );
}

#[test]
fn operation_identities() {
    let mut ids = std::collections::BTreeSet::new();
    for form in forms() {
        let id = form.code();
        assert!(ids.insert(id));
        assert_eq!(Op::from_code(id), Some(form));
        assert_eq!(Op::from_code(id | 1), None);
        let example = form.example().unwrap();
        assert_eq!(Op::of(&example), Some(form));
        assert!(example.bytes.is_empty());
        #[cfg(feature = "asm")]
        assert_eq!(
            form.assemble(example.profile, 0, example.operands()),
            Ok(example)
        );
    }
    assert_eq!(ids.len(), 209);
    for id in [
        0x6800_0000,
        0x3900_1000,
        0x38a0_0800,
        0x38a0_2800,
        0,
        0xffff_ffff,
    ] {
        assert_eq!(Op::from_code(id), None);
    }
    let code = |kind, addr| Op::single(kind, addr).map(Op::code);
    assert_eq!(code(Single::Ldr64, Address::Unsigned), Ok(0xf940_0000));
    assert_eq!(code(Single::Strh, Address::PostIndex), Ok(0x7800_0400));
    assert_eq!(code(Single::Ldrsw, Address::Unprivileged), Ok(0xb880_0800));
    assert_eq!(code(Single::Prfm, Address::PreIndex), Err(Error::Operand));
    assert_eq!(
        Op::pair(Pair::Ldpsw, PairAddress::NonTemporal),
        Err(Error::Operand)
    );
    assert_eq!(Op::literal(Literal::Ldrsw).code(), 0x9800_0000);
}

#[cfg(feature = "encode")]
#[test]
fn literal_relocation_and_checked_edits() {
    let bytes = 0xd87f_ffe0u32.to_le_bytes();
    let (mut i, _) = decode(A64, &bytes, 0x10_0000, State::default(), true).unwrap();
    let Mem(m) = i.operands[1] else { panic!() };
    assert_eq!((m.base, m.width, m.target), (PC, 0, Some(0x1f_fffc)));
    let mut out = [0xaa; 4];
    assert_eq!(encode(&i, 0x0f_fffc, &mut []), Err(Error::Range));
    assert_eq!(encode(&i, 0x30_0000, &mut out), Err(Error::Range));
    assert_eq!(out, [0xaa; 4]);
    assert_eq!(encode(&i, 0x2f_fffc, &mut out), Ok(4));
    assert_eq!(u32::from_le_bytes(out), 0xd880_0000);
    i.operands[0] = Imm(32);
    assert_eq!(encode(&i, i.ip, &mut []), Err(Error::Range));
    i.operands[0] = Imm(7);
    i.operands[1] = Mem(varcha_core::Memory {
        target: Some(5),
        ..m
    });
    assert_eq!(encode(&i, i.ip, &mut []), Err(Error::Alignment));

    for (word, delta, error) in [
        (0x79bf_ffe3u32, 8192, Error::Range),
        (0x79bf_ffe3, 3, Error::Alignment),
        (0x788f_f085, 256, Error::Range),
        (0x788f_f085, -257, Error::Range),
        (0x69df_94c2, -258, Error::Alignment),
        (0x69df_94c2, -260, Error::Range),
        (0xa820_03e0, 512, Error::Range),
    ] {
        let b = word.to_le_bytes();
        let (mut i, _) = decode(A64, &b, 0, State::default(), true).unwrap();
        for operand in &mut i.operands {
            if let Mem(m) = operand {
                m.displacement = delta;
            }
        }
        let mut out = [0xaa; 4];
        assert_eq!(encode(&i, 0, &mut out), Err(error));
        assert_eq!(out, [0xaa; 4]);
    }
}

#[cfg(feature = "asm")]
#[test]
fn typed_address_and_register_classes() {
    use varcha_core::Memory;
    let build = |extend, shifted, rt, mem| {
        Op::single(Single::Ldrsh32, Address::Register { extend, shifted })
            .unwrap()
            .assemble(A64, 0, &[Reg(rt), Mem(mem)])
    };
    let m = Memory {
        base: 39,
        index: 0,
        scale: 2,
        width: 16,
        ..Default::default()
    };
    let i = build(Extend::Sxtw, true, 8, m).unwrap();
    let mut out = [0; 4];
    assert_eq!(encode(&i, 0, &mut out), Ok(4));
    assert_eq!(u32::from_le_bytes(out), 0x78e0_d8e8);
    assert_eq!(build(Extend::Sxtw, false, 8, m), Err(Error::Operand));
    assert_eq!(build(Extend::Sxtx, true, 8, m), Err(Error::Operand));
    assert_eq!(build(Extend::Sxtw, true, 40, m), Err(Error::Operand));
    for wrong in [
        Memory { width: 32, ..m },
        Memory { base: XZR, ..m },
        Memory { index: WSP, ..m },
        Memory {
            target: Some(0),
            ..m
        },
        Memory {
            displacement: 1,
            ..m
        },
    ] {
        assert_eq!(build(Extend::Sxtw, true, 8, wrong), Err(Error::Operand));
    }
    let op = Op::pair(Pair::Ldpsw, PairAddress::PreIndex).unwrap();
    let pair = Mem(Memory {
        base: 38,
        width: 32,
        displacement: 252,
        ..Default::default()
    });
    let mut i = op.assemble(A64, 0, &[Reg(34), Reg(37), pair]).unwrap();
    assert_eq!(encode(&i, 0, &mut out), Ok(4));
    assert_eq!(u32::from_le_bytes(out), 0x69df_94c2);
    i.operands[1] = Reg(38);
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Invalid));
    assert_eq!(
        op.assemble(A32, 0, &[Reg(34), Reg(37), pair]),
        Err(Error::Profile)
    );
}

#[test]
#[cfg(all(feature = "format", feature = "encode"))]
fn llvm_21_1_checked_boundaries() {
    for (word, expected) in [
        (0x39ff_fc20u32, "ldrsb w0, [x1, #4095]"),
        (0x3890_0fe2, "ldrsb x2, [sp, #-256]!"),
        (0x38cf_f4a4, "ldrsb w4, [x5], #255"),
        (0x79bf_ffe3, "ldrsh x3, [sp, #8190]"),
        (0xb8bf_f81f, "ldrsw xzr, [x0, xzr, sxtx #2]"),
        (0x38a0_5bff, "ldrsb xzr, [sp, w0, uxtw #0]"),
        (0x78e0_d8e8, "ldrsh w8, [x7, w0, sxtw #1]"),
        (0x38d0_03e4, "ldursb w4, [sp, #-256]"),
        (0x788f_f085, "ldursh x5, [x4, #255]"),
        (0xb89f_f3e6, "ldursw x6, [sp, #-1]"),
        (0xb85f_c9e3, "ldtr w3, [x15, #-4]"),
        (0x3840_0820, "ldtrb w0, [x1]"),
        (0x3881_38e7, "ldtrsb x7, [x7, #19]"),
        (0x78df_eaac, "ldtrsh w12, [x21, #-2]"),
        (0xb88f_fbff, "ldtrsw xzr, [sp, #255]"),
        (0x7810_0bff, "sttrh wzr, [sp, #-256]"),
        (0xf80f_f908, "sttr x8, [x8, #255]"),
        (0x383f_7be7, "strb w7, [sp, xzr, lsl #0]"),
        (0xf87f_5be2, "ldr x2, [sp, wzr, uxtw #3]"),
        (0x68e0_03ff, "ldpsw xzr, x0, [sp], #-256"),
        (0x69df_94c2, "ldpsw x2, x5, [x6, #252]!"),
        (0x285f_8c21, "ldnp w1, w3, [x1, #252]"),
        (0xa820_03e0, "stnp x0, x0, [sp, #-512]"),
        (0xf8a0_dbe0, "prfm pldl1keep, [sp, w0, sxtw #3]"),
        (0xf980_0439, "prfm #25, [x1, #8]"),
        (0xf89e_0058, "prfum #24, [x2, #-32]"),
        (0xf88f_f3f5, "prfum pstl3strm, [sp, #255]"),
        (0xd87f_ffe0, "prfm pldl1keep, 0x1ffffc"),
        (0xd880_0013, "prfm pstl2strm, 0x0"),
    ] {
        let bytes = word.to_le_bytes();
        let (i, _) = decode(A64, &bytes, 0x100000, State::default(), true).unwrap();
        let mut text = String::new();
        format(&i, Default::default(), &mut text).unwrap();
        assert_eq!(text, expected);
        let mut out = [0xaa; 4];
        assert_eq!(encode(&i, i.ip, &mut out[..3]), Err(Error::Capacity(4)));
        assert_eq!(out, [0xaa; 4]);
        assert_eq!(encode(&i, i.ip, &mut out), Ok(4));
        assert_eq!(out, bytes);
    }
}

#[test]
fn range_prefetch_profile_and_roles() {
    use varcha_core::Operand;
    for (w, hint, meta, base, mask) in [
        (0xf8a2_4838u32, 0, 34, 33, 6),
        (0xf8bf_fbff, 63, XZR, SP, 1 << 31),
    ] {
        let raw = w.to_le_bytes();
        for enabled in [false, true] {
            let p = A64.with_extensions(if enabled { ext::RPRFM } else { 0 });
            let i = decode(p, &raw, 0, State::default(), true).unwrap().0;
            assert!(i.available);
            assert_eq!(i.mnemonic, "rprfm");
            assert_eq!(i.operands[0], Operand::Imm(hint));
            assert_eq!(i.operands[1], Operand::Reg(meta));
            let Operand::Mem(m) = i.operands[2] else {
                panic!()
            };
            assert_eq!((m.base, m.width, m.displacement), (base, 0, 0));
            assert_eq!(i.effects.reads, if enabled { 2 } else { 0 });
            let info = effects(&i).unwrap();
            assert_eq!(info.prefetch, enabled);
            assert_eq!(info.gpr_read, if enabled { mask } else { 0 });
            assert_eq!(
                (info.gpr_written, info.read_bytes, info.written_bytes),
                (0, 0, 0)
            );
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 4];
                encode(&i, 0, &mut out).unwrap();
                assert_eq!(out, raw);
                let mut bad = i;
                bad.operands[0] = Operand::Imm(64);
                assert_eq!(encode(&bad, 0, &mut out), Err(Error::Range));
                assert_eq!(out, raw);
            }
        }
    }
}

#[test]
fn ls64_windows_and_guarded_stores() {
    for (word, op, read, written, size) in [
        (0xf83f_d2d6u32, Op::LD64B, 1 << 22, 255 << 22, 64),
        (0xf83f_93e0, Op::ST64B, 0x800000ff, 0, 64),
        (0xf821_b020, Op::ST64BV, 255, 2, 64),
        (0xf83f_a3e0, Op::ST64BV0, 0x800000ff, 0, 64),
        (0xd91f_0c20, Op::GCSSTR, 3, 0, 8),
        (0xd91f_1fff, Op::GCSSTTR, 1 << 31, 0, 8),
    ] {
        let bytes = word.to_le_bytes();
        for (level, feature) in [0, ext::LS64, ext::LS64_V, ext::LS64_ACCDATA, ext::GCS]
            .into_iter()
            .enumerate()
        {
            let p = A64.with_extensions(feature);
            let i = decode(p, &bytes, 0, State::default(), true).unwrap().0;
            assert_eq!(Op::of(&i), Some(op));
            let enabled = match op {
                Op::ST64BV0 => level == 3,
                Op::ST64BV => matches!(level, 2 | 3),
                Op::LD64B | Op::ST64B => (1..=3).contains(&level),
                _ => level == 4,
            };
            assert_eq!(i.available, enabled);
            assert_eq!(i.modifiers & UNPRIVILEGED != 0, op == Op::GCSSTTR);
            let e = effects(&i).unwrap();
            assert_eq!((e.gpr_read, e.gpr_written), (read, written));
            assert_eq!(
                (e.read_bytes, e.written_bytes),
                if op == Op::LD64B {
                    (size, 0)
                } else {
                    (0, size)
                }
            );
            #[cfg(feature = "encode")]
            if !enabled {
                let mut out = [0xcc; 4];
                assert_eq!(encode(&i, 0, &mut out), Err(Error::Profile));
                assert_eq!(out, [0xcc; 4]);
            }
        }
    }
}

#[cfg(feature = "asm")]
#[test]
fn reject_invalid_ls64_edits() {
    for op in [Op::LD64B, Op::ST64B, Op::ST64BV, Op::ST64BV0] {
        let example = op.example().unwrap();
        let data = usize::from(op.status());
        for r in [0, 31, 33, 55, 56, XZR, SP] {
            let mut i = example;
            i.operands[data] = Reg(r);
            assert_eq!(
                op.assemble(example.profile, 0, i.operands()),
                Err(Error::Operand)
            );
        }
        let mut i = example;
        let Mem(ref mut m) = i.operands[data + 1] else {
            panic!()
        };
        m.displacement = 64;
        let mut out = [0xcc; 4];
        assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
        assert_eq!(out, [0xcc; 4]);
    }
}

#[test]
fn edited_transfers_derive_overlap_from_operands() {
    use varcha_core::Operand::Reg;
    for (word, slot, replacement) in [
        (0x3840_1c62u32, 0, 3), // ldrb w2, [x3, #1]! -> w3
        (0x2880_0462, 1, 3),    // stp w2, w1, [x3], #0 -> w3
        (0xa940_0462, 1, 34),   // ldp x2, x1, [x3] -> x2
        (0x6940_07ff, 1, XZR),  // ldpsw xzr, x1, [sp] -> xzr
    ] {
        let bytes = word.to_le_bytes();
        let mut i = decode(A64, &bytes, 0, State::default(), true).unwrap().0;
        assert!(i.available);
        let original = i.operands[slot];
        assert!(!effects(&i).unwrap().constrained);
        assert!(resolve_address(&i, Some(0x1000), None).is_ok());
        // Retaining the old bytes and availability must not hide a new overlap.
        i.operands[slot] = Reg(replacement);
        assert!(effects(&i).unwrap().constrained, "{i:?}");
        assert_eq!(resolve_address(&i, Some(0x1000), None), Err(Error::Profile));
        i.operands[slot] = original;
        i.available = false;
        assert!(!effects(&i).unwrap().constrained);
        assert_eq!(resolve_address(&i, Some(0x1000), None), Err(Error::Profile));
    }
}

#[test]
fn writeback_and_pair_constraints() {
    let mut total = 0;
    let mut limited = 0;
    let mut check = |word: u32, bad: bool| {
        let b = word.to_le_bytes();
        let i = decode(A64, &b, 0, State::default(), true).unwrap().0;
        assert_eq!(i.bytes, b);
        assert_eq!(i.available, !bad, "{word:08x}");
        let nominal = effects(&i).unwrap();
        assert_eq!(nominal.constrained, bad, "{word:08x}");
        let mut flipped = i;
        flipped.available = bad;
        assert_eq!(effects(&flipped), Some(nominal), "{word:08x}");
        assert_eq!(
            resolve_address(&flipped, Some(0x1000), None),
            Err(Error::Profile)
        );
        total += 1;
        if bad {
            limited += 1;
            #[cfg(feature = "encode")]
            {
                let mut out = [0x55; 4];
                assert_eq!(encode(&i, 0, &mut out), Err(Error::Invalid));
                assert_eq!(out, [0x55; 4]);
            }
            #[cfg(feature = "asm")]
            assert_eq!(
                Op::of(&i).unwrap().assemble(A64, 0, i.operands()),
                Err(Error::Invalid)
            );
        }
    };
    for key in [0u32, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 13] {
        for mode in [1, 3] {
            let code = 0x3800_0000 | (key >> 2) << 30 | (key & 3) << 22 | mode << 10;
            for fields in 0..1024 {
                check(
                    code | fields,
                    fields >> 5 == fields & 31 && fields >> 5 != 31,
                );
            }
        }
    }
    for (code, load) in [
        (0x2800_0000, false),
        (0x2840_0000, true),
        (0x6840_0000, true),
        (0xa800_0000, false),
        (0xa840_0000, true),
    ] {
        for mode in 0..4 {
            if code == 0x6840_0000 && mode == 0 {
                continue;
            }
            for n in 0..32 {
                for t in 0..32 {
                    for t2 in 0..32 {
                        let duplicate = load && t == t2;
                        let writeback = matches!(mode, 1 | 3) && n != 31 && [t, t2].contains(&n);
                        check(
                            code | mode << 23 | t2 << 10 | n << 5 | t,
                            duplicate || writeback,
                        );
                    }
                }
            }
        }
    }
    assert_eq!(total, 649_216);
    assert_eq!(limited, 26 * 31 + 11 * 1024 + 4 * 31 * 63 + 6 * 31 * 62);
}
