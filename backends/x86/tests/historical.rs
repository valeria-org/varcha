use varcha_core::{Effects, Error, Flow, Operand, Profile, Target};
use varcha_x86::{HistoricalOp::*, Register as R, *};

fn profile(mode: u32, ext: u64) -> Profile {
    Profile::new(Target::X86, mode).with_extensions_1(ext)
}

#[cfg(feature = "encode")]
fn encoded(i: &varcha_core::Instruction<'_>, ip: u64) -> Vec<u8> {
    let mut out = [0; 15];
    let (n, fields) = encode_fields(i, ip, &mut out).unwrap();
    assert_eq!(encode(i, ip, &mut []), Err(Error::Capacity(n)));
    let (again, f) = decode_fields(i.profile, &out[..n], ip, true).unwrap();
    assert_eq!(fields, f);
    assert_eq!(again.code, i.code);
    assert_eq!(again.operands(), i.operands());
    assert_eq!(again.flow, i.flow);
    assert_eq!(again.effects, i.effects);
    out[..n].to_vec()
}

#[test]
fn fixed_forms_and_long_mode_boundaries() {
    assert_eq!(DEFAULT.extensions_1 & HISTORICAL, 0);
    for (op, bytes, privileged) in [
        (Storeall, &[0x0f, 0x04][..], true),
        (Loadall286, &[0x0f, 0x05], true),
        (Loadall386, &[0x0f, 0x07], true),
        (Cl1invmb, &[0x0f, 0x0a], true),
        (Rdudbg, &[0x0f, 0x0e], true),
        (Wrudbg, &[0x0f, 0x0f], true),
        (Altinst, &[0x0f, 0x3f], false),
        (Pcommit, &[0x66, 0x0f, 0xae, 0xf8], false),
    ] {
        for mode in [16, 32, 64] {
            let p = profile(mode, op.extensions_1()).with_options(STRICT_ENCODING);
            let result = decode_fields(p, bytes, 0, true);
            if mode == 64 && !matches!(op, Rdudbg | Wrudbg | Pcommit) {
                assert!(!result.is_ok_and(|(i, _)| historical_op(&i).is_some()));
                #[cfg(feature = "encode")]
                assert!(op.build(p, 0, 0, &[]).is_err());
                continue;
            }
            let (mut i, f) = result.unwrap();
            assert!(i.available);
            assert_eq!(historical_op(&i), Some(op));
            assert_eq!(f.modrm, (op == Pcommit).then_some(3));
            assert_eq!(
                i.flow,
                if op == Altinst {
                    Flow::Indirect
                } else {
                    Flow::Next
                }
            );
            assert_eq!(i.effects, Effects::default());
            assert_eq!(diagnostics(&i, Some(3)).unwrap().requires_ring0, privileged);
            assert_eq!(diagnostics(&i, Some(3)).unwrap().fault, None);
            assert_eq!(i.bytes, bytes);
            assert!(
                !decode_fields(profile(mode, 0), bytes, 0, true)
                    .is_ok_and(|(other, _)| historical_op(&other).is_some() && other.available)
            );
            #[cfg(feature = "encode")]
            {
                assert_eq!(encoded(&op.build(p, 0, 0, &[]).unwrap(), 1), bytes);
                assert!(from_code(profile(mode, 0), i.code, 0, &[]).is_err());
                assert!(from_code(p, i.code | (1 << 14), 0, &[]).is_err());
                assert!(from_code(p, i.code, REX2, &[]).is_err());
                assert!(from_code(p, i.code, u64::MAX, &[]).is_err());
            }
            i.profile.target = Target::Arm;
            assert_eq!(historical_op(&i), None);
        }
    }
}

#[test]
fn exact_selector_boundaries() {
    let p = profile(32, HISTORICAL);
    for mr in 0..=255 {
        let bytes = [0x66, 15, 0xae, mr, 0, 0, 0, 0, 0];
        let result = decode_fields(p, &bytes, 0, true);
        assert_eq!(
            result.is_ok_and(|(i, _)| historical_op(&i) == Some(Pcommit)),
            mr == 0xf8
        );
        for rep in [0xf2, 0xf3] {
            let bytes = [rep, 0x66, 15, 0xae, mr, 0, 0, 0, 0, 0];
            assert!(
                !decode_fields(p, &bytes, 0, true)
                    .is_ok_and(|(i, _)| historical_op(&i) == Some(Pcommit))
            );
        }
        let bytes = [15, 0, mr, 0, 0, 0, 0, 0];
        assert_eq!(
            decode_fields(p, &bytes, 0, true).is_ok_and(|(i, _)| historical_op(&i) == Some(Jmpe)),
            mr & 0x38 == 0x30
        );
    }
    for bytes in [
        &[0x66, 15, 0xae][..],
        &[15, 0],
        &[15, 0x10],
        &[15, 0xb8, 1, 2],
        &[15, 0xa7, 0x14],
    ] {
        assert!(matches!(
            decode_fields(p, bytes, 0, true),
            Err(Error::Truncated)
        ));
    }
    // Intel's published SFENCE and CLFLUSHOPT remain distinct.
    for (bytes, mnemonic) in [
        (&[15, 0xae, 0xf8][..], "sfence"),
        (&[0x66, 15, 0xae, 0x38], "clflushopt"),
    ] {
        let (i, _) = decode_fields(p, bytes, 0, true).unwrap();
        assert_eq!(i.mnemonic, mnemonic);
        assert_eq!(historical_op(&i), None);
    }
}

#[test]
fn early_bit_strings_and_compare_exchange() {
    // PCjs early 386 reference and NASM 2.16.03 CMPXCHG486 encodings.
    for (kind, byte, dst, src) in [
        (Xbts, 0xa6, R::ECX, R::ESI),
        (Ibts, 0xa7, R::ESI, R::ECX),
        (Cmpxchg486, 0xa6, R::from_id(131).unwrap(), R::CL), // DH, CL
        (Cmpxchg486, 0xa7, R::ESI, R::ECX),
    ] {
        let raw = [15, byte, 0xce];
        let p = profile(32, kind.extensions_1());
        let (i, _) = decode_fields(p, &raw, 0, true).unwrap();
        assert_eq!(i.operands(), &[dst.operand(), src.operand()]);
        assert_eq!(
            i.effects,
            Effects {
                reads: 3,
                writes: 1,
                written: if kind == Cmpxchg486 { STATUS } else { 0 },
                ..Default::default()
            }
        );
        let both = profile(32, XBTS | CMPXCHG486A);
        let (early, _) = decode_fields(both, &raw, 0, true).unwrap();
        assert_eq!(
            historical_op(&early),
            Some(if byte == 0xa6 { Xbts } else { Ibts })
        );
        #[cfg(feature = "encode")]
        {
            let built = kind.build(p, dst.bits(), 0, i.operands()).unwrap();
            assert_eq!(encoded(&built, 0), raw);
            if kind == Cmpxchg486 {
                assert!(from_code(both, i.code, 0, i.operands()).is_err());
            }
        }
    }
}

#[test]
fn nasm_memory_lock_and_nominal_access() {
    for (kind, bytes, valid) in [
        (Cmpxchg486, [0xf0, 15, 0xa6, 0x18], true),
        (Cmpxchg486, [0xf0, 15, 0xa7, 0x18], true),
        (Cmpxchg486, [0xf0, 15, 0xa7, 0xd8], false),
        (Ibts, [0xf0, 15, 0xa7, 0x18], false),
        (Umov, [0xf0, 15, 0x11, 0x18], false),
    ] {
        let p = profile(32, kind.extensions_1());
        let (i, _) = decode_fields(p, &bytes, 0, true).unwrap();
        assert_eq!(i.available, valid);
        assert_eq!(i.modifiers & INVALID_LOCK == 0, valid);
        assert_eq!(historical_op(&i), Some(kind));
        assert_eq!(
            decode_fields(p.with_options(STRICT_ENCODING), &bytes, 0, true).is_ok(),
            valid
        );
        #[cfg(feature = "encode")]
        if valid {
            assert_eq!(encoded(&i, 1), bytes);
            let mut edited = i;
            edited.operands[0] = if width(&i) == 8 { R::AL } else { R::EAX }.operand();
            assert!(encode(&edited, 1, &mut []).is_err_and(|e| !matches!(e, Error::Capacity(_))));
        } else {
            assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
        }
    }
}

#[test]
fn jmpe_unsigned_cs_offsets_and_indirect_targets() {
    // Intel IA-64 Application Developer's Architecture Guide, JMPE.
    let p = profile(32, JMPE);
    let raw = [0xf2, 0x66, 0x0f, 0xb8, 0x5a, 0xa5];
    let (i, f) = decode_fields(p, &raw, 0xffff_fffc, true).unwrap();
    assert_eq!(i.flow, Flow::Branch);
    assert_eq!(i.operands(), &[Operand::Imm(0xa55a)]);
    assert_eq!(i.modifiers, HINT_F2);
    let span = f.immediate.unwrap();
    assert_eq!((span.offset, span.len), (4, 2));
    assert_eq!(
        i.effects,
        Effects {
            reads: 1,
            ..Default::default()
        }
    );
    assert_eq!(i.bytes, &raw);
    #[cfg(feature = "encode")]
    {
        assert_eq!(encoded(&i, 0x1000), [0x66, 0xf2, 15, 0xb8, 0x5a, 0xa5]);
        let j = Jmpe.build(p, 32, 0, &[Operand::Imm(0xf0000010)]).unwrap();
        assert_eq!(encoded(&j, 0x2222), [15, 0xb8, 16, 0, 0, 0xf0]);
        assert!(Jmpe.build(p, 16, 0, &[Operand::Imm(0x10000)]).is_err());
        assert!(Jmpe.build(p, 32, 0, &[Operand::Target(0x100)]).is_err());
    }
    for (bytes, expected) in [
        (&[15, 0, 0xf2][..], R::EDX.operand()),
        (&[15, 0, 0x70, 8], Operand::Mem(R::EAX.memory(8, 32))),
    ] {
        let i = decode_fields(p, bytes, 0, true).unwrap().0;
        assert_eq!(i.flow, Flow::Indirect);
        assert_eq!(i.operands(), &[expected]);
        #[cfg(feature = "encode")]
        assert_eq!(encoded(&i, 0x800), bytes);
    }
}

#[test]
#[cfg(feature = "encode")]
fn existing_modern_forms_cannot_be_retagged() {
    let p = Profile::new(Target::X86, 32)
        .with_options(ALL_FEATURES)
        .with_extensions(ALL_EXTENSIONS);
    for (raw, option) in [
        (&[15, 0x10, 0xcd][..], UMOV),
        (&[0x66, 15, 0x13, 8], UMOV),
        (&[0xf3, 15, 0xb8, 0xce], JMPE),
        (&[15, 0x0e], UDBG),
        (&[15, 0x0f, 0xc0, 0xbf], UDBG),
        (&[0xf3, 15, 0xa6, 0xc0], XBTS),
        (&[0xf3, 15, 0xa7, 0xc8], CMPXCHG486A),
        (&[15, 0x05], LOADALL286),
        (&[15, 0x07], LOADALL386),
    ] {
        let (mut i, _) = decode_fields(p, raw, 0, true).unwrap();
        assert!(i.available, "{i:?}");
        assert_eq!(encoded(&i, 0), raw);
        i.profile = p.with_extensions_1(option);
        assert!(encode(&i, 0, &mut [0; 15]).is_err(), "{i:?}");
        assert!(
            from_code(i.profile, i.code, i.modifiers, i.operands()).is_err(),
            "{i:?}"
        );
    }
}

#[test]
#[cfg(feature = "encode")]
fn exhaustive_modrm_and_operand_size_directions() {
    let mut cases = 0;
    for mode in [16, 32] {
        for os in [false, true] {
            for addr in [false, true] {
                for (kind, byte, bits, reg_index) in [
                    (Umov, 0x10, 8, 1),
                    (Umov, 0x11, 0, 1),
                    (Umov, 0x12, 8, 0),
                    (Umov, 0x13, 0, 0),
                    (Xbts, 0xa6, 0, 0),
                    (Ibts, 0xa7, 0, 1),
                    (Cmpxchg486, 0xa6, 8, 1),
                    (Cmpxchg486, 0xa7, 0, 1),
                ] {
                    let p = profile(mode, kind.extensions_1()).with_options(STRICT_ENCODING);
                    for mr in 0..=255 {
                        let mut raw = Vec::new();
                        if os {
                            raw.push(0x66);
                        }
                        if addr {
                            raw.push(0x67);
                        }
                        raw.extend([15, byte, mr, 0x98, 0xac, 0xf0, 0x12, 0xff]);
                        let (i, f) = decode_fields(p, &raw, 0, true).unwrap();
                        let actual = if bits == 8 {
                            8
                        } else if (mode == 16) ^ os {
                            16
                        } else {
                            32
                        };
                        assert_eq!(width(&i), actual);
                        assert_eq!(historical_op(&i), Some(kind));
                        assert_eq!(f.modrm.unwrap(), 2 + u8::from(addr) + u8::from(os));
                        let Operand::Reg(id) = i.operands[reg_index] else {
                            panic!()
                        };
                        let r = R::from_id(id).unwrap();
                        assert_eq!(r.bits(), actual);
                        assert_eq!(r.index() + u8::from(r.is_high8()) * 4, (mr >> 3) & 7);
                        let rebuilt = from_code(p, i.code, i.modifiers, i.operands()).unwrap();
                        encoded(&rebuilt, u64::MAX);
                        cases += 1;
                    }
                }
            }
        }
    }
    assert_eq!(cases, 16384);
}

#[test]
#[cfg(feature = "format")]
fn prefix_and_mnemonic_spelling() {
    for (ext, bytes, expected) in [
        (LOADALL286, &[15, 5][..], "loadall286"),
        (LOADALL386, &[15, 7], "loadall"),
        (CMPXCHG486A, &[15, 0xa7, 0xce], "cmpxchg486 esi, ecx"),
    ] {
        let i = decode_fields(profile(32, ext), bytes, 0, true).unwrap().0;
        let mut text = String::new();
        format(&i, varcha_core::Syntax::Nasm, &mut text).unwrap();
        assert_eq!(text, expected);
    }
    for (ext, bytes, expected) in [
        (UMOV, &[15, 0x10, 0xce][..], "umov dh, cl"),
        (
            CMPXCHG486A,
            &[0xf0, 15, 0xa7, 0x18],
            "lock cmpxchg dword ptr [eax], ebx",
        ),
        (XBTS, &[15, 0xa6, 0xce], "xbts ecx, esi"),
        (JMPE, &[0xf3, 15, 0xb8, 16, 0, 0, 0], "rep jmpe 0x10"),
        (LOADALL286, &[15, 5], "loadall"),
    ] {
        let i = decode_fields(profile(32, ext), bytes, 0, true).unwrap().0;
        let mut text = String::new();
        format(&i, varcha_core::Syntax::Intel, &mut text).unwrap();
        assert_eq!(text, expected);
    }
}
