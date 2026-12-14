//! Byte examples from LLVM MC 21.1; operation and feature assertions
//! follow Intel APX revision 7, chapter 3 and chapters 6, 8 and 9.
use varcha_core::*;
use varcha_x86::*;

fn read(b: &[u8]) -> Instruction<'_> {
    let (i, _) =
        decode_fields(DEFAULT, b, 0x1000, true).unwrap_or_else(|e| panic!("{b:02x?}: {e:?}"));
    assert_eq!(i.bytes, b);
    assert!(i.available);
    i
}

fn gpr(n: u8, w: u16) -> Register {
    Register::gpr(n, w).unwrap()
}

#[test]
fn conditional_move_controls_are_not_nf() {
    // Table 3.5. The same EVEX.NF bit reverses direction on two-operand
    // forms and suppresses false-path faults on three-operand forms.
    for (bytes, mnemonic, mods, on_true, on_false) in [
        (
            [0x62, 0xcc, 0xfc, 8, 0x44, 0x30],
            "cfcmove",
            EVEX,
            (2, 1),
            (0, 1),
        ),
        (
            [0x62, 0xcc, 0xfc, 12, 0x44, 8],
            "cfcmove",
            EVEX,
            (2, 1),
            (0, 0),
        ),
        (
            [0x62, 0xec, 0xfc, 12, 0x44, 0xd6],
            "cfcmove",
            EVEX,
            (2, 1),
            (0, 1),
        ),
        (
            [0x62, 0xcc, 0xcc, 16, 0x44, 16],
            "cmove",
            EVEX | NDD,
            (4, 1),
            (6, 1),
        ),
        (
            [0x62, 0xcc, 0xcc, 20, 0x44, 16],
            "cfcmove",
            EVEX | NDD,
            (4, 1),
            (2, 1),
        ),
    ] {
        let i = read(&bytes);
        assert_eq!((i.mnemonic, i.modifiers), (mnemonic, mods));
        assert_eq!(condition(&i), Some(Condition::E));
        assert_eq!(
            i.effects,
            Effects {
                read: ZF,
                reads: if mods & NDD != 0 { 6 } else { 2 },
                writes: 1,
                ..Effects::default()
            }
        );
        for (incoming, (reads, writes)) in [(0, on_false), (ZF, on_true)] {
            assert_eq!(
                conditional_move_effects(&i, incoming),
                Some(Effects {
                    read: ZF,
                    reads,
                    writes,
                    ..Effects::default()
                })
            );
        }
        #[cfg(feature = "encode")]
        {
            let built = if mods & NDD != 0 {
                cmov_ndd(
                    DEFAULT,
                    Condition::E,
                    gpr(22, 64),
                    gpr(18, 64),
                    i.operands[2],
                    mnemonic == "cfcmove",
                )
            } else {
                cfcmov(DEFAULT, Condition::E, i.operands[0], i.operands[1])
            }
            .unwrap();
            assert_eq!(built.code, i.code);
            assert_eq!(built.operands(), i.operands());
        }
        assert!(
            !decode_fields(
                DEFAULT.with_options(ALL_FEATURES | NO_CMOV),
                &bytes,
                0,
                true
            )
            .unwrap()
            .0
            .available
        );
    }
    assert_eq!(conditional_move_effects(&read(&[15, 0x44, 0xc0]), 0), None);
    let mut other = read(&[0x62, 0xcc, 0xfc, 8, 0x44, 0x30]);
    other.profile.target = Target::Wasm;
    assert_eq!(conditional_move_effects(&other, 0), None);
}

#[test]
fn upper_zero_and_double_shift_flags() {
    let plain = read(&[0x62, 0xfc, 0x7f, 8, 0x4d, 0xc5]);
    let zu = read(&[0x62, 0xfc, 0x7f, 24, 0x4d, 0xc5]);
    assert_eq!((plain.mnemonic, zu.mnemonic), ("setge", "setzuge"));
    assert_eq!(zu.modifiers, EVEX | ZU);
    assert_ne!(plain.code, zu.code);
    assert_eq!(zu.operands(), &[gpr(21, 8).operand()]);
    assert_eq!(
        zu.effects,
        Effects {
            read: SF | OF,
            writes: 1,
            ..Effects::default()
        }
    );
    // APX permits both ZU and NF on immediate IMUL.
    let m = read(&[0x62, 0xec, 0x7d, 0x1c, 0x6b, 0xef, 19]);
    assert_eq!(m.mnemonic, "imulzu");
    assert_eq!(m.modifiers, EVEX | NF | ZU);
    assert_eq!(
        m.effects,
        Effects {
            reads: 6,
            writes: 1,
            ..Effects::default()
        }
    );
    #[cfg(feature = "asm")]
    {
        assert_eq!(
            setzu(DEFAULT, Condition::Ge, gpr(21, 8).operand())
                .unwrap()
                .code,
            zu.code
        );
        assert_eq!(
            select(
                DEFAULT,
                Mnemonic::Imul,
                m.operands(),
                Modifiers::ZU | Modifiers::NF
            )
            .unwrap()
            .code,
            m.code
        );
        assert!(select(DEFAULT, Mnemonic::Imul, &m.operands()[..2], Modifiers::ZU).is_err());
    }
    let shld = read(&[0x62, 0xec, 0xec, 16, 0x24, 0xeb, 6]);
    assert_eq!(
        shld.effects,
        Effects {
            reads: 14,
            writes: 1,
            written: CF | PF | ZF | SF,
            undefined: AF | OF,
            ..Effects::default()
        }
    );
    let shrd = read(&[0x62, 0xec, 0xec, 16, 0xad, 0xeb]);
    assert_eq!(flags(&shrd, None).may_preserve, STATUS);
    assert_eq!(flags(&shrd, Some(64)).definitely_overwritten, 0);
    assert_eq!(analyze(&shrd, Some(1)).undefined, AF);
    let nf = read(&[0x62, 0xec, 0xec, 20, 0xad, 0xeb]);
    assert_eq!(flags(&nf, None).may_preserve, 0);
    assert_eq!(
        analyze(&nf, Some(1)),
        Effects {
            reads: 14,
            writes: 1,
            ..Effects::default()
        }
    );
}

#[test]
fn jmpabs_does_not_depend_on_ip() {
    let bytes = [0xd5, 0, 0xa1, 0xbc, 0x9a, 0x78, 0x56, 0x34, 0x12, 0, 0];
    let (i, f) = decode_fields(DEFAULT, &bytes, 0x1000, true).unwrap();
    let t = 0x1234_5678_9abc;
    assert!(is_jmpabs(&i));
    assert_eq!(i.operands(), &[Operand::Target(t)]);
    assert_eq!(i.flow, Flow::Branch);
    assert_eq!(i.advance, 11);
    assert_eq!(f.immediate, Some(Span { offset: 3, len: 8 }));
    assert_eq!(f.displacement, None);
    for n in 0..11 {
        assert_eq!(
            decode_fields(DEFAULT, &bytes[..n], 0, true),
            Err(Error::Truncated)
        );
        assert!(matches!(
            decode_fields(DEFAULT, &bytes[..n], 0, false),
            Err(Error::NeedMore(_))
        ));
    }
    #[cfg(feature = "encode")]
    {
        let mut b = [0; 11];
        let mut other = bytes;
        other[1] = 0x77;
        for v in [i, jmpabs(DEFAULT, t).unwrap(), read(&other)] {
            assert_eq!(encode_fields(&v, u64::MAX, &mut b), Ok((11, f)));
            assert_eq!(b, bytes);
        }
        assert_eq!(jmpabs(DEFAULT.with_options(0), t), Err(Error::Profile));
    }
}

#[test]
fn promoted_bmi_and_cmpccxadd_effects() {
    for (b, op, w, c, u) in [
        (
            [0x62, 0xf2, 0x6c, 8, 0xf7, 0xc1],
            "bextr",
            ZF,
            CF | OF,
            SF | AF | PF,
        ),
        (
            [0x62, 0xf2, 0x74, 8, 0xf2, 0xc2],
            "andn",
            SF | ZF,
            CF | OF,
            AF | PF,
        ),
        (
            [0x62, 0xf2, 0x6c, 8, 0xf5, 0xc1],
            "bzhi",
            CF | SF | ZF,
            OF,
            AF | PF,
        ),
        (
            [0x62, 0xf2, 0x7c, 8, 0xf3, 0xd1],
            "blsmsk",
            SF | CF,
            OF | ZF,
            AF | PF,
        ),
        (
            [0x62, 0xf2, 0x7c, 8, 0xf3, 0xd9],
            "blsi",
            SF | ZF | CF,
            OF,
            AF | PF,
        ),
    ] {
        let i = read(&b);
        assert_eq!(i.mnemonic, op);
        assert_eq!(
            i.effects,
            Effects {
                written: w,
                cleared: c,
                undefined: u,
                reads: if b[4] == 0xf3 { 2 } else { 6 },
                writes: 1,
                ..Effects::default()
            }
        );
        let mut nf = b;
        nf[3] |= 4;
        let j = read(&nf);
        assert_eq!(
            j.effects,
            Effects {
                reads: i.effects.reads,
                writes: 1,
                ..Effects::default()
            }
        );
        assert_ne!(j.code, i.code);
        assert_eq!(evex_options(&j), None);
    }
    let i = read(&[0x62, 0xca, 0xc5, 0, 0xe4, 8]);
    assert_eq!(condition(&i), Some(Condition::E));
    assert_eq!(
        i.effects,
        Effects {
            written: STATUS,
            reads: 7,
            writes: 3,
            ..Effects::default()
        }
    );
    let m = read(&[0x62, 0xea, 0xef, 0, 0xf6, 0xcb]);
    assert_eq!(
        m.effects,
        Effects {
            reads: 4,
            writes: 3,
            ..Effects::default()
        }
    );
    let k = read(&[0x62, 0xf9, 0x7d, 8, 0x92, 0xcc]);
    assert_eq!(
        k.effects,
        Effects {
            reads: 2,
            writes: 1,
            ..Effects::default()
        }
    );
    assert_eq!(condition(&k), None);
}

#[test]
fn baseline_vs_optional_apx_and_inherited_features() {
    // NO_NCI is a synthetic profile. Plain promoted integer operations
    // require NCI even with ND=NF=0. BMI and ADX require it only with NF
    // or a new destination. Base forms still require the parent ISA bit.
    let rows: &[(&[u8], u64, bool)] = &[
        (&[0x62, 0xf4, 0x7c, 8, 1, 0xc0], 0, true),
        (&[0x62, 0xf4, 0x7f, 8, 0x44, 0xc0], 0, true),
        (&[0x62, 0xf4, 0x7c, 8, 0xf7, 0xf0], 0, true),
        (&[0x62, 0xec, 0xcc, 16, 0x44, 0xd3], 0, true),
        (&[0x62, 0xf4, 0x7c, 8, 0x88, 0xc0], POPCNT, true),
        (&[0x62, 0xec, 0xfc, 12, 0xf4, 0xca], BMI1, true),
        (&[0x62, 0xec, 0xfc, 12, 0xf5, 0xca], LZCNT, true),
        (&[0x62, 0xec, 0xf5, 16, 0x66, 0xdd], ADX, true),
        (&[0x62, 0xf4, 0x7d, 8, 0x66, 0xc1], ADX, false),
        (&[0x62, 0xf4, 0x7c, 8, 0x61, 0xc8], MOVBE, false),
        (&[0x62, 0xcc, 0xfc, 8, 0xf0, 0xf8], SSE42, false),
        (&[0x62, 0xcc, 0x7c, 8, 0x8a, 0x18], MOVRS, false),
        (&[0x62, 0xcc, 0xfc, 8, 0x66, 8], CET_SS, false),
        (&[0x62, 0xec, 0xfc, 8, 0xf9, 0x65, 0], MOVDIRI, false),
        (&[0x62, 0xec, 0x7d, 8, 0xf8, 12, 0x24], MOVDIR64B, false),
        (&[0x62, 0xec, 0x7f, 8, 0xf8, 12, 0x24], ENQCMD, false),
        (&[0x62, 0xec, 0x7e, 8, 0xf2, 0x4d, 0], INVPCID, false),
        (&[0x62, 0xec, 0x7e, 8, 0xf0, 0x4d, 0], VMX, false),
        (&[0x62, 0xca, 0xc5, 0, 0xe4, 8], CMPCCXADD, false),
        (&[0x62, 0xf2, 0x74, 8, 0xf2, 0xc2], BMI1, false),
        (&[0x62, 0xf2, 0x74, 12, 0xf2, 0xc2], BMI1, true),
        (&[0x62, 0xea, 0xef, 0, 0xf6, 0xcb], BMI2, false),
        (&[0x62, 0xeb, 0xff, 8, 0xf0, 0xca, 197], BMI2, false),
        (&[0x62, 0xf9, 0x7d, 8, 0x92, 0xcc], AVX512DQ, false),
        (&[0x62, 0xf9, 0x7c, 8, 0x90, 12, 0x24], AVX512F, false),
        (&[0x62, 0xf9, 0x7f, 8, 0x92, 0xcc], AVX512BW, false),
        (&[0x62, 0xf9, 0xff, 8, 0x92, 0xcc], AVX512BW, false),
        (&[0x62, 0xf4, 0x7c, 24, 0xff, 0xf3], 0, false),
        (&[0xd5, 0x18, 0x50], 0, false),
        (&[0xd5, 0x18, 0x01, 0xc0], 0, false),
    ];
    for &(b, required, nci) in rows {
        let expected = read(b);
        for (options, enabled) in [
            (APX | required, true),
            (APX | required | NO_NCI_NDD_NF, !nci),
            (ALL_FEATURES & !APX, false),
            (APX, required == 0),
        ] {
            let p = DEFAULT.with_options(options);
            let (i, _) = decode_fields(p, b, 0, true).unwrap();
            assert_eq!(i.code, expected.code);
            assert_eq!(i.available, enabled, "{} opts={options:#x}", i.mnemonic);
            #[cfg(feature = "encode")]
            if !enabled {
                assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
                assert_eq!(
                    from_code(p, i.code, i.modifiers, i.operands()),
                    Err(Error::Profile)
                );
            }
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 15];
            let j = exact(&expected, expected.operands()).unwrap();
            let n = encode(&j, 0, &mut out).unwrap();
            assert_eq!(&out[..n], b);
        }
    }
}

#[test]
fn extended_sib_vsib_and_vector_gpr_fields() {
    let rows: &[(&[u8], &str)] = &[
        (&[0x66, 0xd5, 0xb0, 0x58, 0x1c, 15], "addpd"),
        (&[0x62, 0x89, 0x70, 0x40, 0x58, 0x5c, 0x48, 2], "vaddps"),
        (
            &[0x62, 0x6a, 0x7d, 0x43, 0x90, 0x74, 0xa5, 0x7f],
            "vpgatherdd",
        ),
        (&[0x62, 0xe5, 0xfe, 8, 0x2c, 0xdb], "vcvttsh2si"),
        (&[0x62, 0x6d, 0xc6, 0, 0x2a, 0xc9], "vcvtsi2sh"),
        (&[0x62, 0x6a, 0xfd, 0x48, 0x7c, 0xfe], "vpbroadcastq"),
        (&[0x62, 0xeb, 0x7d, 0, 0x20, 0xe1, 1], "vpinsrb"),
    ];
    let no_apx = DEFAULT.with_options(ALL_FEATURES & !APX);
    for &(b, name) in rows {
        let i = read(b);
        assert_eq!(i.mnemonic, name);
        assert!(!decode_fields(no_apx, b, 0, true).unwrap().0.available);
        #[cfg(feature = "encode")]
        {
            assert_eq!(
                from_code(no_apx, i.code, i.modifiers, i.operands()),
                Err(Error::Profile)
            );
            let j = from_code(DEFAULT, i.code, i.modifiers, i.operands()).unwrap();
            assert_eq!(encode(&j, 0, &mut []), Err(Error::Capacity(b.len())));
            let mut out = [0; 15];
            let n = encode(&j, 0, &mut out).unwrap();
            assert_eq!(&out[..n], b);
        }
    }
    let Operand::Mem(a) = read(rows[1].0).operands[2] else {
        panic!()
    };
    assert_eq!(
        (a.base, a.index, a.scale, a.displacement),
        (gpr(24, 64).id(), gpr(25, 64).id(), 2, 128)
    );
    let Operand::Mem(v) = read(rows[2].0).operands[1] else {
        panic!()
    };
    assert_eq!(
        (v.base, v.index, v.scale, v.displacement),
        (gpr(21, 64).id(), Register::zmm(20).unwrap().id(), 4, 508)
    );
    assert_eq!(read(rows[3].0).operands[0], gpr(19, 64).operand());
    assert_eq!(read(rows[4].0).operands[2], gpr(17, 64).operand());
    assert_eq!(read(rows[5].0).operands[1], gpr(22, 64).operand());
    assert_eq!(read(rows[6].0).operands[2], gpr(17, 32).operand());
}

#[test]
fn reserved_rex2_and_map_specific_bits() {
    for b in [
        0x0f, 0x26, 0x40, 0x4f, 0x62, 0x67, 0x70, 0x7f, 0xa0, 0xa2, 0xaf, 0xc4, 0xc5, 0xd5, 0xe0,
        0xe8, 0xef, 0xf0, 0xf3,
    ] {
        assert_eq!(
            decode_fields(DEFAULT, &[0xd5, 0, b], 0, true),
            Err(Error::Invalid)
        );
    }
    for b in [0x30, 0x38, 0x3a, 0x3f, 0x80, 0x8f] {
        assert_eq!(
            decode_fields(DEFAULT, &[0xd5, 0x80, b], 0, true),
            Err(Error::Invalid)
        );
    }
    for p in [0x66, 0x67, 0xf2, 0xf3] {
        assert_eq!(
            decode_fields(DEFAULT, &[p, 0xd5, 0, 0xa1], 0, true),
            Err(Error::Invalid)
        );
    }
    assert_eq!(
        decode_fields(DEFAULT, &[0xd5, 8, 0xa1], 0, true),
        Err(Error::Invalid)
    );
    for b in [
        [0x62, 0xcc, 0xfc, 8, 0x8a, 0x18],  // MOVRS byte W=1
        [0x62, 0xcc, 0x7c, 8, 0x8a, 0xc0],  // MOVRS register
        [0x62, 0xf4, 0x7d, 12, 0x66, 0xc1], // ADCX NF
        [0x62, 0xf4, 0x7c, 12, 0x11, 0xc1], // ADC NF
        [0x62, 0xf4, 0x7f, 12, 0x44, 0xc0], // SETcc NF
        [0x62, 0xfc, 0x77, 24, 0x4d, 0xc5], // SETZU with V!=0
        [0x62, 0xec, 0xc8, 16, 0x44, 0xd3], // NDD with register and U=0
        [0x62, 0xec, 0xcc, 8, 0x44, 0xd3],  // ND=0 with nonzero V
        [0x62, 0xec, 0xcc, 17, 0x44, 0xd3], // reserved low bit
        [0x62, 0xea, 0xef, 4, 0xf6, 0xcb],  // MULX NF
        [0x62, 0xca, 0xc5, 0, 0xe4, 0xc8],  // CMPccXADD register
        [0x62, 0xf2, 0x74, 40, 0xf2, 0xc2], // ANDN LL
        [0x62, 0xf2, 0x74, 24, 0xf2, 0xc2], // ANDN ND
        [0x62, 0xf2, 0x74, 8, 0xf3, 0xf2],  // BLS group /6
        [0x62, 0xf9, 0x7d, 8, 0x92, 0],     // KMOVB r/m GPR must be register
        [0x62, 0xf9, 0x75, 8, 0x92, 0xcc],  // KMOVB nonzero V
        [0x62, 0xf9, 0x7d, 9, 0x92, 0xcc],  // KMOVB reserved P2
    ] {
        assert_eq!(
            decode_fields(DEFAULT, &b, 0, true),
            Err(Error::Invalid),
            "{b:02x?}"
        );
    }
}
