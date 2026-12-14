//! Structural recovery never authorizes emitting a reserved encoding.
use varcha_core::{Error, Operand, Profile, State, Summary};
use varcha_x86::*;

fn dialect(bits: u64) -> Profile {
    DEFAULT.with_extensions_hi(DEFAULT.extensions_hi | bits)
}
fn strict(p: Profile) -> Profile {
    p.with_options(p.options | STRICT_ENCODING)
}

#[test]
fn recoverable_field_errors() {
    for bytes in [
        &[0x62, 0xf1, 0x4e, 0x68, 0x10, 0xd3][..],   // scalar LL=3
        &[0x62, 0xf1, 0x7d, 0xc9, 0x7f, 0],          // masked store with zeroing
        &[0x62, 0xf1, 0x4c, 0x98, 0x14, 0x50, 1],    // zeroing without mask, broadcast
        &[0x62, 0xf1, 0x4c, 0xc8, 0x58, 0xd3],       // zeroing without mask, register
        &[0x62, 0xf2, 0x7e, 0xc9, 0x27, 0xc2],       // zeroing of a mask destination
        &[0x62, 0xf6, 0x4e, 8, 0x56, 0xd2],          // overlapping FP16 pair
        &[0x62, 0xf2, 0x7d, 0x49, 0x92, 0x14, 0x10], // index overlaps destination
        &[0x62, 0xf2, 0x7d, 0x49, 0x90, 1],          // no VSIB
        &[0xc4, 0xe2, 0x79, 0x4b, 8],                // tile store without SIB
        &[0xc4, 0x62, 0x7a, 0x4b, 0x14, 0x91],       // tile register extension
        &[0xc4, 0xe2, 0x1a, 0x5c, 0xd3],
        &[0x66, 0xf3, 0x0f, 0xae, 0xe5], // PTWRITE with extra operand override
        &[0xf3, 0x66, 0x0f, 0xae, 0xe5],
    ] {
        let ip = 0x2000;
        for len in 0..bytes.len() {
            assert!(
                matches!(
                    decode_fields(DEFAULT, &bytes[..len], ip, false),
                    Err(Error::NeedMore(_))
                ),
                "{bytes:x?} {len}"
            );
            assert_eq!(
                decode_fields(DEFAULT, &bytes[..len], ip, true),
                Err(Error::Truncated)
            );
        }
        let (i, _) = decode_fields(DEFAULT, bytes, ip, true).unwrap();
        assert_eq!(i.bytes, bytes);
        assert_ne!(i.modifiers & INVALID_ENCODING, 0, "{bytes:x?}");
        assert!(!i.available);
        let d = diagnostics(&i, None).unwrap();
        assert!(d.invalid_operand);
        assert_eq!(d.fault, Some(Exception::InvalidOpcode));
        assert_eq!(
            decode(DEFAULT, bytes, ip, State::default(), true)
                .unwrap()
                .0,
            i
        );
        assert_eq!(
            decode_summary(DEFAULT, bytes, ip, 2, true),
            Ok(Summary::from_instruction(&i, 2))
        );
        assert_eq!(
            decode_fields(strict(DEFAULT), bytes, ip, true),
            Err(Error::Invalid),
            "{bytes:x?}"
        );
        #[cfg(feature = "encode")]
        {
            let mut out = [0xa5; 15];
            assert_eq!(encode(&i, ip, &mut out), Err(Error::Profile));
            assert_eq!(out, [0xa5; 15]);
            let mut forged = i;
            forged.available = true;
            assert!(encode(&forged, ip, &mut out).is_err());
            assert_eq!(out, [0xa5; 15]);
        }
    }
    // Packed width is ambiguous. Do not recover it as a scalar operation.
    assert_eq!(
        decode_fields(DEFAULT, &[0x62, 0xf1, 0x4c, 0x68, 0x58, 0xd3], 0, true),
        Err(Error::Invalid)
    );
    let good = decode_fields(DEFAULT, &[0x62, 0xf1, 0x4e, 8, 0x10, 0xd3], 0, true)
        .unwrap()
        .0;
    assert!(good.available);
    assert_eq!(good.modifiers & INVALID_ENCODING, 0);
}

#[test]
fn tile_missing_sib_keeps_actual_address() {
    for pp in [0x79, 0x7a, 0x7b] {
        let raw = [0x67, 0xc4, 0xe2, pp, 0x4b, 0x15, 4, 0, 0, 0];
        for data in [&raw[..], &raw[1..]] {
            let ip = 0x1_0000_0000;
            let (i, f) = decode_fields(DEFAULT, data, ip, true).unwrap();
            assert!(!i.available);
            assert_ne!(i.modifiers & INVALID_ENCODING, 0);
            let Operand::Mem(m) = i.operands[usize::from(pp != 0x7a)] else {
                panic!()
            };
            assert_eq!(m.target, Some(if data[0] == 0x67 { 14 } else { ip + 13 }));
            assert_eq!(f.modrm, Some((data.len() - 5) as u8));
            assert_eq!(
                decode_fields(strict(DEFAULT), data, ip, true),
                Err(Error::Invalid)
            );
        }
    }
}

#[test]
fn fixed_historical_encodings_retain_boundaries() {
    for (byte, kind) in [
        (4, HistoricalOp::Storeall),
        (10, HistoricalOp::Cl1invmb),
        (0x3f, HistoricalOp::Altinst),
    ] {
        let data = [15, byte, 0x90];
        for mode in [16, 32, 64] {
            let p = Profile { mode, ..DEFAULT };
            let (i, f) = decode_fields(p, &data, 0, false).unwrap();
            assert_eq!(historical_op(&i), Some(kind));
            assert!(!i.available);
            assert_eq!(f.modrm, None);
            assert_eq!(i.bytes, &data[..2]);
            assert_eq!(diagnostics(&i, None).unwrap().invalid_mode, mode == 64);
            assert_eq!(
                decode_fields(strict(p), &data, 0, false),
                Err(Error::Invalid)
            );
            #[cfg(feature = "encode")]
            assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
            let (enabled, _) =
                decode_fields(p.with_extensions_hi(kind.extension()), &data, 0, false).unwrap();
            assert_eq!(enabled.available, mode != 64);
            assert_eq!(enabled.code, i.code);
        }
    }
}

#[test]
fn profile_overrides_are_local() {
    for (bit, bytes, normal, other) in [
        (NO_PAUSE, &[0xf3, 0x90][..], "pause", "nop"),
        (NO_PAUSE, &[0xf3, 0x41, 0x90], "pause", "xchg"),
        (NO_WBNOINVD, &[0xf3, 15, 9], "wbnoinvd", "wbinvd"),
    ] {
        let p = dialect(bit);
        let (i, _) = decode_fields(p, bytes, 0, true).unwrap();
        let normal_i = decode_fields(DEFAULT, bytes, 0, true).unwrap().0;
        assert_eq!(i.mnemonic, other);
        assert_eq!(normal_i.mnemonic, normal);
        assert!(i.available && i.modifiers & HINT_F3 != 0);
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 15];
            let n = encode(&i, 0, &mut out).unwrap();
            assert_eq!(&out[..n], bytes);
            let mut edit = normal_i;
            edit.profile = p;
            assert!(encode(&edit, 0, &mut out).is_err());
            edit = i;
            edit.profile = DEFAULT;
            assert!(encode(&edit, 0, &mut out).is_err());
            if other == "xchg" {
                edit = i;
                edit.operands[0] = Register::gpr(9, 32).unwrap().operand();
                assert_eq!(encode(&edit, 0, &mut out), Ok(3));
                assert_eq!(&out[..3], &[0xf3, 0x41, 0x91]);
                edit.profile = DEFAULT;
                assert_eq!(encode(&edit, 0, &mut out), Ok(3));
            }
        }
    }
    for byte in [0x9e, 0x9f] {
        for mode in [16, 32, 64] {
            let p = Profile {
                mode,
                ..dialect(NO_LAHF_SAHF64)
            };
            let data = [byte];
            let i = decode_fields(p, &data, 0, true).unwrap().0;
            assert_eq!(i.available, mode != 64);
            assert_eq!(diagnostics(&i, None).unwrap().invalid_mode, mode == 64);
            assert_eq!(
                decode_fields(strict(p), &[byte], 0, true).is_ok(),
                mode != 64
            );
        }
    }
    for op in [0xb2, 0xb4, 0xb5] {
        for data in [&[0x48, 15, op, 0x18][..], &[0x66, 0x48, 15, op, 0x18][..]] {
            let d = decode_fields(DEFAULT, data, 0, true).unwrap().0;
            let a = decode_fields(dialect(AMD_SEGMENT_LOAD), data, 0, true)
                .unwrap()
                .0;
            assert_eq!((width(&d), width(&a)), (64, 32));
            assert!(matches!(a.operands[1], Operand::Mem(m) if m.width==48));
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 15];
                let n = encode(&a, 0, &mut out).unwrap();
                assert_eq!(&out[..n], &[15, op, 0x18]);
                let mut edit = d;
                edit.profile = a.profile;
                assert!(encode(&edit, 0, &mut out).is_err());
            }
        }
    }
}
#[test]
fn forced_hint_map_precedes_mpx() {
    let mpx = dialect(MPX);
    let forced = dialect(MPX | FORCE_RESERVED_NOP);
    for bytes in [[0xf3, 15, 0x1a, 0xc0], [0xf2, 15, 0x1b, 0xc0]] {
        let assigned = decode_fields(mpx, &bytes, 0, true).unwrap().0;
        assert!(mpx_op(&assigned).is_some());
        let hint = decode_fields(forced, &bytes, 0, true).unwrap().0;
        assert_eq!(hint_status(&hint), Some(HintStatus::Reserved));
        assert!(mpx_op(&hint).is_none());
        assert_eq!(hint.operands().len(), 2);
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 15];
            let n = encode(&hint, 0, &mut out).unwrap();
            assert_eq!(&out[..n], &bytes);
            let mut edit = assigned;
            edit.profile = forced;
            assert!(encode(&edit, 0, &mut out).is_err());
            edit = hint;
            edit.profile = mpx;
            assert!(encode(&edit, 0, &mut out).is_err());
        }
    }
}

#[test]
fn selected_cyrix_map_and_long_mode_missing_prefixes_keep_the_whole_address() {
    let cyrix = Profile {
        mode: 32,
        ..dialect(CYRIX)
    };
    for (p, bytes, mnemonic, mr, sib, disp) in [
        // Reserved /1 on RDSHR. SIB with no base and a disp32.
        (
            cyrix,
            &[15, 0x36, 0x0c, 0x85, 1, 2, 3, 4][..],
            "rdshr",
            2,
            Some(3),
            Some((4, 4)),
        ),
        (
            cyrix,
            &[0x67, 15, 0x78, 0xbe, 1, 2],
            "svdc",
            3,
            None,
            Some((4, 2)),
        ),
        (
            cyrix,
            &[0xf0, 15, 0x7d, 0x4c, 0x91, 0x80],
            "rsts",
            3,
            Some(4),
            Some((5, 1)),
        ),
        (cyrix, &[15, 0x58, 0xcd], "pmvzb", 2, None, None),
        (DEFAULT, &[15, 0xb8, 0xce], "popcnt", 2, None, None),
        (
            DEFAULT,
            &[0xf2, 0x4f, 15, 0xb8, 0x84, 0x24, 1, 2, 3, 4],
            "popcnt",
            4,
            Some(5),
            Some((6, 4)),
        ),
        (
            DEFAULT,
            &[0xf0, 0xf2, 0x66, 15, 0xb8, 0x44, 0x24, 0x7f],
            "popcnt",
            5,
            Some(6),
            Some((7, 1)),
        ),
        (
            DEFAULT,
            &[15, 0, 0x35, 1, 0, 0, 0],
            "lkgs",
            2,
            None,
            Some((3, 4)),
        ),
        (DEFAULT, &[0x66, 15, 0, 0xf1], "lkgs", 3, None, None),
    ] {
        let ip = 0x1000;
        for n in 0..bytes.len() {
            assert_eq!(
                decode_fields(p, &bytes[..n], ip, true),
                Err(Error::Truncated),
                "{bytes:x?} {n}"
            );
            assert!(matches!(
                decode_fields(p, &bytes[..n], ip, false),
                Err(Error::NeedMore(_))
            ));
        }
        let mut data = bytes.to_vec();
        data.push(0x90);
        let (i, fields) = decode_fields(p, &data, ip, true).unwrap();
        assert_eq!(i.mnemonic, mnemonic);
        assert_eq!(i.bytes, bytes);
        assert_eq!(i.advance as usize, bytes.len());
        assert_eq!(fields.modrm, Some(mr));
        assert_eq!(fields.sib, sib);
        assert_eq!(fields.displacement.map(|d| (d.offset, d.len)), disp);
        assert!(fields.immediate.is_none());
        assert!(!i.available && i.modifiers & INVALID_ENCODING != 0);
        assert_eq!(i.modifiers & HINT_F2 != 0, bytes.contains(&0xf2));
        let lock = bytes[0] == 0xf0;
        assert_eq!(
            i.modifiers & (LOCK | INVALID_LOCK),
            if lock { LOCK | INVALID_LOCK } else { 0 }
        );
        let d = diagnostics(&i, None).unwrap();
        assert!(d.invalid_operand);
        assert_eq!(d.fault, Some(Exception::InvalidOpcode));
        assert_eq!(
            decode_summary(p, &data, ip, 9, true),
            Ok(Summary::from_instruction(&i, 9))
        );
        assert_eq!(
            decode_fields(strict(p), bytes, ip, true),
            Err(Error::Invalid)
        );
        if mnemonic == "lkgs" && disp.is_some() {
            assert!(
                matches!(i.operands[0], Operand::Mem(m) if m.target==Some(0x1008) && m.width==16)
            );
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0x55; 15];
            assert_eq!(encode(&i, ip, &mut out), Err(Error::Profile));
            let mut forged = i;
            forged.available = true;
            assert!(encode(&forged, ip, &mut out).is_err());
            assert_eq!(out, [0x55; 15]);
        }
    }
}

#[test]
fn descriptor_register_selector_is_not_a_gpr() {
    for mode in [16, 32] {
        let mut p = Profile {
            mode,
            ..dialect(CYRIX_SMM)
        };
        if mode == 16 {
            p = p.with_extensions_2(p.extensions_2 | EARLY_SEGMENT);
        }
        let (i, _) = decode_fields(p, &[15, 0x78, 0xfe], 0, true).unwrap();
        assert_eq!(cyrix_op(&i), Some(CyrixOp::Svdc));
        assert_eq!(
            i.operands(),
            &[Operand::Index(6), Operand::Reg(Register::ES.id() + 7)]
        );
        assert_eq!((i.effects.reads, i.effects.writes), (2, 0));
        #[cfg(feature = "format")]
        for syntax in [
            varcha_core::Syntax::Intel,
            varcha_core::Syntax::Gas,
            varcha_core::Syntax::Fast,
        ] {
            let mut s = String::new();
            format(&i, syntax, &mut s).unwrap();
            assert!(s.contains("r/m6") && s.contains("sreg7"), "{s}");
        }
    }
}

#[test]
fn withdrawn_commit_and_competing_legacy_immediate() {
    for mode in [16, 32, 64] {
        let p = Profile { mode, ..DEFAULT };
        let bytes = [0x66, 15, 0xae, 0xf8, 0x90];
        let (i, f) = decode_fields(p, &bytes, 0, true).unwrap();
        assert_eq!(historical_op(&i), Some(HistoricalOp::Pcommit));
        assert!(!i.available);
        assert_eq!(i.bytes, &bytes[..4]);
        assert_eq!(f.modrm, Some(3));
        assert_eq!(
            decode_fields(strict(p), &bytes, 0, true),
            Err(Error::Invalid)
        );
        let enabled = p.with_extensions_hi(p.extensions_hi | PCOMMIT);
        assert!(
            decode_fields(strict(enabled), &bytes, 0, true)
                .unwrap()
                .0
                .available
        );
        assert_eq!(
            decode_fields(p, &bytes[1..], 0, true).unwrap().0.mnemonic,
            "sfence"
        );
        assert_eq!(
            decode_fields(p, &[0x66, 15, 0xae, 0x38], 0, true)
                .unwrap()
                .0
                .mnemonic,
            "clflushopt"
        );
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
        if mode != 64 {
            let candidate = [15, 0xb8, 0xce, 0x90, 0, 0];
            assert_eq!(
                decode_fields(p, &candidate, 0, true),
                Err(Error::Unsupported)
            );
            let jmpe = p.with_extensions_hi(p.extensions_hi | JMPE);
            let (j, fields) = decode_fields(jmpe, &candidate, 0, true).unwrap();
            assert_eq!(historical_op(&j), Some(HistoricalOp::Jmpe));
            assert_eq!(fields.modrm, None);
            assert_eq!(fields.immediate.unwrap().len, mode as u8 / 8);
            assert_eq!(
                decode_fields(jmpe, &candidate[..3], 0, true),
                Err(Error::Truncated)
            );
        }
    }
}
