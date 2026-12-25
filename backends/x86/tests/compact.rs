//! The compact API must preserve errors, truncation policy, exact source
//! identity, operand order, addresses, availability and implicit effects.
use varcha_core::*;
use varcha_x86::*;

fn compare(decoder: &CompactDecoder, stream: &[u8], ip: u64, last: bool) {
    let full = decode_fields(decoder.profile(), stream, ip, last);
    let compact = decoder.decode(stream, ip, last);
    let summary = full
        .as_ref()
        .map(|(i, _)| Summary::from_instruction(i, 17))
        .map_err(|e| *e);
    assert_eq!(
        decoder.summary_at(stream, ip, 17, last),
        summary,
        "{stream:02x?}"
    );
    match (full, compact) {
        (Ok((i, fields)), Ok(c)) => {
            assert_eq!(c.profile(), i.profile);
            assert!(core::ptr::eq(c.bytes(), i.bytes));
            assert_eq!(c.ip(), ip);
            assert_eq!(c.len(), i.bytes.len());
            assert!(!c.is_empty());
            assert_eq!(c.opcode_offset(), i.opcode_offset);
            assert_eq!(c.code(), i.code);
            assert_eq!(c.flow(), i.flow);
            assert_eq!(c.modifiers(), i.modifiers);
            assert_eq!(c.is_available(), i.available);
            assert_eq!(c.mnemonic(), i.mnemonic);
            assert_eq!(c.operands(), i.operands);
            assert_eq!(c.fields(), fields);
            let mut out = [Operand::Imm(u64::MAX); 5];
            assert_eq!(c.operands_into(&mut out), fields);
            assert_eq!(out, i.operands);
            assert_eq!(c.summary(17), summary.unwrap());
            assert_eq!(decoder.summary(stream, ip, last), Ok(c.summary(0)));
            assert_eq!(c.expand(), i);
            assert_eq!(c.expand_fields(), (i, fields));
        }
        (Err(a), Err(b)) => assert_eq!(a, b),
        other => panic!("projection mismatch on {stream:02x?}: {other:?}"),
    }
}

#[test]
fn record_budget_and_validated_profile() {
    assert!(core::mem::size_of::<CompactInstruction<'_>>() <= 48);
    assert_eq!(
        core::mem::size_of::<CompactDecoder>(),
        core::mem::size_of::<Profile>()
    );
    assert_eq!(
        CompactDecoder::new(Profile::new(Target::X86, 8)).unwrap_err(),
        Error::Profile
    );
    assert_eq!(
        CompactDecoder::new(Profile::new(Target::Arm, 64)).unwrap_err(),
        Error::Unsupported
    );
}

#[test]
fn structural_forms_and_finality() {
    let cases: &[&[u8]] = &[
        &[0x90],
        &[0x41, 0x90],
        &[0x4f, 0x8b, 0x54, 0xbc, 0x80],
        &[0x88, 0xe4],
        &[0x40, 0x88, 0xe4],
        &[0xc7, 5, 0xf6, 0xff, 0xff, 0xff, 1, 0, 0, 0],
        &[0x48, 0x0f, 0xb6, 0x45, 0xff],
        &[0x0f, 0x45, 0x06, 0, 0],
        &[0x66, 0x0f, 0x85, 0x00, 0x80, 0x00, 0x00],
        &[0x75, 0xff],
        &[0xeb, 0x7f],
        &[0x48, 0x81, 0xc3, 0x00, 0x00, 0x00, 0x80],
        &[0xd6],
        &[0x82, 0xc0, 1],
        &[0x66, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0],
        &[0xf0, 0x0f, 0x0d, 8],
        &[0xf0, 0x4f, 0xff, 0x44, 0x24, 0x30],
        &[0xc6, 0xf8, 1],
        &[0xff, 0xf8],
        &[0x62, 0xf4, 0xec, 0x14, 1, 0xd8],
        &[0xd5, 0x18, 0x89, 0xc8],
        &[0xc5, 0xf8, 0x77],
        &[0x0f, 0x0f, 0xc0, 0xbf],
        &[0x66; 16],
    ];
    for mode in [16, 32, 64] {
        for options in [ALL_FEATURES, 0, NO_CMOV, AMD_BRANCHES, STRICT_ENCODING] {
            let p = Profile::new(Target::X86, mode).with_options(options);
            let d = CompactDecoder::new(p).unwrap();
            for bytes in cases {
                for n in 0..=bytes.len() {
                    for last in [true, false] {
                        compare(&d, &bytes[..n], u64::MAX - 2, last);
                    }
                }
            }
        }
    }
}

#[test]
fn rex_alias_and_address_selection() {
    // Primary 90 depends on REX.B. In the 0F map the same low byte
    // selects SETO. Likewise the register form of LEA and a Jcc with
    // the same low opcode byte must follow different validation rules.
    for strict in [0, STRICT_ENCODING] {
        let d = CompactDecoder::new(DEFAULT.with_options(DEFAULT.options | strict)).unwrap();
        for rex in 0x40..=0x4f {
            let alias = if rex & 1 == 0 { "nop" } else { "xchg" };
            for prefix in [&[][..], &[0x66][..]] {
                for (tail, expected) in [
                    (&[0x90][..], Some(alias)),
                    (&[0x8d, 0x00], Some("lea")),
                    (&[0x8d, 0xc0], None),
                    (&[0x0f, 0x90, 0xc0], Some("seto")),
                    (&[0x0f, 0x8d, 0xc0, 0x00, 0x00, 0x00], None),
                    (&[0x83, 0x04, 0x25, 1, 2, 3, 4, 5], Some("add")),
                ] {
                    let bytes = [prefix, &[rex], tail].concat();
                    if let Some(name) = expected {
                        let v = d.decode(&bytes, 0, true).unwrap();
                        assert_eq!(v.mnemonic(), name);
                        assert_eq!(v.len(), bytes.len());
                    }
                    // SIB-looking bytes after a no-ModRM form must not
                    // change its end or require an additional byte.
                    let padded = [bytes.as_slice(), &[4, 5, 0xc0]].concat();
                    for last in [true, false] {
                        for n in 0..=padded.len() {
                            compare(&d, &padded[..n], u64::MAX - 1, last);
                        }
                    }
                }
            }
        }
    }
}

/// The displacement and immediate are separate fetches. An absent SIB
/// precedes both of them even for mod=10 where disp32 is unconditional.
#[test]
fn first_missing_component() {
    let ordinary = CompactDecoder::new(DEFAULT).unwrap();
    let strict =
        CompactDecoder::new(DEFAULT.with_options(DEFAULT.options | STRICT_ENCODING)).unwrap();
    for locked in [false, true] {
        for opcode in [0x00, 0x01, 0x02, 0x03, 0x80, 0x81, 0x83] {
            for mr in 0..=u8::MAX {
                let mode = mr >> 6;
                let sib = mode != 3 && mr & 7 == 4;
                let rm = [mr & 7];
                for &base in if sib { &[2u8, 5][..] } else { &rm[..] } {
                    let mut b = Vec::new();
                    if locked {
                        b.push(0xf0);
                    }
                    b.extend([0x48, opcode, mr]);
                    let modrm = b.len() - 1;
                    if sib {
                        b.push(0x20 | base);
                    }
                    let addr = b.len();
                    let disp = match mode {
                        0 if base == 5 => 4,
                        1 => 1,
                        2 => 4,
                        _ => 0,
                    };
                    b.resize(addr + disp, 0xa5);
                    let imm = match opcode {
                        0x80 | 0x83 => 1,
                        0x81 => 4,
                        _ => 0,
                    };
                    b.resize(b.len() + imm, 0x5a);
                    let invalid = locked
                        && (mode == 3 || matches!(opcode, 2 | 3) || (imm > 0 && mr & 0x38 == 0x38));
                    for (reader, reject) in [(&ordinary, false), (&strict, invalid)] {
                        if reject {
                            assert_eq!(reader.decode(&b, 0, true), Err(Error::Invalid), "{b:02x?}");
                            assert_eq!(reader.summary(&b, 0, false), Err(Error::Invalid));
                            continue;
                        }
                        let view = reader.decode(&b, 0, true).unwrap();
                        let fields = view.fields();
                        assert_eq!(view.bytes(), &b);
                        assert_eq!(view.is_available(), !invalid, "{b:02x?}");
                        assert_eq!(view.modifiers() & INVALID_LOCK != 0, invalid);
                        assert_eq!(view.modifiers() & LOCK != 0, locked);
                        assert_eq!(fields.modrm, Some(modrm as u8));
                        assert_eq!(fields.sib, sib.then_some((modrm + 1) as u8));
                        assert_eq!(
                            fields.displacement,
                            (disp > 0).then_some(Span {
                                offset: addr as u8,
                                len: disp as u8
                            })
                        );
                        assert_eq!(
                            fields.immediate,
                            (imm > 0).then_some(Span {
                                offset: (addr + disp) as u8,
                                len: imm as u8
                            })
                        );
                        for n in 0..b.len() {
                            let need = if n < addr {
                                1
                            } else if n < addr + disp {
                                addr + disp - n
                            } else {
                                b.len() - n
                            };
                            for (last, err) in
                                [(true, Error::Truncated), (false, Error::NeedMore(need))]
                            {
                                assert_eq!(
                                    reader.decode(&b[..n], 0, last),
                                    Err(err),
                                    "{b:02x?} at {n}"
                                );
                                assert_eq!(reader.summary(&b[..n], 0, last), Err(err));
                            }
                        }
                    }
                }
            }
        }
    }
}

/// 66 and CS are common alignment padding. Keep the 15-byte limit,
/// the address components and the selected reserved-hint dialect even
/// when bytes for the next instruction follow the current NOP.
#[test]
fn padded_hint_boundaries() {
    let ordinary = CompactDecoder::new(DEFAULT).unwrap();
    let forced =
        CompactDecoder::new(DEFAULT.with_extensions_1(DEFAULT.extensions_1 | FORCE_RESERVED_NOP))
            .unwrap();
    let strict =
        CompactDecoder::new(DEFAULT.with_options(DEFAULT.options | STRICT_ENCODING)).unwrap();
    for cs in [false, true] {
        for repeat in 0..=13 {
            for mr in 0..=u8::MAX {
                let mut b = vec![0x66; repeat];
                if cs {
                    b.push(0x2e);
                }
                let prefixes = b.len();
                b.extend([0x0f, 0x1f, mr]);
                let mode = mr >> 6;
                let sib = mode != 3 && mr & 7 == 4;
                if sib {
                    b.push(0x25);
                }
                let disp = match mode {
                    0 if sib || mr & 7 == 5 => 4,
                    1 => 1,
                    2 => 4,
                    _ => 0,
                };
                b.resize(b.len() + disp, 0x7d);
                let len = b.len();
                b.push(0xcc);
                if len > 15 {
                    assert_eq!(ordinary.decode(&b, 0, true), Err(Error::Invalid));
                    assert_eq!(ordinary.summary(&b, 0, false), Err(Error::Invalid));
                    continue;
                }
                let reserved = mr & 0x38 != 0;
                let i = ordinary.decode(&b, 0, false).unwrap();
                assert_eq!(i.mnemonic(), if reserved { "reservednop" } else { "nop" });
                assert_eq!(i.len(), len);
                assert_eq!(i.opcode_offset(), prefixes + 1);
                assert_eq!(i.modifiers() & SEGMENT_MASK, if cs { 0x2e00 } else { 0 });
                let fields = i.fields();
                assert_eq!(fields.prefixes.len, prefixes as u8);
                assert_eq!(fields.modrm, Some((prefixes + 2) as u8));
                assert_eq!(fields.sib, sib.then_some((prefixes + 3) as u8));
                assert_eq!(
                    fields.displacement,
                    (disp > 0).then_some(Span {
                        offset: (len - disp) as u8,
                        len: disp as u8,
                    })
                );
                assert_eq!(i.expand().effects, Effects::default());
                assert_eq!(
                    forced.decode(&b, 0, true).unwrap().mnemonic(),
                    "reservednop"
                );
                assert_eq!(strict.summary(&b, 0, false).is_ok(), !reserved);
                assert_eq!(
                    ordinary.decode(&b[..len - 1], 0, true),
                    Err(Error::Truncated)
                );
                assert_eq!(
                    ordinary.summary(&b[..len - 1], 0, false),
                    Err(Error::NeedMore(1))
                );
            }
        }
    }
}

#[test]
fn vector_prefixes_and_replay() {
    // All cuts of register, broadcast, compressed displacement, SIB and
    // RIP-relative forms. Keep unsupported and structurally invalid cases.
    for p in [
        DEFAULT,
        DEFAULT.with_options(0),
        DEFAULT.with_options(AVX2),
        DEFAULT.with_options(AVX512F),
        DEFAULT.with_options(ALL_FEATURES | STRICT_ENCODING),
        DEFAULT.with_extensions_1(KNC),
        processor("amd-ryzen-9-3900x").unwrap().profile(64).unwrap(),
        processor("intel-i9-13900-p").unwrap().profile(64).unwrap(),
    ] {
        let d = CompactDecoder::new(p).unwrap();
        for bytes in [
            &[0x66, 0x45, 0x0f, 0xef, 0xd1][..],
            &[0xf3, 0x0f, 0x6f, 0x44, 0x8d, 0xc0],
            &[0xf2, 0x0f, 0x70, 5, 0x80, 0xff, 0xff, 0xff, 0x1b],
            &[0xc5, 0xec, 0x58, 0xd8],
            &[0xc5, 0xf2, 0x10, 0x01], // reserved vvvv for a memory scalar move
            &[0xc4, 0x01, 0x7d, 0x6f, 0x84, 0x25, 4, 3, 2, 1],
            &[0xc4, 0xe1, 0x71, 0xfd, 0x44, 0x24, 0x80],
            &[0x62, 0x01, 0x7c, 0xc9, 0x58, 0x40, 0x80],
            &[0x62, 0xf1, 0x7c, 0x58, 0x58, 0x08],
            &[0x62, 0xf1, 0x7c, 0x58, 0x58, 0xc8],
            &[0x62, 0xf1, 0x7c, 0xc9, 0x11, 0x08], // zeroing memory destination
            &[0x62, 0xf1, 0x7c, 0xc8, 0x58, 0xc8], // zeroing with mask zero
            &[0x62, 0xf9, 0x7c, 0x48, 0x58, 0x08], // APX base
            &[0x62, 0xf1, 0x78, 0x48, 0x58, 0xc8], // X4 on register form
        ] {
            for n in 0..=bytes.len() {
                for last in [true, false] {
                    compare(&d, &bytes[..n], u64::MAX - 2, last);
                }
            }
        }
    }
}

#[test]
fn lazy_addresses_include_trailing_immediates_and_wrap() {
    let d = CompactDecoder::new(Profile::new(Target::X86, 64)).unwrap();
    let b = [0x48, 0x83, 0x3d, 0xf9, 0xff, 0xff, 0xff, 0x80, 0xcc];
    let i = d.decode(&b, u64::MAX, false).unwrap();
    assert_eq!(i.mnemonic(), "cmp");
    assert_eq!(i.len(), 8);
    assert_eq!(i.fields().displacement, Some(Span { offset: 3, len: 4 }));
    assert_eq!(i.fields().immediate, Some(Span { offset: 7, len: 1 }));
    assert!(
        matches!(i.operands(), [Operand::Mem(m), Operand::Signed(-128), ..]
        if m.target == Some(0) && m.displacement == -7 && m.width == 64)
    );
    let branch = d
        .decode(&[0x0f, 0x84, 0xfd, 0xff, 0xff, 0xff], u64::MAX, true)
        .unwrap();
    assert_eq!(branch.operands()[0], Operand::Target(2));
    assert_eq!(branch.flow(), Flow::Conditional);
    assert!(
        !d.decode(&[0xf0, 0x0f, 0x0d, 8], 0, true)
            .unwrap()
            .is_available()
    );
}

#[test]
fn reused_slots_replace_vectors_scalars_and_replayed_forms() {
    let decoder = CompactDecoder::new(DEFAULT).unwrap();
    let mut out = [Operand::Imm(u64::MAX); 5];
    for bytes in [
        &[0x62, 0x01, 0x7c, 0x40, 0x58, 0x44, 0xef, 0x80][..],
        &[0x90],
        &[0x48, 0x6b, 0x45, 0xf8, 0x80],
        &[0xd9, 0xc9],
        &[0xc5, 0xec, 0x58, 0xd8],
        &[0x0f, 0xa2],
    ] {
        let v = decoder.decode(bytes, u64::MAX - 4, true).unwrap();
        let fields = v.operands_into(&mut out);
        let (i, f) = v.expand_fields();
        assert_eq!((out, fields), (i.operands, f));
    }
    assert_eq!(out, [Operand::None; 5]);
}
