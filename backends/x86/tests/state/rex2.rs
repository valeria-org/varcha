//! APX 355828-009 §§3.1.2.1 and 3.1.4.1.2. These are byte-level
//! disassembly tests. No state operation is executed.
use super::*;
use varcha_core::{Flow, Memory};

const XSTATE: [(u8, u8, StateOp, StateOp); 6] = [
    (0xae, 4, Xsave, Xsave64),
    (0xae, 5, Xrstor, Xrstor64),
    (0xae, 6, Xsaveopt, Xsaveopt64),
    (0xc7, 3, Xrstors, Xrstors64),
    (0xc7, 4, Xsavec, Xsavec64),
    (0xc7, 5, Xsaves, Xsaves64),
];

#[test]
fn xstate_rex2_payloads_and_addresses() {
    let strict = DEFAULT.with_options(ALL_FEATURES | STRICT_ENCODING);
    let compact = CompactDecoder::new(DEFAULT).unwrap();
    let ip = 0x1_0000_0004_u64;
    for (op, group, narrow, wide) in XSTATE {
        for rex in 0x80..=0xff {
            let kind = if rex & 8 == 0 { narrow } else { wide };
            for bits in [32, 64] {
                let reg = |n| R::gpr(n, bits).unwrap().id();
                let b = (rex & 1) * 8 + (rex & 16);
                let x = (rex & 2) * 4 + (rex & 32) / 2;
                let prefix = if bits == 32 { &[0x67][..] } else { &[][..] };
                let mr = (prefix.len() + 3) as u8;
                let relative = ip.wrapping_add(u64::from(mr) + 5).wrapping_sub(16);
                let target = Some(if bits == 32 {
                    relative & 0xffff_ffff
                } else {
                    relative
                });
                let absolute = Memory {
                    scale: 1,
                    ..Memory::default()
                };
                // ModRM without the /digit, address tail, expected address.
                for (rm, tail, mem) in [
                    (
                        0,
                        &[][..],
                        Memory {
                            base: reg(b),
                            ..absolute
                        },
                    ),
                    (
                        5,
                        &[0xf0, 0xff, 0xff, 0xff],
                        Memory {
                            displacement: -16,
                            target,
                            ..absolute
                        },
                    ),
                    (
                        4,
                        &[0x8d, 0xf0, 0xff, 0xff, 0xff],
                        Memory {
                            index: reg(x + 1),
                            scale: 4,
                            displacement: -16,
                            ..absolute
                        },
                    ),
                    (
                        0x44,
                        &[0x94, 0x80],
                        Memory {
                            base: reg(b + 4),
                            index: reg(x + 2),
                            scale: 4,
                            displacement: -128,
                            ..absolute
                        },
                    ),
                    (
                        0x84,
                        &[0x6d, 0x11, 0x22, 0x33, 0x44],
                        Memory {
                            base: reg(b + 5),
                            index: reg(x + 5),
                            scale: 2,
                            displacement: 0x4433_2211,
                            ..absolute
                        },
                    ),
                ] {
                    let mut raw = prefix.to_vec();
                    raw.extend([0xd5, rex, op, group << 3 | rm]);
                    raw.extend(tail);
                    let len = raw.len();
                    raw.push(0x90);
                    let (i, f) = decode_fields(DEFAULT, &raw, ip, true).unwrap();
                    assert_eq!(state_op(&i), Some(kind));
                    assert_eq!(i.mnemonic, kind.mnemonic());
                    assert_eq!((i.flow, i.advance), (Flow::Next, len as u64));
                    assert_eq!(i.bytes, &raw[..len]);
                    assert!(!i.available);
                    let addr = if bits == 32 { ADDR_OVERRIDE } else { 0 };
                    assert_eq!(i.modifiers, REX2 | INVALID_ENCODING | addr);
                    assert_eq!(i.operands(), &[Operand::Mem(mem)], "{raw:02x?}");
                    let sib = (rm & 7 == 4).then_some(mr + 1);
                    let disp = mr + 1 + u8::from(sib.is_some());
                    assert_eq!(
                        f,
                        Fields {
                            prefixes: Span {
                                offset: 0,
                                len: mr - 1
                            },
                            opcode: Span {
                                offset: mr - 1,
                                len: 1
                            },
                            modrm: Some(mr),
                            sib,
                            displacement: (rm != 0).then_some(Span {
                                offset: disp,
                                len: len as u8 - disp
                            }),
                            ..Fields::default()
                        }
                    );
                    let report = diagnostics(&i, Some(3)).unwrap();
                    assert_eq!(report.fault, Some(Exception::InvalidOpcode));
                    assert_eq!(report.lock, LockUse::Absent);
                    assert_eq!(report.requires_ring0, op == 0xc7 && group != 4);
                    assert_eq!(cpuid::requirements(&i), None);
                    let u = usage(&i, |_| {}).unwrap();
                    assert_eq!(
                        u.unknown & (UNKNOWN_WIDTH | INVALID_USAGE),
                        UNKNOWN_WIDTH | INVALID_USAGE
                    );
                    let v = compact.decode(&raw, ip, false).unwrap();
                    assert_eq!(v.fields(), f);
                    assert_eq!(v.expand_fields(), (i, f));
                    assert_eq!(v.operands(), i.operands);
                    #[cfg(feature = "format")]
                    {
                        let mut text = String::new();
                        format(&i, varcha_core::Syntax::Fast, &mut text).unwrap();
                        assert!(text.starts_with(kind.mnemonic()), "{text}");
                        assert!(!text.contains('?'), "{text}");
                    }
                    assert_eq!(
                        compact.summary_at(&raw, ip, 7, true),
                        Ok(Summary::from_instruction(&i, 7))
                    );
                    assert_eq!(decode_fields(strict, &raw, ip, true), Err(Error::Invalid));
                    for p in [
                        DEFAULT.with_options(ALL_FEATURES & !APX),
                        DEFAULT.with_extensions(0),
                    ] {
                        let (off, fields) = decode_fields(p, &raw, ip, true).unwrap();
                        assert_eq!((off, fields), (Instruction { profile: p, ..i }, f));
                    }
                    #[cfg(feature = "encode")]
                    {
                        let mut out = [0xcc; 15];
                        assert_eq!(encode(&i, ip, &mut out), Err(Error::Profile));
                        assert!(exact(&i, i.operands()).is_err());
                        // Removing diagnostic bits cannot legalize the form.
                        assert!(from_code(DEFAULT, i.code, REX2 | addr, i.operands()).is_err());
                        assert_eq!(out, [0xcc; 15]);
                    }
                    for end in 0..len {
                        assert_eq!(
                            decode_fields(DEFAULT, &raw[..end], ip, true),
                            Err(Error::Truncated)
                        );
                        assert!(matches!(
                            compact.summary(&raw[..end], ip, false),
                            Err(Error::NeedMore(_))
                        ));
                    }
                }
            }
        }
    }
}

#[test]
fn xstate_rex2_limits_and_unrelated_uses() {
    // A complete SIB+disp32 at the limit. The extra LOCK violation
    // remains visible independently of the REX2 violation.
    let raw = [
        0xf0, 0x26, 0x2e, 0x36, 0x64, 0x67, 0xd5, 0xff, 0xae, 0xa4, 0x94, 1, 2, 3, 4,
    ];
    let (i, f) = decode_fields(DEFAULT, &raw, 0, false).unwrap();
    assert_eq!(state_op(&i), Some(Xsave64));
    assert_eq!(i.bytes, raw);
    assert_eq!(f.displacement, Some(Span { offset: 11, len: 4 }));
    assert_eq!(
        i.modifiers,
        LOCK | INVALID_LOCK | REX2 | INVALID_ENCODING | ADDR_OVERRIDE | 0x6400
    );
    assert_eq!(diagnostics(&i, None).unwrap().lock, LockUse::Forbidden);
    let too_long = [&[0x67][..], &raw[..]].concat();
    for last in [true, false] {
        for len in 12..=16 {
            assert_eq!(
                decode_fields(DEFAULT, &too_long[..len], 0, last),
                Err(Error::Invalid)
            );
        }
    }
    // The W bit selects the width for ordinary REX. Legacy modes still
    // consume two bytes for AAD, leaving AE or C7 for the next operation.
    for (op, group, narrow, wide) in XSTATE {
        for (rex, name) in [(0x40, narrow), (0x48, wide)] {
            let control = [rex, 0x0f, op, group << 3];
            let i = decode_one(DEFAULT, &control);
            assert!(i.available);
            assert_eq!(state_op(&i), Some(name));
            for mode in [16, 32] {
                let data = [0xd5, rex | 0x80, op, group << 3];
                let (aad, _) = decode_fields(profile(mode), &data, 0, true).unwrap();
                assert_eq!(aad.mnemonic, "aad");
                assert_eq!(aad.bytes, &data[..2]);
            }
        }
    }
    // Neighboring forms may still use the full REX2 address fields.
    for (bytes, op) in [
        (&[0xd5, 0x90, 0xae, 0][..], Fxsave),
        (&[0xd5, 0x98, 0xae, 8], Fxrstor64),
        (&[0x66, 0xd5, 0x90, 0xae, 0x30], Clwb),
        (&[0xf3, 0xd5, 0x90, 0xae, 0x20], Ptwrite),
    ] {
        let i = decode_one(DEFAULT, bytes);
        assert_eq!(state_op(&i), Some(op));
        assert!(i.available);
        assert!(
            matches!(i.operands(), [Operand::Mem(m)] if m.base == R::gpr(16, 64).unwrap().id())
        );
    }
    // No invented register forms or unassigned C7 groups.
    for raw in [
        [0xd5, 0x80, 0xc7, 0xd8],
        [0xd5, 0x80, 0xae, 0xe0],
        [0xd5, 0x80, 0xc7, 0x10],
    ] {
        assert!(decode_fields(DEFAULT, &raw, 0, true).is_err());
    }
}
