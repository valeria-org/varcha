//! MIPS64 6.06, LLDP through LLWPE and SCDP through SCWPE.
//! microMIPS64 6.05 pp. 294–299 and 373–383 use rd at bits 8..4.
use varcha_core::{
    Error, Flow, Memory,
    Operand::{Mem, Reg},
    Profile, State,
};
use varcha_mips::*;

// Literal words for rt=$3, rd=$6, base=$4. Neither encoding has an offset.
const PAIRS: [(&str, u32, u32, u16); 6] = [
    ("llwp", 0x7c83_3076, 0x6064_1060, 64),
    ("scwp", 0x7c83_3066, 0x6064_9060, 64),
    ("lldp", 0x7c83_3077, 0x6064_5060, 128),
    ("scdp", 0x7c83_3067, 0x6064_d060, 128),
    ("llwpe", 0x7c83_306e, 0x6064_6460, 64),
    ("scwpe", 0x7c83_305e, 0x6064_a060, 64),
];

fn wire(p: Profile, standard: u32, micro: u32) -> [u8; 4] {
    match (p.options & MICROMIPS != 0, p.options & BIG_ENDIAN != 0) {
        (false, false) => standard.to_le_bytes(),
        (false, true) => standard.to_be_bytes(),
        (true, false) => micro.rotate_left(16).to_le_bytes(),
        (true, true) => micro.to_be_bytes(),
    }
}

fn profiles() -> impl Iterator<Item = Profile> {
    [MIPS32, MIPS64].into_iter().flat_map(|base| {
        [0, BIG_ENDIAN, MICROMIPS, BIG_ENDIAN | MICROMIPS]
            .into_iter()
            .map(move |opts| base.with_options(opts | R6 | EVA))
    })
}

#[test]
fn paired_forms_and_boundaries() {
    for p in profiles() {
        for (name, standard, micro, width) in PAIRS {
            let bytes = wire(p, standard, micro);
            let read =
                |b: &[u8], last| decode(p, b, 0, State::default(), last).map(|(i, _)| i.code);
            for n in 0..4 {
                let expected = if p.options & MICROMIPS == 0 || n >= 2 {
                    4
                } else {
                    2
                };
                assert_eq!(read(&bytes[..n], false), Err(Error::NeedMore(expected - n)));
                assert_eq!(read(&bytes[..n], true), Err(Error::Truncated));
            }
            if width == 128 && p.mode == 32 {
                assert_eq!(read(&bytes, true), Err(Error::Unsupported));
                continue;
            }
            let (i, end) = decode(p, &bytes, 0, State::default(), true).unwrap();
            assert_eq!(end, State::default());
            assert_eq!((i.mnemonic, i.flow, i.available), (name, Flow::Next, true));
            assert_eq!(
                i.operands(),
                &[
                    Reg(3),
                    Reg(6),
                    Mem(Memory {
                        base: 4,
                        width,
                        ..Default::default()
                    })
                ]
            );
            let store = name.starts_with('s');
            assert_eq!(
                (i.effects.reads, i.effects.writes),
                if store { (3, 5) } else { (4, 3) }
            );
            assert_eq!(
                i.modifiers,
                RESERVATION | if store { CONDITIONAL_WRITE } else { 0 }
            );
            assert_eq!(check_move(&i), Ok(()));
            #[cfg(feature = "encode")]
            {
                let mut out = [0xaa; 4];
                assert_eq!(encode(&i, 0x1000, &mut out[..3]), Err(Error::Capacity(4)));
                assert_eq!(out, [0xaa; 4]);
                assert_eq!(encode(&i, 0x1000, &mut out), Ok(4));
                assert_eq!(out, bytes);
            }
            #[cfg(feature = "format")]
            {
                let mut text = String::new();
                format(&i, varcha_core::Syntax::Default, &mut text).unwrap();
                assert_eq!(text, format!("{name} $3, $6, ($4)"));
            }
            for bad in 1..16 {
                let altered = wire(p, standard | bad << 7, micro | bad);
                assert_eq!(read(&altered, true), Err(Error::Unsupported));
            }
        }
    }
}

#[test]
fn era_aliases_and_availability() {
    for p in profiles() {
        for (name, standard, micro, width) in PAIRS {
            if width == 128 && p.mode == 32 {
                continue;
            }
            let bytes = wire(p, standard, micro);
            let old = p.with_options(p.options & !R6);
            let earlier = decode(old, &bytes, 0, State::default(), true);
            if p.options & MICROMIPS != 0 {
                let expected = match name {
                    "llwp" => "lwr",
                    "scwp" => "swr",
                    "lldp" => "ldr",
                    "scdp" => "sdr",
                    "llwpe" => "lwle",
                    "scwpe" => "swle",
                    _ => unreachable!(),
                };
                let i = earlier.unwrap().0;
                assert_eq!(i.mnemonic, expected);
                assert_eq!(i.modifiers & RESERVATION, 0);
                #[cfg(feature = "encode")]
                {
                    let mut out = [0; 4];
                    encode(&i, 0, &mut out).unwrap();
                    assert_eq!(out, bytes);
                }
            } else {
                assert_eq!(earlier.unwrap_err(), Error::Unsupported);
            }
            for mask in [0, EVA, XNP, XNP | EVA] {
                let profile = p.with_options(p.options & !EVA | mask);
                let (i, _) = decode(profile, &bytes, 0, State::default(), true).unwrap();
                assert_eq!(i.mnemonic, name);
                assert_eq!(
                    i.available,
                    mask & XNP == 0 && (mask & EVA != 0 || !name.ends_with('e'))
                );
                #[cfg(feature = "encode")]
                if !i.available {
                    let mut forged = i;
                    forged.available = true;
                    assert_eq!(encode(&forged, 0, &mut []), Err(Error::Profile));
                    #[cfg(feature = "asm")]
                    {
                        let build = if p.options & MICROMIPS == 0 {
                            standard_from_code
                        } else {
                            micro::from_code
                        };
                        assert_eq!(
                            build(profile, 0, i.code, i.operands()).unwrap_err(),
                            Error::Profile
                        );
                    }
                }
            }
        }
    }
    for p in [
        MIPS32.with_options(XNP),
        MIPS64.with_options(XNP | MICROMIPS),
        MIPS32.with_options(MIPS16 | EVA),
        MIPS32.with_options(R6 | 8192),
        MIPS32.with_options(R6 | XNP).with_extensions(1),
        MIPS64.with_options(R6 | EVA).with_extensions_hi(1),
    ] {
        assert_eq!(
            decode(p, &[0; 4], 0, State::default(), true).unwrap_err(),
            Error::Profile
        );
    }
}

#[test]
fn duplicate_destination_diagnostic() {
    for p in profiles() {
        for (name, standard, micro, width) in PAIRS {
            if width == 128 && p.mode == 32 {
                continue;
            }
            let dup = wire(p, (standard & !0xf800) | (3 << 11), (micro & !0x1f0) | 0x30);
            let zero = wire(p, standard & !0x1f_f800, micro & !0x03e0_01f0);
            for (bytes, constrained) in [(dup, name.starts_with('l')), (zero, false)] {
                let i = decode(p, &bytes, 0, State::default(), true).unwrap().0;
                assert_eq!(i.operands[0], i.operands[1]);
                assert_eq!(i.modifiers & PAIR_UNPREDICTABLE != 0, constrained);
                assert!(i.available);
                #[cfg(feature = "encode")]
                {
                    let mut out = [0xaa; 4];
                    if constrained {
                        assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
                        assert_eq!(out, [0xaa; 4]);
                    } else {
                        assert_eq!(encode(&i, 0, &mut out), Ok(4));
                        assert_eq!(out, bytes);
                    }
                }
            }
        }
    }
}

#[test]
fn eva_single_offsets_and_activation() {
    for p in profiles() {
        for p in [p, p.with_options(p.options & !R6)] {
            for (name, word, micro) in [
                ("lle", 0x7c83_fc2e, 0x6064_6df8),
                ("sce", 0x7c83_fc1e, 0x6064_adf8),
            ] {
                let bytes = wire(p, word, micro);
                let i = decode(p, &bytes, 0, State::default(), true).unwrap().0;
                assert_eq!(i.mnemonic, name);
                assert_eq!(
                    i.operands(),
                    &[
                        Reg(3),
                        Mem(Memory {
                            base: 4,
                            width: 32,
                            displacement: -8,
                            ..Default::default()
                        })
                    ]
                );
                assert_eq!(
                    (i.effects.reads, i.effects.writes),
                    if name == "lle" { (2, 1) } else { (1, 3) }
                );
                assert!(i.available);
                let q = p.with_options(p.options & !EVA);
                let missing = decode(q, &bytes, 0, State::default(), true).unwrap().0;
                assert!(!missing.available);
                assert_eq!(missing.effects, i.effects);
                #[cfg(feature = "encode")]
                assert_eq!(encode(&missing, 0, &mut []), Err(Error::Profile));
            }
        }
    }
}

#[cfg(feature = "asm")]
#[test]
fn constructors_and_checked_edits() {
    use PairedReservation::*;
    for p in profiles() {
        for ((name, standard, micro, width), form) in PAIRS
            .into_iter()
            .zip([Llwp, Scwp, Lldp, Scdp, Llwpe, Scwpe])
        {
            let build = |rt, rd, base| paired_reservation(p, 0, form, rt, rd, base);
            assert!(paired_reservation(p.with_options(p.options & !R6), 0, form, 3, 6, 4).is_err());
            if width == 128 && p.mode == 32 {
                assert_eq!(build(3, 6, 4).unwrap_err(), Error::Unsupported);
                continue;
            }
            let raw = wire(p, standard, micro);
            let mut i = build(3, 6, 4).unwrap();
            let decoded = decode(p, &raw, 0, State::default(), true).unwrap().0;
            assert_eq!(
                i,
                varcha_core::Instruction {
                    bytes: &[],
                    ..decoded
                }
            );
            assert!(build(0, 0, 0).is_ok());
            assert_eq!(build(31, 31, 31).is_err(), name.starts_with('l'));
            for (rt, rd, base) in [(32, 1, 2), (1, 32, 2), (1, 2, 255)] {
                assert_eq!(build(rt, rd, base).unwrap_err(), Error::Operand);
            }
            let mut out = [0xaa; 4];
            let Mem(m) = i.operands[2] else { panic!() };
            for edit in [
                Memory {
                    width: width / 2,
                    ..m
                },
                Memory { base: 32, ..m },
                Memory {
                    displacement: 1,
                    ..m
                },
                Memory {
                    index: 3,
                    scale: 1,
                    ..m
                },
                Memory {
                    target: Some(0),
                    ..m
                },
            ] {
                i.operands[2] = Mem(edit);
                assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
                assert_eq!(out, [0xaa; 4]);
            }
            i.operands[2] = Mem(Memory { base: 31, ..m });
            i.operands[0] = Reg(2);
            i.operands[1] = Reg(31);
            assert_eq!(encode(&i, 4, &mut out), Ok(4));
            assert_eq!(
                out,
                wire(
                    p,
                    0x7fe2_f800 | standard & 127,
                    0x605f_01f0 | micro & 0xfe00
                )
            );
        }
    }
}

#[cfg(feature = "asm")]
#[test]
fn single_offset_ranges_and_bit_masks() {
    use Reservation::*;
    for base in profiles() {
        for p in [
            base.with_options(base.options & !R6),
            base.with_options(base.options | XNP),
        ] {
            for (op, name, width) in [
                (Ll, "ll", 32),
                (Sc, "sc", 32),
                (Lld, "lld", 64),
                (Scd, "scd", 64),
                (Lle, "lle", 32),
                (Sce, "sce", 32),
            ] {
                if width == 64 && p.mode == 32 {
                    continue;
                }
                let bits = if p.options & R6 != 0 || name.ends_with('e') {
                    9
                } else if p.options & MICROMIPS != 0 {
                    12
                } else {
                    16
                };
                let half = 1i32 << (bits - 1);
                let build = |offset| reservation(p, 0, op, 1, 31, offset);
                for off in [-half, half - 1, 0] {
                    let i = build(off as i16).unwrap();
                    assert_eq!(i.mnemonic, name);
                    let mut out = [0; 4];
                    encode(&i, 0, &mut out).unwrap();
                    let j = decode(p, &out, 0, State::default(), true).unwrap().0;
                    assert_eq!(
                        j.operands(),
                        &[
                            Reg(1),
                            Mem(Memory {
                                base: 31,
                                width,
                                displacement: off.into(),
                                ..Default::default()
                            })
                        ]
                    );
                }
                if bits < 16 {
                    assert_eq!(build(half as i16).unwrap_err(), Error::Range);
                    assert_eq!(build((-half - 1) as i16).unwrap_err(), Error::Range);
                }
            }
        }
    }
}

#[cfg(feature = "encode")]
#[test]
fn delayed_group_movement_and_context() {
    let st = State::default();
    for (p, ip, branch, atom) in [
        (
            MIPS32.with_options(R6),
            0xffff_fffc,
            [2, 0, 0x60, 0x18],
            [0x76, 0x30, 0x83, 0x7c],
        ),
        (
            MIPS32.with_options(EVA | MICROMIPS),
            0x1002,
            [0x64, 0, 0x3c, 0x0f],
            [0x64, 0x60, 0xf8, 0xad],
        ),
    ] {
        let (lead, state) = decode(p, &branch, ip, st, true).unwrap();
        let pc = ip.wrapping_add(4) as u32 as u64;
        let (slot, end) = decode(p, &atom, pc, state, true).unwrap();
        assert_eq!(end, st);
        assert_eq!(check_move(&slot), Err(Error::Context));
        assert_eq!(encode(&slot, 8, &mut []), Err(Error::Context));
        for other in [
            p.with_options(p.options ^ EVA),
            p.with_options(p.options | BIG_ENDIAN),
        ] {
            assert_eq!(
                decode(other, &atom, pc, state, true).unwrap_err(),
                Error::Context
            );
        }
        if p.options & R6 != 0 {
            assert_eq!(
                decode(p.with_options(p.options | XNP), &atom, pc, state, true).unwrap_err(),
                Error::Context
            );
        }
        let mut out = [0xaa; 8];
        assert_eq!(
            encode_pair(&lead, &slot, 4, &mut out[..7]),
            Err(Error::Capacity(8))
        );
        assert_eq!(out, [0xaa; 8]);
        assert_eq!(encode_pair(&lead, &slot, 4, &mut out), Ok(8));
        assert_eq!(&out[4..], &atom);
    }
}

#[cfg(feature = "format")]
#[test]
fn memory_tokens_omit_absent_displacement() {
    use varcha_core::printing::{Options, Printer, Role};
    let i = decode(
        MIPS32.with_options(MICROMIPS | R6),
        &[0x64, 0x60, 0x60, 0x90],
        2,
        State::default(),
        true,
    )
    .unwrap()
    .0;
    let mut out = String::new();
    let mut parts = vec![];
    render(
        &i,
        &mut Printer::new(
            &mut out,
            Options::default(),
            None,
            Some(&mut |t| parts.push(t)),
        ),
    )
    .unwrap();
    assert_eq!(out, "scwp $3, $6, ($4)");
    assert!(!parts.iter().any(|t| t.role == Role::Displacement));
    let regs: Vec<_> = parts
        .iter()
        .filter(|t| t.role == Role::Register)
        .map(|t| (t.operand.unwrap(), &out[t.offset..t.offset + t.len]))
        .collect();
    assert_eq!(regs, [(0, "$3"), (1, "$6"), (2, "$4")]);
}
