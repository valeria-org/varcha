//! Inspect model-specific status without executing any sample.
use varcha_core::{Instruction, State};
use varcha_x86::{CpuProfile::*, *};

const MODELS: [CpuProfile; 5] = [
    Ryzen3900X,
    Ryzen7700X,
    Intel13900E,
    Intel13900P,
    XeonSilver4110,
];

fn read(raw: &[u8]) -> Instruction<'_> {
    decode(DEFAULT, raw, 0, State::default(), true).unwrap().0
}

fn step(x: u8, carry: bool, group: u8) -> (u8, bool) {
    match group {
        0 => (x.rotate_left(1), x & 128 != 0),
        1 => (x.rotate_right(1), x & 1 != 0),
        2 => (x << 1 | u8::from(carry), x & 128 != 0),
        _ => (x >> 1 | u8::from(carry) << 7, x & 1 != 0),
    }
}

#[test]
fn overflow_across_counts_and_models() {
    byte_overflow(0xc0); // AL
    byte_overflow(0); // [rax]
}

fn byte_overflow(rm: u8) {
    for profile in MODELS {
        let first = matches!(profile, Intel13900P | XeonSilver4110);
        for group in 0..4 {
            for n in 0..=u8::MAX {
                let raw = [0xc0, rm | (group << 3), n];
                let i = read(&raw);
                let found = flags_for(&i, profile, None);
                assert_eq!(found.architectural, flags(&i, None));
                let count = n & 31;
                if count < 2 || group >= 2 && count % 9 == 0 {
                    assert!(found.observation.is_none());
                    continue;
                }
                let rule = found.observation.unwrap();
                assert_eq!(rule.guard, Guard::Always);
                assert_eq!(found.architectural.effects.undefined, OF);
                assert_eq!(
                    rule.set | rule.cleared | rule.from_product | rule.from_result,
                    0
                );
                assert_eq!(rule.with_result(0xff), rule);
                if first && group < 2 && rm == 0xc0 {
                    assert_eq!(rule.from_prior, OF);
                    assert!(rule.overflow.is_none());
                    for prior in [0, CF, OF, OF | CF] {
                        let known = flags_with(
                            &i,
                            profile,
                            FlagInputs {
                                prior: Some(prior),
                                ..Default::default()
                            },
                        )
                        .observation
                        .unwrap();
                        assert_eq!(
                            (known.from_prior, known.set, known.cleared),
                            (0, prior & OF, !prior & OF)
                        );
                    }
                    continue;
                }
                let xor = rule.overflow.unwrap();
                assert_eq!(xor.operand_mask.count_ones() + u32::from(xor.carry), 2);
                assert!(!xor.invert);
                assert_eq!(rule.from_prior, 0);
                for carry in [false, true] {
                    let with_prior = flags_with(
                        &i,
                        profile,
                        FlagInputs {
                            prior: Some(u32::from(carry) | OF),
                            ..Default::default()
                        },
                    )
                    .observation
                    .unwrap();
                    assert_eq!(with_prior, rule.with_carry(carry));
                    // Upper immediate bits were already tested above. Check
                    // each low-byte value for every distinct masked count.
                    if n >= 32 {
                        continue;
                    }
                    for x in 0..=u8::MAX {
                        let (mut value, mut cf) = (x, carry);
                        for _ in 0..if first { 1 } else { count } {
                            (value, cf) = step(value, cf, group);
                        }
                        let high = value & 0x80 != 0;
                        let other = if group % 2 == 0 {
                            cf
                        } else {
                            value & 0x40 != 0
                        };
                        let expect = if high ^ other { OF } else { 0 };
                        let resolved = with_prior.with_operand(u64::from(x) | 0xff00);
                        assert_eq!(resolved, rule.with_operand(u64::from(x)).with_carry(carry));
                        assert_eq!((resolved.set, resolved.cleared), (expect, OF ^ expect));
                        assert!(resolved.overflow.is_none());
                    }
                }
            }
        }
    }
}

#[test]
fn register_forms_and_exclusions() {
    for raw in [
        &[0xc0, 0xdc, 2][..],
        &[0x40, 0xc0, 0xdc, 2],
        &[0x41, 0xc0, 0xdf, 2],
    ] {
        let i = read(raw);
        let r = flags_for(&i, Intel13900E, None).observation.unwrap();
        assert_eq!(
            r.overflow,
            Some(OverflowXor {
                operand_mask: 1,
                carry: true,
                invert: false
            })
        );
        assert_eq!(
            r.with_operand(1).overflow,
            Some(OverflowXor {
                operand_mask: 0,
                carry: true,
                invert: true
            })
        );
        let p = flags_for(&i, Intel13900P, None).observation.unwrap();
        assert_eq!(
            p.overflow,
            Some(OverflowXor {
                operand_mask: 128,
                carry: true,
                invert: false
            })
        );
        for model in [Architectural, Intel9600KFHypervisor] {
            assert!(flags_for(&i, model, None).observation.is_none());
        }
    }
    for raw in [
        &[0x40, 0xc0, 0xd0, 2][..],
        &[0xf3, 0xc0, 0xd0, 2],
        &[0x66, 0xc0, 0xd0, 2],
        &[0xf0, 0xc0, 0xd0, 2],
        &[0x40, 0xc0, 0x10, 2], // redundant REX
        &[0xc0, 0x14, 0x20, 2], // SIB
        &[0xc0, 0x50, 0, 2],    // explicit disp8
        &[0x67, 0xc0, 0x10, 2], // address override
        &[0x64, 0xc0, 0x10, 2], // FS
        &[0xf0, 0xc0, 0x10, 2], // LOCK
        &[0x66, 0xc1, 0xd0, 2],
        &[0x40, 0xc1, 0xd0, 2],
        &[0x4c, 0xc1, 0xd0, 2],
        &[0x49, 0xc1, 0x50, 0, 2],
        &[0x66, 0xc1, 0x10, 2],
        &[0x48, 0xc1, 0x15, 0, 0, 0, 0, 2], // RIP-relative
        &[0x49, 0xd3, 0x50, 0],
        &[0x67, 0x49, 0xd3, 0x10],
        &[0x64, 0xd3, 0x10],
        &[0x66, 0xd3, 0x10],
        &[0x40, 0xd3, 0x10],
        &[0xf0, 0xd3, 0x10],
        &[0x66, 0xd3, 0xd0],
        &[0x40, 0xd2, 0xd0],
        &[0xd2, 0x14, 0x20],
    ] {
        for model in MODELS {
            assert!(
                flags_for(&read(raw), model, Some(2)).observation.is_none(),
                "{raw:02x?}"
            );
        }
    }
}

#[cfg(feature = "encode")]
#[test]
fn reconstructed_prefixes_have_the_same_guards() {
    for raw in [
        &[0x67, 0xc0, 0xd8, 2][..],
        &[0x64, 0xc0, 0xd8, 2],
        &[0x67, 0xc1, 0xd8, 2],
        &[0x64, 0x49, 0xc1, 0xd8, 2],
        &[0x67, 0xc0, 0x18, 2],
        &[0x64, 0x49, 0xc1, 0x18, 2],
    ] {
        let i = read(raw);
        let built = from_code(DEFAULT, i.code, i.modifiers, i.operands()).unwrap();
        assert_ne!(built.modifiers, 0);
        for model in MODELS {
            for item in [&i, &built] {
                assert!(flags_for(item, model, None).observation.is_none());
            }
        }
    }
}

#[test]
fn wide_rotates_step_by_step() {
    wide_overflow(0xc7); // r15d/r15
    wide_overflow(7); // [r15]
}

fn wide_overflow(rm: u8) {
    for width in [32, 64] {
        let sign = 1u64 << (width - 1);
        let mask = sign | (sign - 1);
        for group in 0..4 {
            for n in 0..=u8::MAX {
                let raw = [
                    if width == 64 { 0x49 } else { 0x41 },
                    0xc1,
                    rm | (group << 3),
                    n,
                ];
                let i = read(&raw);
                #[cfg(feature = "encode")]
                let built = from_code(DEFAULT, i.code, i.modifiers, i.operands()).unwrap();
                let count = n & (width - 1);
                for model in MODELS {
                    let found = flags_for(&i, model, None);
                    assert_eq!(found.architectural, flags(&i, None));
                    #[cfg(feature = "encode")]
                    assert_eq!(
                        found.observation,
                        flags_for(&built, model, None).observation
                    );
                    if count < 2 {
                        assert!(found.observation.is_none());
                        continue;
                    }
                    let rule = found.observation.unwrap();
                    assert_eq!(rule.width, width);
                    assert_eq!(found.architectural.effects.undefined, OF);
                    let first = matches!(model, Intel13900P | XeonSilver4110);
                    if first && group < 2 && rm == 0xc7 {
                        assert_eq!(rule.from_prior, OF);
                        assert_eq!(rule.overflow, None);
                        continue;
                    }
                    let xor = rule.overflow.unwrap();
                    assert_eq!(xor.operand_mask & !mask, 0);
                    assert_eq!(xor.operand_mask.count_ones() + u32::from(xor.carry), 2);
                    if n >= width {
                        continue;
                    }
                    for bit in 0..=width {
                        let src = 1u64.checked_shl(u32::from(bit)).unwrap_or_default();
                        let incoming = bit == width;
                        let mut x = src & mask;
                        let mut cf = incoming;
                        for _ in 0..if first { 1 } else { count } {
                            if group & 1 == 0 {
                                let out = x & sign != 0;
                                x = (x << 1) & mask | u64::from(if group == 0 { out } else { cf });
                                cf = out;
                            } else {
                                let out = x & 1 != 0;
                                let top = if group == 1 { out } else { cf };
                                x = x >> 1 | if top { sign } else { 0 };
                                cf = out;
                            }
                        }
                        let high = x & sign != 0;
                        let other = if group & 1 == 0 {
                            cf
                        } else {
                            x & (sign >> 1) != 0
                        };
                        let resolved = rule.with_operand(src | !mask).with_carry(incoming);
                        assert_eq!(resolved.overflow, None);
                        assert_eq!(
                            (resolved.set, resolved.cleared),
                            if high ^ other { (OF, 0) } else { (0, OF) }
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn cl_counts_aliases_and_first_step_models() {
    for profile in MODELS {
        let first = matches!(profile, Intel13900P | XeonSilver4110);
        for group in 0..4 {
            for rm in [0, 1, 4, 5] {
                let wire = [0xd2, 0xc0 | (group << 3) | rm];
                let i = read(&wire);
                assert!(flags_for(&i, profile, None).observation.is_none());
                for cl in 0..=u8::MAX {
                    let info = flags_for(&i, profile, Some(cl));
                    let count = cl & 31;
                    let hole = profile == Intel13900E && group == 3 && rm < 4;
                    if count < 2 || group >= 2 && count % 9 == 0 || hole {
                        assert!(info.observation.is_none());
                        continue;
                    }
                    assert_eq!(info.architectural.effects.undefined, OF);
                    let rule = info.observation.unwrap();
                    assert_eq!(rule.from_prior, 0);
                    if rm == 1 {
                        assert!(rule.overflow.is_none_or(|x| x.operand_mask == 0));
                    }
                    for carry in [false, true] {
                        for operand in [0, 1, 0x7f, 0x80, 0x9d, 0xff] {
                            let mut value = if rm == 1 { cl } else { operand };
                            let mut cf = carry;
                            for _ in 0..if first { 1 } else { count } {
                                (value, cf) = step(value, cf, group);
                            }
                            let sign = value & 128 != 0;
                            let bit = if group % 2 == 0 { cf } else { value & 64 != 0 };
                            let expected = if sign ^ bit { OF } else { 0 };
                            let r = rule.with_carry(carry).with_operand(operand.into());
                            assert_eq!((r.set, r.cleared), (expected, OF ^ expected));
                            assert!(r.overflow.is_none());
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn memory_count_and_address_are_independent() {
    // The independently checked immediate memory cases above have the
    // same input-bit rules wherever CL evidence exists. In particular,
    // a base of RCX does not supply any bits of the original memory value.
    for width in [8, 32, 64] {
        for base in [0, 1, 2, 3, 6, 7, 8, 9, 10, 11, 14, 15] {
            let rex = 0x40 | (u8::from(width == 64) << 3) | (base >> 3);
            let start = usize::from(rex == 0x40);
            for group in 0..4 {
                let modrm = (group << 3) | (base & 7);
                let op = u8::from(width != 8);
                let raw = [rex, 0xd2 + op, modrm];
                let i = read(&raw[start..]);
                for profile in MODELS {
                    assert!(flags_for(&i, profile, None).observation.is_none());
                }
                for cl in 0..=u8::MAX {
                    let bytes = [rex, 0xc0 + op, modrm, cl];
                    let immediate = read(&bytes[start..]);
                    for profile in MODELS {
                        let found = flags_for(&i, profile, Some(cl));
                        assert_eq!(found.architectural, flags(&i, Some(cl)));
                        let expected =
                            if profile == Ryzen7700X && width == 32 && group == 3 && base >= 8 {
                                None
                            } else {
                                flags_for(&immediate, profile, None).observation
                            };
                        assert_eq!(found.observation, expected, "{profile:?} {raw:02x?} {cl}");
                    }
                }
            }
        }
    }
}

#[test]
fn variable_rotate_gaps_follow_the_physical_register() {
    for rm in 0..16 {
        for group in 0..4 {
            let raw = [0x48 | (rm >> 3), 0xd3, 0xc0 | (group << 3) | (rm & 7)];
            let i = read(&raw);
            let f = flags_for(&i, Ryzen7700X, Some(2));
            assert_eq!(f.observation.is_some(), (rm == 1) == (group == 3));
            assert!(flags_for(&i, Ryzen3900X, Some(2)).observation.is_some());
        }
    }
    let i = read(&[0x48, 0xd3, 0xc9]); // ror rcx, cl
    let partial = flags_for(&i, Intel13900P, Some(3)).observation.unwrap();
    assert_eq!(
        partial.overflow,
        Some(OverflowXor {
            operand_mask: 1 << 63,
            carry: false,
            invert: true
        })
    );
    let r = flags_for(&i, Intel13900E, Some(3)).observation.unwrap();
    assert!(r.overflow.is_none());
    assert_eq!(r.set, OF);
}
