//! Fixed checks plus an optional comparison against the archived model rows.
//! None of these tests execute the decoded instructions.
use varcha_core::{Instruction, Operand, State};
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

fn check(raw: &[u8], cpu: CpuProfile, set: u32, clear: u32, keep: u32) {
    let derived = if matches!(cpu, Ryzen3900X | Ryzen7700X)
        && matches!(raw, [0xc4, _, _, 0xf2 | 0xf3 | 0xf5 | 0xf7, _])
    {
        PF
    } else {
        0
    };
    check_rule(raw, cpu, set, clear, keep, derived);
}

fn check_rule(raw: &[u8], cpu: CpuProfile, set: u32, clear: u32, keep: u32, derived: u32) {
    let i = read(raw);
    let r = flags_for(&i, cpu, None);
    assert_eq!(r.architectural, flags(&i, None));
    let observation = r
        .observation
        .unwrap_or_else(|| panic!("missing {cpu:?} {raw:02x?}, {i:?}"));
    assert_eq!(observation.source, "backends/x86/FLAGS.md");
    assert_eq!(observation.guard, Guard::Always);
    assert_eq!(
        (
            observation.set,
            observation.cleared,
            observation.from_prior,
            observation.from_product,
            observation.from_result,
        ),
        (set, clear, keep, 0, derived),
        "{cpu:?} {raw:02x?}"
    );
    assert_eq!(
        (set | clear | keep | derived) & !r.architectural.effects.undefined,
        0
    );
}

#[test]
fn unavailable_or_invalid_is_never_an_observation() {
    for raw in [
        &[0xf6, 0xe2][..],
        &[0x0f, 0xa3, 0xc0],
        &[0x31, 0xc0],
        &[0x48, 0xd3, 0xe2],
    ] {
        let mut i = read(raw);
        assert!(flags_for(&i, Ryzen3900X, None).observation.is_some());
        i.available = false;
        for cpu in MODELS.into_iter().chain([Intel9600KFHypervisor]) {
            assert!(
                flags_with(&i, cpu, FlagInputs::default())
                    .observation
                    .is_none()
            );
        }
    }
    for raw in [
        &[0xf0, 0x0f, 0xab, 0xc1][..],
        &[0xf0, 0xf7, 0xf3],
        &[0xf0, 0x31, 0xc0],
    ] {
        let i = read(raw);
        assert!(!i.available);
        assert_ne!(i.modifiers & INVALID_LOCK, 0);
        for cpu in MODELS {
            assert!(flags_for(&i, cpu, None).observation.is_none());
        }
    }
}

#[test]
fn independent_divisors_and_model_boundaries() {
    for cpu in MODELS {
        let amd = matches!(cpu, Ryzen3900X | Ryzen7700X);
        let (set, clear, keep) = if amd {
            (AF, PF | SF | ZF, CF | OF)
        } else {
            (0, 0, STATUS)
        };
        for raw in [
            &[0xf6, 0xf1][..],
            &[0xf6, 0xfa],
            &[0xf6, 0xf5],       // CH
            &[0xf6, 0xff],       // BH
            &[0x40, 0xf6, 0xf4], // SPL
            &[0x41, 0xf6, 0xf8], // R8B
            &[0xf7, 0xf3],
            &[0x41, 0xf7, 0xfa],
            &[0x49, 0xf7, 0xff],
            &[0xf6, 0x33],       // DIV byte ptr [rbx]
            &[0x41, 0xf6, 0x3f], // IDIV byte ptr [r15]
            &[0xf7, 0x30],       // RAX supplies an address, not the divisor
            &[0xf7, 0x3a],
            &[0x48, 0xf7, 0x33], // separate clean row even on the 7700X
            &[0x49, 0xf7, 0x3e],
        ] {
            check(raw, cpu, set, clear, keep);
            let i = read(raw);
            for prior in (0..=STATUS).filter(|x| x & !STATUS == 0) {
                let r = flags_with(
                    &i,
                    cpu,
                    FlagInputs {
                        prior: Some(prior),
                        ..Default::default()
                    },
                );
                let o = r.observation.unwrap();
                assert_eq!(
                    (o.set, o.cleared, o.from_prior),
                    (set | (prior & keep), clear | (!prior & keep), 0)
                );
            }
        }
        let raw = &[0x48, 0xf7, 0xf3];
        if cpu == Ryzen7700X {
            assert!(flags_for(&read(raw), cpu, None).observation.is_none());
        } else {
            check(raw, cpu, set, clear, keep);
        }
    }
}

#[test]
fn register_immediate_shift_counts() {
    for cpu in MODELS {
        let ryzen = matches!(cpu, Ryzen3900X | Ryzen7700X);
        let (set, clear) = if ryzen { (AF, 0) } else { (0, AF) };
        let extra = ryzen || cpu == Intel13900E;
        for imm in 0..=u8::MAX {
            let byte_mask = match (extra, imm % 32) {
                (true, 9..) => OF | CF,
                (false, 9..) => CF,
                _ => 0,
            };
            let shr = if extra && imm % 32 > 1 { OF } else { 0 };
            let sar = if imm % 64 > 1 { OF } else { 0 };
            for (raw, masked, observed) in [
                (&[0xc0, 0xe4, imm][..], imm % 32, byte_mask), // SHL AH
                (&[0x41, 0xc0, 0xf0, imm], imm % 32, byte_mask), // SAL R8B
                (&[0x40, 0xc0, 0xec, imm], imm % 32, byte_mask | shr), // SHR SPL
                (&[0xc1, 0xe8, imm], imm % 32, shr),           // SHR EAX
                (&[0x49, 0xc1, 0xff, imm], imm % 64, sar),     // SAR R15
            ] {
                if masked == 0 {
                    let r = flags_for(&read(raw), cpu, Some(9));
                    assert_eq!(r.architectural.effects.undefined, 0);
                    assert!(r.observation.is_none());
                } else {
                    check(raw, cpu, set, clear | observed, 0);
                }
            }
        }
    }
}

#[test]
fn immediate_overflow_samples_first_or_final_shift_step() {
    // Repeated single-bit operations give the reference values. The
    // architecture does not specify OF for these multi-bit counts.
    for cpu in MODELS {
        let first = matches!(cpu, Intel13900P | XeonSilver4110);
        for count in 2u8..32 {
            for group in [4, 5, 6, 7] {
                for rm in [0x00, 0xc4] {
                    // [rax] and AH
                    let raw = [0xc0, rm | group << 3, count];
                    let i = read(&raw);
                    let f = flags_for(&i, cpu, None);
                    assert_ne!(f.architectural.effects.undefined & OF, 0);
                    let rule = f.observation.unwrap();
                    assert_eq!(rule.guard, Guard::Always);
                    for input in 0u8..=255 {
                        let mut x = input;
                        let mut overflow = false;
                        for _ in 0..if first { 1 } else { count } {
                            let old = x;
                            (x, overflow) = match group {
                                4 | 6 => (x << 1, (old ^ (old << 1)) & 0x80 != 0),
                                5 => (x >> 1, old & 0x80 != 0),
                                _ => (((x as i8) >> 1) as u8, false),
                            };
                        }
                        let resolved = rule.with_operand(u64::from(input) | !255);
                        assert_eq!(resolved.overflow, None);
                        assert_eq!(resolved.set & OF != 0, overflow);
                        assert_eq!(resolved.cleared & OF != 0, !overflow);
                    }
                }
            }
        }
        // No operand dependence is inferred from this data for a
        // redundant prefix, displacement, SIB or 16-bit operand.
        for raw in [
            &[0x40, 0xc1, 0xe0, 2][..],
            &[0xc1, 0x60, 0, 2],
            &[0xc1, 0x24, 0x20, 2],
            &[0x40, 0xd3, 0xe0],
            &[0xd3, 0x60, 0],
            &[0xd3, 0x24, 0x20],
            &[0x66, 0xc1, 0xe0, 2],
        ] {
            let rule = flags_for(&read(raw), cpu, Some(2)).observation;
            assert!(rule.is_none_or(|r| r.overflow.is_none() && (r.set | r.cleared) & OF == 0));
        }
    }
}

fn check_carry(o: Refinement, mask: u32) {
    assert_eq!(u32::from(o.carry_operand_mask), mask);
    if mask == 0 {
        return;
    }
    assert_eq!(o.width, 8);
    assert!(matches!(mask, 1 | 128));
    assert_eq!((o.set | o.cleared | o.from_prior) & CF, 0);
    for value in 0..=u8::MAX {
        let v = u64::from(value) | !255;
        let resolved = o.with_operand(v);
        assert_eq!(resolved.carry_operand_mask, 0);
        assert_eq!(resolved.set & CF != 0, u32::from(value) & mask != 0);
        assert_eq!(resolved.cleared & CF != 0, u32::from(value) & mask == 0);
        assert_eq!(resolved.with_operand(!v), resolved);
        assert_eq!(o.with_carry(true).with_operand(v), resolved);
    }
}

#[test]
fn outgoing_carry_is_separate_from_the_incoming_flag() {
    for model in MODELS {
        for (immediate, variable, mask) in [
            ([0xc0, 0xe4, 8], [0xd2, 0xe4], 1),     // SHL AH
            ([0xc0, 0xf5, 40], [0xd2, 0xf5], 1),    // SAL CH
            ([0xc0, 0x29, 136], [0xd2, 0x29], 128), // SHR byte [RCX]
        ] {
            for raw in [immediate.as_slice(), variable.as_slice()] {
                let i = read(raw);
                let f = flags_for(&i, model, Some(0x88));
                assert_ne!(f.architectural.effects.undefined & CF, 0);
                check_carry(f.observation.unwrap(), mask);
            }
        }
        let cl = read(&[0xd2, 0xe9]);
        let o = flags_for(&cl, model, Some(0x88)).observation.unwrap();
        assert_eq!(o.carry_operand_mask, 0);
        assert_eq!(o.with_operand(0).set & CF, CF);
        // An immediate count doesn't supply the data in CL.
        let i = read(&[0xc0, 0xe9, 8]);
        check_carry(flags_for(&i, model, Some(0x88)).observation.unwrap(), 128);

        for raw in [[0xd2, 0xf9], [0xd2, 0xd8], [0xd2, 0xe9]] {
            let i = read(&raw);
            for cl in [None, Some(7), Some(9)] {
                if let Some(o) = flags_for(&i, model, cl).observation {
                    assert_eq!(o.carry_operand_mask, 0);
                }
            }
        }
    }
}

#[test]
fn shift_by_cl_uses_the_full_byte_only_when_the_destination_overlaps() {
    // When the masked count is eight, CL still supplies the outgoing
    // bit. The same byte count cannot provide CH or the data at [RCX].
    for cpu in MODELS {
        let first = matches!(cpu, Intel13900P | XeonSilver4110);
        let shr = read(&[0xd2, 0xe9]);
        for cl in 0u8..=255 {
            let count = cl & 31;
            let f = flags_for(&shr, cpu, Some(cl));
            assert_eq!(f.architectural, flags(&shr, Some(cl)));
            if count == 0 {
                assert!(f.observation.is_none());
                continue;
            }
            let o = f.observation.unwrap();
            assert!(o.overflow.is_none());
            assert_eq!(
                (o.set | o.cleared) & (CF | OF),
                f.architectural.effects.undefined & (CF | OF)
            );
            assert_eq!(o.set & CF != 0, count == 8 && cl >= 128);
            assert_eq!(o.set & OF != 0, first && count > 1 && cl >= 128);
        }
        for raw in [[0xd2, 0xed], [0xd2, 0x29]] {
            let i = read(&raw);
            let f = flags_for(&i, cpu, Some(0x88)).observation.unwrap();
            assert_eq!((f.set | f.cleared) & CF, 0);
            assert_eq!(f.overflow.map(|o| o.operand_mask), first.then_some(0x80));
            assert_eq!(f.with_operand(128).set & OF != 0, first);
            let f = flags_for(&i, cpu, Some(0x89)).observation.unwrap();
            assert_eq!(f.cleared & CF, CF);
        }
    }

    // The final-step SHL expression on ECX uses bits 8 and 7 when
    // CL=0x98. Only the former remains symbolic. A supplied operand
    // cannot overwrite bits from the known count byte.
    let i = read(&[0xd3, 0xe1]);
    let o = flags_for(&i, Intel13900E, Some(0x98)).observation.unwrap();
    assert_eq!(
        o.overflow,
        Some(OverflowXor {
            operand_mask: 256,
            carry: false,
            invert: true
        })
    );
    assert_eq!(o.with_operand(0).set & OF, OF);
    assert_eq!(o.with_operand(256).cleared & OF, OF);
    for cl in [2, 0x22] {
        let o = flags_for(&read(&[0xd2, 0xe1]), Ryzen3900X, Some(cl))
            .observation
            .unwrap();
        assert_eq!(o.set & OF != 0, cl == 0x22);
        assert!(o.overflow.is_none());
    }
}

#[test]
fn shift_edits_cannot_confuse_immediate_and_cl_evidence() {
    let mut by_cl = read(&[0xd3, 0xe0]);
    let mut immediate = read(&[0xc1, 0xe0, 2]);
    std::mem::swap(&mut by_cl.operands[1], &mut immediate.operands[1]);
    for i in [by_cl, immediate] {
        assert!(flags_for(&i, Intel13900P, Some(2)).observation.is_none());
    }
}

#[test]
fn shift_alias_and_missing_synthesis_rows() {
    for model in MODELS {
        let expected = if matches!(model, Ryzen3900X | Ryzen7700X) {
            (AF, 0)
        } else {
            (0, AF)
        };
        for raw in [&[0xd0, 0xf0][..], &[0xd1, 0xf1], &[0x49, 0xd1, 0xf7]] {
            check(raw, model, expected.0, expected.1, 0);
        }
        // AH has a distinct synthesis row from AL.
        for (raw, mask) in [
            (&[0xd2, 0xf4][..], 31),
            (&[0x40, 0xd2, 0xf4], 31),
            (&[0x49, 0xd3, 0xf7], 63),
        ] {
            let i = read(raw);
            let o = flags_for(&i, model, None).observation.unwrap();
            assert_eq!(o.guard, Guard::NonzeroCl { mask });
            assert_eq!(o.source, "backends/x86/FLAGS.md");
            for cl in 0..=255 {
                let f = flags_for(&i, model, Some(cl));
                assert_eq!(f.architectural, flags(&i, Some(cl)));
                if cl & mask == 0 {
                    assert!(f.observation.is_none());
                } else {
                    let o = f.observation.unwrap();
                    assert_eq!((o.set & AF, o.cleared & AF), expected);
                    assert_eq!(o.guard, Guard::Always);
                    assert_eq!(
                        (o.set | o.cleared) & CF != 0,
                        width(&i) == 8 && (cl & mask) > 8
                    );
                    assert_eq!(o.overflow.is_some() || o.cleared & OF != 0, (cl & mask) > 1);
                }
            }
        }
    }

    for (model, raw) in [
        (XeonSilver4110, &[0xd2, 0xe0][..]),
        (XeonSilver4110, &[0xd2, 0xf3]),
        (XeonSilver4110, &[0x41, 0xd3, 0xe7]),
        (XeonSilver4110, &[0xd3, 0xe8]),
        (XeonSilver4110, &[0x48, 0xd3, 0xe1]),
        (XeonSilver4110, &[0x49, 0xd3, 0xea]),
        (Ryzen7700X, &[0xd3, 0xe9]),
        (Ryzen7700X, &[0x41, 0xd3, 0xf8]),
        (Ryzen7700X, &[0x48, 0xd3, 0xf1]),
        (Ryzen7700X, &[0x49, 0xd3, 0xff]),
        (Ryzen7700X, &[0x4d, 0x0b, 0xc1]),
    ] {
        let i = read(raw);
        for cl in [None, Some(1), Some(255)] {
            let f = flags_for(&i, model, cl);
            assert_ne!(f.architectural.effects.undefined & AF, 0);
            assert!(f.observation.is_none(), "{model:?} {raw:02x?}");
            assert!(flags_for(&i, Intel13900P, cl).observation.is_some());
        }
    }
    // Same register OR in the other direction has a complete row.
    check(&[0x4d, 0x09, 0xc8], Ryzen7700X, 0, AF, 0);
    check(&[0x45, 0x0b, 0xc1], Ryzen7700X, 0, AF, 0);
}

#[test]
fn direct_shift_evidence_and_unavailable_computations() {
    for model in MODELS {
        let set = if matches!(model, Ryzen3900X | Ryzen7700X) {
            AF
        } else {
            0
        };
        let clear = AF ^ set;
        let extra = if matches!(model, Intel13900P | XeonSilver4110) {
            CF
        } else {
            CF | OF
        };
        check(&[0x49, 0xd1, 0x30], model, set, clear, 0);
        check(&[0xc0, 0x30, 9], model, set, clear | extra, 0);
        check(&[0x41, 0xc1, 0x38, 2], model, set, clear | OF, 0);
        for (raw, unknown) in [
            (
                &[0x48, 0xd3, 0x20][..],
                matches!(model, Ryzen7700X | XeonSilver4110),
            ),
            (&[0xd2, 0x38][..], model == Ryzen7700X),
            (
                &[0x41, 0xd2, 0x28],
                matches!(model, Ryzen7700X | XeonSilver4110),
            ),
            (&[0x41, 0xd3, 0x38], false),
            (&[0xd3, 0x38], model == XeonSilver4110),
            (&[0x49, 0xd3, 0x28], false),
        ] {
            let i = read(raw);
            let f = flags_for(&i, model, None);
            assert_eq!(f.observation.is_none(), unknown);
            if let Some(obs) = f.observation {
                let mask = if width(&i) == 64 { 63 } else { 31 };
                assert_eq!(obs.guard, Guard::NonzeroCl { mask });
                assert_eq!(obs.source, "backends/x86/FLAGS.md");
                assert_eq!((obs.set, obs.cleared), (set, clear));
            }
            assert!(flags_for(&i, model, Some(0)).observation.is_none());
            assert_eq!(flags_for(&i, model, Some(2)).observation.is_none(), unknown);
        }
    }
}

#[test]
fn immediate_evidence_stays_on_the_measured_forms() {
    for raw in [
        &[0xc0, 0x68, 1, 9][..], // SHR byte [RAX+1], 9
        &[0x40, 0xc0, 0xe8, 9],  // redundant REX
        &[0x67, 0xc1, 0xe8, 9],  // address override
        &[0x67, 0xd2, 0xe8],     // SHR AL, CL with address override
    ] {
        let r = flags_for(&read(raw), Ryzen3900X, Some(9))
            .observation
            .unwrap();
        assert_eq!((r.set, r.cleared), (AF, 0));
        assert_ne!(r.source, "backends/x86/FLAGS.md");
    }
    for raw in [
        &[0xc0, 0x70, 1, 9][..], // /6 alias with disp8
        &[0x40, 0xd2, 0xf0],     // /6 alias with redundant REX
        &[0x66, 0xc1, 0xe8, 9],  // 16-bit operand
    ] {
        assert!(
            flags_for(&read(raw), Ryzen3900X, Some(9))
                .observation
                .is_none()
        );
    }
    let mut i = read(&[0xc0, 0xe8, 9]);
    for cpu in [Architectural, Intel9600KFHypervisor] {
        assert!(flags_for(&i, cpu, None).observation.is_none());
    }
    i.operands[1] = Operand::Imm(8);
    let r = flags_for(&i, Intel13900E, None);
    assert_ne!(r.architectural.effects.undefined & CF, 0);
    assert_eq!(r.observation.unwrap().cleared, AF | OF);
    i.operands[1] = Operand::Imm(265);
    assert!(flags_for(&i, Intel13900E, None).observation.is_none());
}

#[test]
fn bit_operands_and_signed_immediates() {
    for cpu in MODELS {
        for raw in [
            &[0x0f, 0xa3, 0xc8][..],
            &[0x4d, 0x0f, 0xbb, 0xce],
            &[0x48, 0x0f, 0xba, 0xe3, 0xff],
            &[0x41, 0x0f, 0xba, 0xeb, 0x80],
            &[0x0f, 0xa3, 0x08],
            &[0x0f, 0xba, 0x20, 0xff],
            &[0x4d, 0x0f, 0xb3, 0x12],
            &[0x49, 0x0f, 0xba, 0x3e, 0x81],
        ] {
            check(raw, cpu, 0, 0, OF | SF | AF | PF);
        }
        for raw in [
            &[0x0f, 0xbc, 0xc3][..],
            &[0x49, 0x0f, 0xbd, 0xc7],
            &[0x0f, 0xbc, 0x03],
            &[0x4d, 0x0f, 0xbd, 0x3f],
        ] {
            if cpu == Ryzen3900X {
                check(raw, cpu, 0, 0, STATUS & !ZF);
            } else {
                assert!(flags_for(&read(raw), cpu, None).observation.is_none());
            }
        }
        for raw in [
            &[0x24, 0x80][..],
            &[0x41, 0x80, 0xcb, 0xff],
            &[0x40, 0xf6, 0xc5, 0],
            &[0x83, 0xf0, 0x80],
            &[0x48, 0x83, 0xe0, 0x7f],
            &[0x80, 0xcc, 1], // OR AH, 1
            &[0xf6, 0xc7, 0xff],
            &[0x83, 0x30, 1],
            &[0x49, 0x83, 0x26, 0x80],
            &[0xf6, 0x07, 0xff],
            &[0x84, 0x23],       // TEST [rbx], AH
            &[0x40, 0x84, 0x23], // TEST [rbx], SPL
            &[0x41, 0x22, 0x2b],
            &[0x31, 0x00],
            &[0x44, 0x31, 0x07],
            &[0x4d, 0x0b, 0x3e],
        ] {
            check(raw, cpu, 0, AF, 0);
        }
    }
}

#[test]
fn direct_memory_counts_and_model_holes() {
    for cpu in MODELS {
        let ryzen = matches!(cpu, Ryzen3900X | Ryzen7700X);
        let gap = matches!(cpu, Ryzen3900X | XeonSilver4110);
        for opcode in [0xa4, 0xac] {
            for imm in 0..=255 {
                let raw = [0x4d, 0x0f, opcode, 0x16, imm];
                let count = imm & 63;
                let r = flags_for(&read(&raw), cpu, None);
                if count == 0 || gap && opcode == 0xac && count > 48 {
                    assert!(r.observation.is_none());
                } else {
                    check(
                        &raw,
                        cpu,
                        if ryzen { AF } else { 0 },
                        if ryzen { 0 } else { AF },
                        0,
                    );
                }
            }
        }
        let raw = [0x48, 0x09, 0x0b];
        if cpu == Ryzen7700X {
            assert!(flags_for(&read(&raw), cpu, None).observation.is_none());
        } else {
            check(&raw, cpu, 0, AF, 0);
        }
        for ok in [&[0x48, 0x0b, 0x0b][..], &[0x09, 0x0b], &[0x48, 0x21, 0x0b]] {
            check(ok, cpu, 0, AF, 0);
        }
    }
}

#[test]
fn direct_memory_edits_and_profiles() {
    use varcha_core::{Memory, Profile, Target};
    let raw = [0x0f, 0xba, 0x20, 1];
    let mut i = read(&raw);
    for cpu in [Architectural, Intel9600KFHypervisor] {
        assert!(flags_for(&i, cpu, None).observation.is_none());
    }
    for mode in [16, 32] {
        let other = decode(
            Profile::new(Target::X86, mode),
            &raw,
            0,
            State::default(),
            true,
        )
        .unwrap()
        .0;
        assert!(flags_for(&other, Ryzen3900X, None).observation.is_none());
    }
    let Operand::Mem(base) = i.operands[0] else {
        panic!()
    };
    for m in [
        Memory {
            displacement: 1,
            ..base
        },
        Memory { width: 64, ..base },
        Memory { scale: 2, ..base },
        Memory {
            index: Register::RCX.id(),
            ..base
        },
        Memory {
            target: Some(0),
            ..base
        },
        Memory {
            base: Register::gpr(0, 32).unwrap().id(),
            ..base
        },
        Memory {
            base: Register::gpr(16, 64).unwrap().id(),
            ..base
        },
        Memory {
            base: Register::RSP.id(),
            ..base
        },
    ] {
        i.operands[0] = Operand::Mem(m);
        assert!(flags_for(&i, Ryzen3900X, None).observation.is_none());
    }
    #[cfg(feature = "encode")]
    {
        let args = [Operand::Mem(Register::RCX.memory(0, 32)), Operand::Imm(31)];
        let made = from_code(DEFAULT, i.code, 0, &args).unwrap();
        let r = flags_for(&made, Ryzen3900X, None).observation.unwrap();
        assert_eq!(r.from_prior, OF | PF | SF | AF);
        let other = from_code(
            DEFAULT,
            i.code,
            0,
            &[Operand::Mem(Register::RSP.memory(0, 32)), args[1]],
        )
        .unwrap();
        assert!(flags_for(&other, Ryzen3900X, None).observation.is_none());
    }
}

#[test]
fn unmeasured_operands_do_not_inherit_results() {
    for raw in [
        &[0x66, 0x0f, 0xa3, 0xc1][..],
        &[0x0f, 0xa3, 0x0c, 0x24],
        &[0x0f, 0xba, 0x60, 0, 0xff],    // explicit zero displacement
        &[0x0f, 0xba, 0x24, 0x20, 0xff], // redundant SIB
        &[0xf0, 0x0f, 0xab, 0x08],       // legal LOCK, outside these measurements
        &[0x40, 0x0f, 0xa3, 0x08],       // redundant REX
        &[0x66, 0xf7, 0xf3],
        &[0xf7, 0xf0],
        &[0x48, 0xf7, 0xfa],
        &[0xf6, 0xf4],
        &[0xf6, 0xf8],
        &[0x40, 0xf6, 0xf3],
        &[0x67, 0xf6, 0x33],
        &[0x64, 0xf6, 0x33],
        &[0xf6, 0x35, 0, 0, 0, 0], // RIP-relative
        &[0x40, 0x0c, 1],
        &[0x40, 0x80, 0xc8, 1],
        &[0x81, 0xc8, 0, 0, 0, 0],
        &[0x83, 0x70, 1, 1],
        &[0x0f, 0xa5, 0x08], // CL, not immediate
        &[0x66, 0x83, 0xe3, 0xff],
        &[0x0f, 0xbc, 0x43, 0],
    ] {
        for cpu in MODELS {
            assert!(
                flags_for(&read(raw), cpu, None).observation.is_none(),
                "{cpu:?} {raw:02x?}"
            );
        }
    }
    let alias = decode(
        DEFAULT.with_options(DEFAULT.options & !BMI1),
        &[0xf3, 0x0f, 0xbc, 0xc1],
        0,
        State::default(),
        true,
    )
    .unwrap()
    .0;
    assert_eq!(alias.mnemonic, "bsf");
    assert!(flags_for(&alias, Ryzen3900X, None).observation.is_none());
    let mut i = read(&[0x0f, 0xba, 0xe3, 16]);
    assert!(
        flags_for(&i, Intel9600KFHypervisor, None)
            .observation
            .is_none()
    );
    i.operands[1] = Operand::Imm(256);
    assert!(flags_for(&i, Ryzen3900X, None).observation.is_none());
    i.operands[1] = Operand::Imm(0);
    i.operands[0] = Register::gpr(16, 32).unwrap().operand();
    assert!(flags_for(&i, Ryzen3900X, None).observation.is_none());
}

// The archive sends one result per encoding after proving the computation
// over every masked count. Exercise every CL byte and the unknown guard.
fn check_double_cl(raw: &[u8], cpu: CpuProfile, yes: u32, no: u32) -> (usize, usize, usize) {
    let i = read(raw);
    let mask = width(&i) as u8 - 1;
    let known = yes | no == AF;
    let unknown = flags_for(&i, cpu, None);
    assert_eq!(unknown.architectural, flags(&i, None));
    assert_ne!(unknown.architectural.may_preserve & AF, 0);
    assert_eq!(unknown.observation.is_some(), known, "{cpu:?} {raw:02x?}");
    if let Some(o) = unknown.observation {
        assert_eq!(o.guard, Guard::NonzeroCl { mask });
        assert_eq!((o.set, o.cleared), (yes, no));
        assert_eq!(o.from_prior | o.from_product | o.from_result, 0);
        assert!(o.overflow.is_none());
        assert_eq!(o.source, "backends/x86/FLAGS.md");
    }
    let (mut verified, mut gaps, mut unchanged) = (0, 0, 0);
    for cl in 0..=u8::MAX {
        let f = flags_for(&i, cpu, Some(cl));
        assert_eq!(f.architectural, flags(&i, Some(cl)));
        let count = cl & mask;
        let undefined = f.architectural.effects.undefined;
        if count == 0 {
            assert_eq!(undefined | f.architectural.definitely_overwritten, 0);
            assert!(f.observation.is_none());
            unchanged += 1;
        } else {
            assert_eq!(undefined, if count == 1 { AF } else { AF | OF });
            if known {
                let mut expected = unknown.observation.unwrap();
                expected.guard = Guard::Always;
                assert_eq!(f.observation, Some(expected), "{cpu:?} {raw:02x?} {cl}");
                verified += 1;
            } else {
                assert!(f.observation.is_none(), "{cpu:?} {raw:02x?} {cl}");
                gaps += 1;
            }
        }
    }
    (verified, gaps, unchanged)
}

#[test]
fn shrd_cl_aliases_and_synthesis_gaps() {
    // Each bit selects an entry of MODELS, AMD first and the Xeon last.
    for (raw, covered) in [
        (&[0x0f, 0xad, 0xc0][..], 0b01001),
        (&[0x0f, 0xad, 0xc1], 0b01101),
        (&[0x44, 0x0f, 0xad, 0xc1], 0b01001),
        (&[0x41, 0x0f, 0xad, 0xc8], 0b01101),
        (&[0x48, 0x0f, 0xad, 0xc8], 0b11111),
        (&[0x48, 0x0f, 0xad, 0xc9], 0b01111),
        (&[0x0f, 0xad, 0x08], 0b11111),
        (&[0x41, 0x0f, 0xad, 0x08], 0b01101),
        (&[0x49, 0x0f, 0xad, 0x08], 0b11111),
        (&[0x0f, 0xad, 0x00], 0b01010),
        (&[0x48, 0x0f, 0xa5, 0xc8], 0),
    ] {
        for (index, cpu) in MODELS.into_iter().enumerate() {
            let bit = if covered & (1 << index) != 0 { AF } else { 0 };
            let (yes, no) = if index < 2 { (bit, 0) } else { (0, bit) };
            check_double_cl(raw, cpu, yes, no);
        }
        for cpu in [Architectural, Intel9600KFHypervisor] {
            check_double_cl(raw, cpu, 0, 0);
        }
    }
    for raw in [
        &[0x66, 0x0f, 0xad, 0xc8][..], // 16-bit operand
        &[0x40, 0x0f, 0xad, 0xc8],     // redundant REX
        &[0x0f, 0xad, 0x0c, 0x20],     // redundant SIB
        &[0x0f, 0xad, 0x48, 0],        // explicit zero displacement
        &[0x67, 0x0f, 0xad, 0x08],
        &[0x64, 0x0f, 0xad, 0x08],
        &[0xf0, 0x0f, 0xad, 0x08],
    ] {
        for cpu in MODELS {
            assert!(flags_for(&read(raw), cpu, Some(3)).observation.is_none());
            assert_eq!(double_shift_overflow_cl(&read(raw), cpu, 0, 3, 3), None);
        }
    }
    // A former disp8 can have the same value as the new register ModRM.
    let mut edited = read(&[0x0f, 0xad, 0x40, 0xc0]);
    edited.operands[0] = Register::gpr(0, 32).unwrap().operand();
    assert!(flags_for(&edited, Intel13900P, None).observation.is_none());
    let mut i = read(&[0x48, 0x0f, 0xad, 0xc8]);
    i.operands[0] = Register::gpr(1, 64).unwrap().operand();
    assert!(flags_for(&i, Intel13900P, None).observation.is_none());
    i.bytes = &[];
    assert!(flags_for(&i, Intel13900P, None).observation.is_some());
    assert!(flags_for(&i, XeonSilver4110, None).observation.is_none());
    i.operands[2] = Register::AL.operand();
    assert!(flags_for(&i, Intel13900P, None).observation.is_none());
}

// The archive's full symbolic OF expression was checked against both
// serial sign-change rules. Exercise every raw CL with consistent aliases.
fn check_double_cl_of(raw: &[u8], cpu: CpuProfile, rule: u32) -> [usize; 3] {
    assert!(rule <= 2);
    let i = read(raw);
    let w = width(&i);
    let top = 1u64 << (w - 1);
    let cx = Register::gpr(1, w).unwrap().operand();
    let mut counts = [0; 3];
    for cl in 0..=u8::MAX {
        let n = cl & (w as u8 - 1);
        let mut d = 0x9835_72c1_13e9_ad00u64.rotate_left(cl.into());
        let mut s = 0x2daa_6b9f_5f82_b8c2u64.rotate_right(cl.into());
        if i.operands[0] == cx {
            d = (d & !255) | u64::from(cl);
        }
        if i.operands[1] == cx {
            s = (s & !255) | u64::from(cl);
        }
        if i.operands[0] == i.operands[1] {
            s = d;
        }
        let got = double_shift_overflow_cl(&i, cpu, d, s, cl);
        let mut expected = None;
        if n >= 2 {
            counts[rule as usize] += 1;
            if rule != 0 {
                for _ in 0..if rule == 1 { 1 } else { n } {
                    let before = d & top;
                    d = ((d >> 1) & (top - 1)) | ((s & 1) * top);
                    s >>= 1;
                    expected = Some(d & top != before);
                }
            }
        }
        assert_eq!(got, expected, "{cpu:?} {raw:02x?} CL={cl}");
    }
    counts
}

#[test]
fn shrd_cl_overflow_checks_complete_rows_and_aliases() {
    // Measured subsets differ from AF for 32-bit pairs without ECX.
    for (raw, known) in [
        (&[0x0f, 0xad, 0xc0][..], 0b01000),
        (&[0x41, 0x0f, 0xad, 0xc0], 0),
        (&[0x44, 0x0f, 0xad, 0xc1], 0b01001),
        (&[0x41, 0x0f, 0xad, 0xc8], 0b01101),
        (&[0x48, 0x0f, 0xad, 0xc8], 0b11111),
        (&[0x48, 0x0f, 0xad, 0xc9], 0b01111),
        (&[0x48, 0x0f, 0xad, 0x09], 0b11111),
        (&[0x49, 0x0f, 0xad, 0x08], 0b11111),
        (&[0x0f, 0xad, 0x01], 0b01010),
        (&[0x48, 0x0f, 0xa5, 0xc8], 0),
    ] {
        for (index, cpu) in MODELS.into_iter().enumerate() {
            let rule = if known & (1 << index) == 0 {
                0
            } else if index < 3 {
                2
            } else {
                1
            };
            check_double_cl_of(raw, cpu, rule);
        }
        for cpu in [Architectural, Intel9600KFHypervisor] {
            check_double_cl_of(raw, cpu, 0);
        }
    }
    let mut i = read(&[0x48, 0x0f, 0xad, 0xc8]);
    for cpu in MODELS {
        // The entire CL byte aliases RCX, even if the shift mask ignores bits.
        assert_eq!(double_shift_overflow_cl(&i, cpu, 0, 4, 68), None);
        assert_eq!(
            double_shift_overflow_cl(&i, cpu, 0, 68, 68),
            Some(matches!(cpu, Ryzen3900X | Ryzen7700X | Intel13900E))
        );
        assert_eq!(double_shift_overflow(&i, cpu, 0, 4), None);
    }
    i.operands[0] = Register::gpr(1, 64).unwrap().operand();
    assert_eq!(double_shift_overflow_cl(&i, Intel13900P, 4, 4, 4), None);
    i.bytes = &[];
    assert_eq!(
        double_shift_overflow_cl(&i, Intel13900P, 4, 4, 4),
        Some(false)
    );
    assert_eq!(double_shift_overflow_cl(&i, Intel13900P, 4, 260, 4), None);
    let dst = read(&[0x0f, 0xad, 0xc1]);
    assert_eq!(double_shift_overflow_cl(&dst, Intel13900P, 0, 0, 4), None);
    let imm = read(&[0x0f, 0xac, 0xc8, 4]);
    assert_eq!(double_shift_overflow_cl(&imm, Intel13900P, 0, 4, 4), None);
}

#[test]
fn double_shift_overflow_uses_the_original_inputs() {
    for profile in MODELS {
        let first = matches!(profile, Intel13900P | XeonSilver4110);
        for count in 0..=u8::MAX {
            for op in [0xa4, 0xac] {
                for qword in [false, true] {
                    let bytes = [0x48, 0x0f, op, 0xc8, count];
                    let raw = if qword { &bytes[..] } else { &bytes[1..] };
                    let i = read(raw);
                    let width = if qword { 64 } else { 32 };
                    let n = count % width;
                    let top = 1u64 << (width - 1);
                    let dst = 0x5e4d_3127_ba10_f4a0;
                    let src = 0xf523_c18f_4876_812b;
                    // Independent serial sign changes on the original pair.
                    let (mut d, mut s) = (dst, src);
                    let mut expected = None;
                    for k in 1..=n {
                        let sign = d & top;
                        if op == 0xa4 {
                            d = (d << 1) | u64::from(s & top != 0);
                            s <<= 1;
                        } else {
                            d = ((d >> 1) & (top - 1)) | ((s & 1) * top);
                            s >>= 1;
                        }
                        if n > 1 && k == if first { 1 } else { n } {
                            expected = Some(d & top != sign);
                        }
                    }
                    assert_eq!(double_shift_overflow(&i, profile, dst, src), expected);
                    let o = flags_for(&i, profile, None).observation;
                    assert_eq!(o.is_some(), n != 0);
                    if let Some(obs) = o {
                        assert_eq!(obs.overflow.is_some(), op == 0xa4 && n >= 2);
                        if op == 0xa4 && n >= 2 {
                            let resolved = obs.with_operand(dst);
                            assert_eq!(resolved.set & OF != 0, expected.unwrap());
                            assert_eq!(resolved.cleared & OF != 0, !expected.unwrap());
                        }
                    }
                    #[cfg(feature = "encode")]
                    {
                        let made = from_code(DEFAULT, i.code, i.modifiers, i.operands()).unwrap();
                        assert_eq!(double_shift_overflow(&made, profile, dst, src), expected);
                    }
                }
            }
        }
        let same = read(&[0x0f, 0xac, 0xc0, 3]);
        let mask = if first { 0x80000001 } else { 6 };
        assert_eq!(
            flags_for(&same, profile, None)
                .observation
                .unwrap()
                .overflow
                .unwrap()
                .operand_mask,
            mask
        );
        assert_eq!(
            double_shift_overflow(&same, profile, 4, 0x100000004),
            Some(!first)
        );
        assert_eq!(double_shift_overflow(&same, profile, 4, 0), None);
    }
}

#[test]
fn double_imm_stale_operands() {
    // A prefix-only comparison can miss changed operands. In the last
    // case the original displacement happens to equal the new ModRM.
    let mut stale = read(&[0x0f, 0xac, 0xc8, 3]);
    stale.operands[1] = Register::gpr(2, 32).unwrap().operand();
    assert!(flags_for(&stale, Intel13900P, None).observation.is_none());
    assert_eq!(double_shift_overflow(&stale, Intel13900P, 0, 1), None);
    let mut stale = read(&[0x48, 0x0f, 0xa4, 0xc8, 3]);
    stale.operands[2] = Operand::Imm(2);
    assert_eq!(double_shift_overflow(&stale, Ryzen7700X, 0, 0), None);
    let mut stale = read(&[0x0f, 0xac, 0x40, 0xc0, 3]);
    stale.operands[0] = Register::gpr(0, 32).unwrap().operand();
    assert!(flags_for(&stale, Intel13900P, None).observation.is_none());
}

#[test]
fn double_immediate_displacement_domain() {
    // At counts above 48 the uncovered SHRD forms differ by displacement
    // size and, for Xeon with disp32, by bit 2 of the base register.
    for cpu in MODELS {
        let first = matches!(cpu, Intel13900P | XeonSilver4110);
        let amd = matches!(cpu, Ryzen3900X | Ryzen7700X);
        for count in 0..=u8::MAX {
            let n = count & 63;
            for (raw, long_counts) in [
                (
                    &[0x48, 0x0f, 0xac, 0x48, 1, count][..],
                    matches!(cpu, Intel13900E | Intel13900P),
                ),
                (
                    &[0x48, 0x0f, 0xac, 0x88, 128, 0, 0, 0, count],
                    matches!(cpu, Ryzen7700X | Intel13900E),
                ),
                (
                    &[0x48, 0x0f, 0xac, 0x8d, 128, 0, 0, 0, count],
                    matches!(cpu, Ryzen7700X | Intel13900E | XeonSilver4110),
                ),
            ] {
                let i = read(raw);
                let r = flags_for(&i, cpu, None);
                assert_eq!(r.architectural, flags(&i, None));
                let measured = n != 0 && (n <= 48 || long_counts);
                assert_eq!(r.observation.is_some(), measured);
                if let Some(obs) = r.observation {
                    assert_eq!((obs.set, obs.cleared), if amd { (AF, 0) } else { (0, AF) });
                    assert!(obs.overflow.is_none());
                }
                let source = 1u64 << n.saturating_sub(1);
                assert_eq!(
                    double_shift_overflow(&i, cpu, 0, source),
                    (measured && n >= 2).then_some(!first),
                    "{cpu:?} {raw:02x?}"
                );
            }
        }
    }
}

#[test]
fn double_displacement_requires_matching_shortest_form() {
    for raw in [
        &[0x0f, 0xa4, 0x45, 0, 2][..],   // [rbp]
        &[0x49, 0x0f, 0xa4, 0x45, 0, 2], // [r13]
        &[0x48, 0x0f, 0xa4, 0x40, 128, 2],
        &[0x0f, 0xa4, 0x40, 127, 2],
        &[0x0f, 0xa4, 0x80, 127, 255, 255, 255, 2], // -129
        &[0x0f, 0xa4, 0x80, 0, 0, 0, 128, 2],
        &[0x0f, 0xa4, 0x80, 255, 255, 255, 127, 2],
    ] {
        let mut i = read(raw);
        let r = flags_for(&i, Intel13900P, None);
        assert!(r.observation.unwrap().overflow.is_some());
        #[cfg(feature = "encode")]
        assert_eq!(
            flags_for(&exact(&i, i.operands()).unwrap(), Intel13900P, None),
            r
        );
        let Operand::Mem(ref mut m) = i.operands[0] else {
            panic!()
        };
        m.displacement ^= 1;
        assert!(flags_for(&i, Intel13900P, None).observation.is_none());
    }
    for raw in [
        &[0x0f, 0xa4, 0x40, 0, 2][..],        // redundant disp8
        &[0x0f, 0xa4, 0x80, 127, 0, 0, 0, 2], // redundant disp32
        &[0x0f, 0xa4, 0x85, 128, 255, 255, 255, 2],
        &[0x0f, 0xa4, 0x44, 0x20, 1, 2], // SIB
        &[0x66, 0x0f, 0xa4, 0x40, 1, 2],
        &[0x67, 0x0f, 0xa4, 0x40, 1, 2],
        &[0x40, 0x0f, 0xa4, 0x40, 1, 2],
    ] {
        assert!(
            flags_for(&read(raw), Intel13900P, None)
                .observation
                .is_none(),
            "{raw:02x?}"
        );
    }
}

#[test]
fn double_displaced_cl_includes_unresolved_rows() {
    for (raw, known) in [
        (&[0x48, 0x0f, 0xad, 0x48, 1][..], 0b01111),
        (&[0x48, 0x0f, 0xad, 0x88, 128, 0, 0, 0], 0b11101),
        (&[0x41, 0x0f, 0xad, 0x48, 1], 0b11111),
        (&[0x0f, 0xad, 0x80, 128, 0, 0, 0], 0b01010),
        (&[0x41, 0x0f, 0xad, 0x80, 128, 0, 0, 0], 0b01001),
        (&[0x48, 0x0f, 0xa5, 0x48, 1], 0),
    ] {
        for (index, cpu) in MODELS.into_iter().enumerate() {
            let measured = known & (1 << index) != 0;
            let (yes, no) = match (measured, index < 2) {
                (false, _) => (0, 0),
                (true, true) => (AF, 0),
                (true, false) => (0, AF),
            };
            check_double_cl(raw, cpu, yes, no);
            check_double_cl_of(
                raw,
                cpu,
                if !measured {
                    0
                } else if index < 3 {
                    2
                } else {
                    1
                },
            );
        }
    }
}

#[test]
fn double_shift_overflow_respects_model_holes() {
    for cpu in MODELS {
        for count in [48, 49, 63, 113, 255] {
            let raw = [0x48, 0x0f, 0xac, 0x08, count];
            let i = read(&raw);
            let missing =
                count % 64 > 48 && matches!(cpu, Ryzen3900X | Ryzen7700X | XeonSilver4110);
            let answer = double_shift_overflow(&i, cpu, 0, 0);
            assert_eq!(answer, (!missing).then_some(false));
            if missing && cpu == Ryzen7700X {
                let r = flags_for(&i, cpu, None).observation.unwrap();
                assert_eq!((r.set, r.overflow), (AF, None));
            }
        }
        for raw in [
            &[0x0f, 0xa5, 0xc0][..],
            &[0x0f, 0xad, 0xc0],
            &[0x40, 0x0f, 0xa4, 0xc8, 2],
            &[0x66, 0x0f, 0xac, 0xc8, 3],
            &[0x48, 0x0f, 0xa4, 0x48, 0, 3],
            &[0x48, 0x0f, 0xac, 0x0c, 0x20, 3],
            &[0x64, 0x0f, 0xa4, 0x08, 2],
            &[0x67, 0x0f, 0xac, 0x08, 2],
            &[0xf0, 0x0f, 0xac, 0x08, 3],
            &[0x90],
        ] {
            assert_eq!(
                double_shift_overflow(&read(raw), cpu, 0, 0),
                None,
                "{raw:02x?}"
            );
        }
    }
    let mut i = read(&[0x0f, 0xac, 0xc8, 3]);
    for cpu in [Architectural, Intel9600KFHypervisor] {
        assert_eq!(double_shift_overflow(&i, cpu, 0, 0), None);
    }
    i.available = false;
    assert_eq!(double_shift_overflow(&i, Intel13900P, 0, 0), None);
    i.available = true;
    i.profile.mode = 32;
    assert_eq!(double_shift_overflow(&i, Intel13900P, 0, 0), None);
}

#[test]
fn vex_bmi_and_immediate_double_shifts() {
    for cpu in MODELS {
        let amd = matches!(cpu, Ryzen3900X | Ryzen7700X);
        for raw in [
            &[0xc4, 0xe2, 0x68, 0xf2, 0xc1][..],
            &[0xc4, 0xe2, 0xe8, 0xf3, 0xc9],
            &[0xc4, 0xe2, 0x70, 0xf3, 0xd1],
            &[0xc4, 0xe2, 0xe8, 0xf3, 0xd9],
            &[0xc4, 0xe2, 0xe8, 0xf5, 0xc1],
        ] {
            check(raw, cpu, 0, if amd { AF } else { AF | PF }, 0);
        }
        check(
            &[0xc4, 0xe2, 0x68, 0xf7, 0xc1],
            cpu,
            if amd { AF } else { 0 },
            if amd { SF } else { SF | PF | AF },
            0,
        );
        for op in [0xa4, 0xac] {
            for count in 0..=u8::MAX {
                let raw = [0x4d, 0x0f, op, 0xca, count];
                if count % 64 == 0 {
                    assert!(flags_for(&read(&raw), cpu, None).observation.is_none());
                } else {
                    check(
                        &raw,
                        cpu,
                        if amd { AF } else { 0 },
                        if amd { 0 } else { AF },
                        0,
                    );
                }
            }
        }
        for raw in [
            &[0x0f, 0xa4, 0xc0, 32][..],
            &[0x0f, 0xa5, 0xc0],
            &[0x0f, 0xa4, 0x42, 0, 1],
            &[0x66, 0x0f, 0xac, 0xc0, 1],
            &[0x62, 0xf2, 0x6c, 8, 0xf7, 0xc1],
            &[0x62, 0xec, 0xec, 16, 0x24, 0xeb, 6],
        ] {
            assert!(
                flags_for(&read(raw), cpu, Some(3)).observation.is_none(),
                "{cpu:?} {raw:02x?}"
            );
        }
        let absent = decode(
            DEFAULT.with_options(DEFAULT.options & !BMI1),
            &[0xc4, 0xe2, 0x68, 0xf7, 0xc1],
            0,
            State::default(),
            true,
        )
        .unwrap()
        .0;
        assert!(!absent.available);
        assert!(flags_for(&absent, cpu, None).observation.is_none());
    }
}

#[test]
fn vex_bmi_direct_memory_checks_address_and_operand_roles() {
    for cpu in MODELS {
        let amd = matches!(cpu, Ryzen3900X | Ryzen7700X);
        for raw in [
            [0xc4, 0x42, 0x68, 0xf2, 0x06], // ANDN r8d,edx,[r14]
            [0xc4, 0xc2, 0xe8, 0xf3, 0x0e], // BLSR rdx,[r14]
            [0xc4, 0xe2, 0x70, 0xf3, 0x11], // BLSMSK ecx,[rcx]
            [0xc4, 0xe2, 0xe8, 0xf3, 0x19], // BLSI rdx,[rcx]
            [0xc4, 0x62, 0xe8, 0xf5, 0x01], // BZHI r8,[rcx],rdx
        ] {
            check(&raw, cpu, 0, if amd { AF } else { AF | PF }, 0);
            let mut i = read(&raw);
            let encoded = flags_for(&i, cpu, None);
            i.bytes = &[];
            assert_eq!(flags_for(&i, cpu, None), encoded);
            assert!(flags_for(&i, Architectural, None).observation.is_none());
            assert!(
                flags_for(&i, Intel9600KFHypervisor, None)
                    .observation
                    .is_none()
            );
        }
        check(
            &[0xc4, 0xe2, 0x68, 0xf7, 0x01],
            cpu,
            if amd { AF } else { 0 },
            if amd { SF } else { SF | PF | AF },
            0,
        );
        for raw in [
            &[0xc4, 0xe2, 0x68, 0xf7, 0x41, 0][..],      // disp8=0
            &[0xc4, 0xe2, 0x68, 0xf2, 0x04, 0x21],       // redundant SIB
            &[0xc4, 0xe2, 0x68, 0xf2, 0x05, 0, 0, 0, 0], // RIP-relative
            &[0xc4, 0x02, 0x00, 0xf7, 0x00],             // redundant VEX.X
            &[0xc4, 0xa2, 0x68, 0xf2, 0x01],             // redundant VEX.X
            &[0x67, 0xc4, 0xe2, 0x68, 0xf2, 0x01],
            &[0x64, 0xc4, 0xe2, 0x68, 0xf2, 0x01],
        ] {
            assert!(
                flags_for(&read(raw), cpu, None).observation.is_none(),
                "{raw:02x?}"
            );
        }
        let mut i = read(&[0xc4, 0xe2, 0x68, 0xf2, 0x01]);
        let mem = |base, width| Operand::Mem(Register::gpr(base, 64).unwrap().memory(0, width));
        // A decoded view with stale source bytes cannot supply evidence.
        i.operands[2] = mem(2, 32);
        assert!(flags_for(&i, cpu, None).observation.is_none());
        i.bytes = &[];
        assert!(flags_for(&i, cpu, None).observation.is_some());
        for arg in [mem(4, 32), mem(13, 32), mem(20, 32), mem(0, 64)] {
            i.operands[2] = arg;
            assert!(flags_for(&i, cpu, None).observation.is_none());
        }
        i.operands[2] = Register::gpr(0, 32).unwrap().operand();
        i.operands[1] = mem(1, 32); // ANDN requires VEX.vvvv in this position.
        assert!(flags_for(&i, cpu, None).observation.is_none());
    }
}

#[test]
fn bextr_parity_depends_only_on_the_result_byte() {
    for raw in [
        [0xc4, 0xe2, 0x68, 0xf7, 0xc1], // EAX, ECX, EDX
        [0xc4, 0xe2, 0xe8, 0xf7, 0x01], // RAX, [RCX], RDX
        [0xc4, 0x42, 0x00, 0xf7, 0x00], // R8D, [R8], R15D
        [0xc4, 0x42, 0x80, 0xf7, 0xff], // R15, R15, R15
    ] {
        let i = read(&raw);
        let architecture = flags(&i, None);
        assert_eq!(architecture.effects.undefined, PF | AF | SF);
        for cpu in MODELS {
            let f = flags_with(
                &i,
                cpu,
                FlagInputs {
                    prior: Some(PF),
                    product: Some(0),
                    ..Default::default()
                },
            );
            assert_eq!(f.architectural, architecture);
            let o = f.observation.unwrap();
            if matches!(cpu, Ryzen3900X | Ryzen7700X) {
                assert_eq!((o.set, o.cleared, o.from_result), (AF, SF, PF));
                assert_eq!(o.with_operand(1).with_carry(false), o);
                for low in 0u8..=255 {
                    let resolved = o.with_result(!255 | u64::from(low));
                    let parity = if low.count_ones().is_multiple_of(2) {
                        PF
                    } else {
                        0
                    };
                    assert_eq!(
                        (resolved.set, resolved.cleared),
                        (AF | parity, SF | (PF ^ parity))
                    );
                    assert_eq!(resolved.from_result, 0);
                    assert_eq!(resolved, resolved.with_result(u64::from(!low)));
                }
            } else {
                assert_eq!((o.set, o.cleared, o.from_result), (0, AF | PF | SF, 0));
                assert_eq!(o.with_result(0), o);
            }
        }
        for cpu in [Architectural, Intel9600KFHypervisor] {
            assert!(flags_for(&i, cpu, None).observation.is_none());
        }
    }
}

#[test]
fn result_parity_is_separate_from_product_and_prior_flags() {
    for w in [0x68, 0xe8] {
        for (opcode, rm) in [
            (0xf2, 0xc1),
            (0xf3, 0xc9),
            (0xf3, 0xd1),
            (0xf3, 0xd9),
            (0xf5, 0xc1),
        ] {
            let raw = [0xc4, 0xe2, w, opcode, rm];
            let i = read(&raw);
            for cpu in MODELS {
                let info = flags_with(
                    &i,
                    cpu,
                    FlagInputs {
                        prior: Some(PF),
                        product: Some(0),
                        ..Default::default()
                    },
                );
                assert_ne!(info.architectural.effects.undefined & PF, 0);
                let o = info.observation.unwrap();
                if matches!(cpu, Ryzen3900X | Ryzen7700X) {
                    assert_eq!((o.set, o.cleared, o.from_result), (0, AF, PF));
                    for low in 0..=u8::MAX {
                        let result = !255u64 | u64::from(low);
                        let a = o.with_result(result);
                        assert_eq!(a, o.with_result(u64::from(low)));
                        assert_eq!(a, a.with_result(!result));
                        assert_eq!((a.from_result, a.set | a.cleared), (0, AF | PF));
                        assert_eq!(
                            a.set,
                            if low.count_ones().is_multiple_of(2) {
                                PF
                            } else {
                                0
                            }
                        );
                    }
                } else {
                    assert_eq!((o.from_result, o.cleared), (0, AF | PF));
                    assert_eq!(o.with_result(0), o);
                }
            }
        }
    }
}

fn check_shift_cl(
    raw: &[u8],
    cpu: CpuProfile,
    a: u32,
    b: u32,
    cl: u8,
    status: u32,
) -> (bool, bool) {
    let i = read(raw);
    let f = flags_for(&i, cpu, Some(cl));
    assert_eq!(f.architectural, flags(&i, Some(cl)));
    assert_eq!(f.architectural.effects.undefined & (AF | OF), AF | OF);
    if status == 2 {
        assert!(f.observation.is_none(), "gap {cpu:?} {raw:02x?} {cl}");
        return (false, false);
    }
    let o = f
        .observation
        .unwrap_or_else(|| panic!("missing {cpu:?} {raw:02x?} {cl}"));
    assert_eq!(o.source, "backends/x86/FLAGS.md");
    assert_eq!(o.guard, Guard::Always);
    assert_eq!(o.from_prior | o.from_product | o.from_result, 0);
    let mut mask = 0;
    for bit in [a, b] {
        assert!(bit <= u32::from(o.width));
        if bit != 0 {
            mask |= 1u64 << (bit - 1);
        }
    }
    check_carry(o, status >> 8);
    let invert = status & 1 != 0;
    let known = status & 4 != 0;
    let mut set = if matches!(cpu, Ryzen3900X | Ryzen7700X) {
        AF
    } else {
        0
    };
    let mut clear = AF ^ set;
    if known {
        assert_ne!(f.architectural.effects.undefined & CF, 0);
        if status & 8 != 0 {
            set |= CF;
        } else {
            clear |= CF;
        }
    }
    if mask == 0 {
        if invert {
            set |= OF;
        } else {
            clear |= OF;
        }
    }
    assert_eq!((o.set, o.cleared), (set, clear), "{cpu:?} {raw:02x?} {cl}");
    assert_eq!(
        o.overflow,
        (mask != 0).then_some(OverflowXor {
            operand_mask: mask,
            carry: false,
            invert
        }),
        "{cpu:?} {raw:02x?} {cl}"
    );
    (true, known)
}

// The reader independently reduced the full model expression to two
// one-based bit positions or zero for an incomplete OF computation.
fn check_double_imm(raw: &[u8], cpu: CpuProfile, terms: u32) -> usize {
    let i = read(raw);
    let r = flags_for(&i, cpu, None);
    assert_ne!(r.architectural.effects.undefined & OF, 0);
    if terms == 0 {
        assert!(r.observation.is_none_or(|o| o.overflow.is_none()));
        assert_eq!(double_shift_overflow(&i, cpu, 0, 0), None);
        return 3;
    }
    let a = (terms & 255) - 1;
    let b = (terms >> 8) - 1;
    assert!(a < b && b < 128);
    let mask = (1u128 << a) | (1u128 << b);
    let obs = r.observation.unwrap();
    let alias = i.operands[0] == i.operands[1];
    let expected = (b < 64).then_some(OverflowXor {
        operand_mask: mask as u64,
        ..OverflowXor::default()
    });
    assert_eq!(obs.overflow, expected, "{cpu:?} {raw:02x?}");
    assert_eq!((obs.set | obs.cleared) & OF, 0);
    for value in [0, 1u128 << a, 1u128 << b, mask] {
        let dst = value as u64;
        let src = if alias { dst } else { (value >> 64) as u64 };
        assert_eq!(
            double_shift_overflow(&i, cpu, dst, src),
            Some(value.count_ones() == 1),
            "{cpu:?} {raw:02x?} {value:032x}"
        );
    }
    if b < 64 {
        0
    } else if a >= 64 {
        1
    } else {
        2
    }
}

#[test]
#[ignore = "Requires the public libLISA semantics.7z, Python 3.11+ and 7-Zip, see FLAGS.md"]
fn liblisa_archive() {
    use std::process::{Command, Stdio};
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/liblisa.py");
    let output = Command::new(std::env::var_os("PYTHON").unwrap_or_else(|| "python".into()))
        .arg(script)
        .stderr(Stdio::inherit())
        .output()
        .expect("Python 3.11 or newer is required");
    assert!(output.status.success());
    let mut records = output.stdout.as_slice();
    let mut counts = [0; 5];
    let mut gaps = [0; 5];
    let mut parity = [0; 5];
    let mut rotates = [0; 5];
    let mut memory_rotates = [[0; 3]; 5];
    let mut preserved = [0; 5];
    let mut variable = [0; 10];
    let mut variable_gaps = [0; 10];
    let mut auxiliary = [0; 10];
    let mut aux_gaps = [0; 10];
    let mut unchanged = [0; 10];
    let mut shrd = [0; 5];
    let mut shrd_gaps = [0; 5];
    let mut shld_gaps = [0; 5];
    let mut double_zero = [0; 5];
    let mut shrd_of = [[0; 3]; 5];
    let mut shld_of = [[0; 3]; 5];
    let mut shift_of = [[0; 3]; 5];
    let mut cl_of = [0; 5];
    let mut cl_cf = [0; 5];
    let mut cl_gaps = [0; 5];
    let mut displaced_imm = [[0; 3]; 5];
    let mut displaced_cl = [[0; 4]; 5];
    let mut double_imm = [[0; 4]; 5];
    while !records.is_empty() {
        let (header, bytes) = records.split_at(10);
        let index = usize::from(header[0]);
        let (raw, next) = bytes.split_at(usize::from(header[1]));
        let word = |at| u32::from(u16::from_le_bytes([header[at], header[at + 1]]));
        if index >= 55 {
            let model = index - 55;
            let [_, first, last] = check_double_cl_of(raw, MODELS[model], word(8));
            let (seen, missing, zero) = check_double_cl(raw, MODELS[model], word(2), word(4));
            for (counter, value) in
                displaced_cl[model]
                    .iter_mut()
                    .zip([seen, missing, zero, first + last])
            {
                *counter += value;
            }
        } else if index >= 50 {
            let model = index - 50;
            let cpu = MODELS[model];
            if word(2) | word(4) == 0 {
                assert!(
                    flags_for(&read(raw), cpu, None).observation.is_none(),
                    "{cpu:?} {raw:02x?}"
                );
                displaced_imm[model][1] += 1;
            } else {
                check_rule(raw, cpu, word(2), word(4), 0, 0);
                displaced_imm[model][0] += 1;
            }
            if raw[raw.len() - 1] > 1 {
                displaced_imm[model][2] += usize::from(check_double_imm(raw, cpu, word(8)) != 3);
            } else {
                assert_eq!(word(8), 0);
                assert_eq!(double_shift_overflow(&read(raw), cpu, 0, 0), None);
            }
        } else if index >= 45 {
            let model = index - 45;
            let category = check_double_imm(raw, MODELS[model], word(8));
            double_imm[model][category] += 1;
            if word(2) | word(4) | word(6) == 0 {
                assert_eq!(word(8), 0);
                assert!(
                    flags_for(&read(raw), MODELS[model], None)
                        .observation
                        .is_none()
                );
                gaps[model] += 1;
            } else {
                check_rule(raw, MODELS[model], word(2), word(4), word(6), 0);
                counts[model] += 1;
            }
        } else if index >= 40 {
            let model = index - 40;
            let (found, known) = check_shift_cl(
                raw,
                MODELS[model],
                word(2),
                word(4),
                u8::try_from(word(6)).unwrap(),
                word(8),
            );
            cl_of[model] += usize::from(found);
            cl_cf[model] += usize::from(known);
            cl_gaps[model] += usize::from(!found);
        } else if index >= 35 {
            let model = index - 35;
            let i = read(raw);
            let f = flags_for(&i, MODELS[model], None);
            assert_eq!(f.architectural, flags(&i, None));
            assert_ne!(f.architectural.effects.undefined & OF, 0);
            let o = f.observation.unwrap();
            assert_eq!(u32::from(o.width), word(6));
            assert_eq!(
                u32::from(matches!(i.operands[0], Operand::Mem(_))),
                word(8) & 255
            );
            check_carry(o, word(8) >> 8);
            let (a, b) = (word(2), word(4));
            assert!(a <= word(6) && (b == 0 || a < b && b <= word(6)));
            let mask = [a, b]
                .into_iter()
                .filter(|&n| n != 0)
                .fold(0, |m, n| m | (1u64 << (n - 1)));
            assert_eq!(o.set & OF, 0);
            assert_eq!(o.cleared & OF, if mask == 0 { OF } else { 0 });
            assert_eq!(
                o.overflow,
                (mask != 0).then_some(OverflowXor {
                    operand_mask: mask,
                    carry: false,
                    invert: false,
                }),
                "{model} {raw:02x?}"
            );
            shift_of[model][mask.count_ones() as usize] += 1;
        } else if index >= 30 {
            let model = index - 30;
            let i = read(raw);
            assert_eq!(u32::from(width(&i)), word(6));
            assert_eq!(
                u32::from(matches!(i.operands[0], Operand::Mem(_))),
                word(8) & 255
            );
            let of = check_double_cl_of(raw, MODELS[model], word(8) >> 8);
            let totals = if i.mnemonic == "shld" {
                &mut shld_of[model]
            } else {
                &mut shrd_of[model]
            };
            for (counter, value) in totals.iter_mut().zip(of) {
                *counter += value;
            }
            let (seen, missing, zero) = check_double_cl(raw, MODELS[model], word(2), word(4));
            if i.mnemonic == "shld" {
                assert_eq!(seen, 0);
                shld_gaps[model] += missing;
            } else {
                assert_eq!(i.mnemonic, "shrd");
                shrd[model] += seen;
                shrd_gaps[model] += missing;
            }
            double_zero[model] += zero;
        } else if index >= 20 {
            let slot = index - 20;
            let model = slot % 5;
            let i = read(raw);
            let cl = u8::try_from(word(6)).ok();
            let f = flags_for(&i, MODELS[model], cl);
            assert_eq!(f.architectural, flags(&i, cl));
            if f.architectural.effects.undefined & AF == 0 {
                let mask = if width(&i) == 64 { 63 } else { 31 };
                assert_eq!(cl.unwrap() & mask, 0);
                assert!(f.observation.is_none());
                assert_eq!(word(2) | word(4), 0);
                unchanged[slot] += 1;
            } else if word(2) | word(4) == 0 {
                assert!(f.observation.is_none(), "gap {model} {raw:02x?} {cl:?}");
                aux_gaps[slot] += 1;
            } else {
                let o = f
                    .observation
                    .unwrap_or_else(|| panic!("missing {model} {raw:02x?} {cl:?}"));
                assert_eq!(o.source, "backends/x86/FLAGS.md", "{model} {raw:02x?}");
                assert_eq!(o.guard, Guard::Always);
                // The CL rows here isolate AF. The separate shift
                // records compare all individual CL and immediate terms.
                let mask = if cl.is_some() { AF } else { STATUS };
                assert_eq!((o.set & mask, o.cleared & mask), (word(2), word(4)));
                assert_eq!(o.from_prior | o.from_product | o.from_result, 0);
                assert_eq!(
                    o.overflow.is_some(),
                    f.architectural.effects.undefined & OF != 0 && (o.set | o.cleared) & OF == 0
                );
                auxiliary[slot] += 1;
            }
        } else if index >= 15 {
            // The archive checker proves a reduced XOR expression for
            // each full count byte, including aliases of CL.
            let model = index - 15;
            let i = read(raw);
            let memory = matches!(i.operands[0], Operand::Mem(_));
            assert_eq!(memory, raw.last().unwrap() & 0xc0 == 0);
            let slot = model + 5 * usize::from(memory);
            let cl = Some(u8::try_from(word(6)).unwrap());
            let f = flags_for(&i, MODELS[model], cl);
            assert_eq!(f.architectural, flags(&i, cl));
            assert_eq!(f.architectural.effects.undefined, OF);
            if word(8) == 2 {
                assert!(f.observation.is_none(), "gap {model} {raw:02x?} {cl:?}");
                variable_gaps[slot] += 1;
            } else {
                let o = f
                    .observation
                    .unwrap_or_else(|| panic!("missing {model} {raw:02x?} {cl:?}"));
                assert_eq!(o.source, "backends/x86/FLAGS.md");
                assert_eq!(o.guard, Guard::Always);
                assert_eq!(o.from_prior | o.from_product | o.from_result, 0);
                let mut operand_mask = 0;
                let mut carry = false;
                for bit in [word(2), word(4)] {
                    match bit {
                        0 => (),
                        1..=64 => operand_mask |= 1u64 << (bit - 1),
                        65 => carry = true,
                        _ => panic!("bad input index"),
                    }
                }
                let invert = word(8) == 1;
                if operand_mask == 0 && !carry {
                    assert!(o.overflow.is_none());
                    assert_eq!((o.set, o.cleared), if invert { (OF, 0) } else { (0, OF) });
                } else {
                    assert_eq!(o.set | o.cleared, 0);
                    assert_eq!(
                        o.overflow,
                        Some(OverflowXor {
                            operand_mask,
                            carry,
                            invert
                        }),
                        "{model} {raw:02x?} {cl:?}"
                    );
                }
                variable[slot] += 1;
            }
        } else if index >= 5 {
            let model = index % 5;
            let i = read(raw);
            let f = flags_for(&i, MODELS[model], None);
            assert_eq!(f.architectural, flags(&i, None));
            assert_eq!(f.architectural.effects.undefined, OF);
            let o = f.observation.unwrap();
            assert_eq!(o.source, "backends/x86/FLAGS.md");
            assert_eq!(o.guard, Guard::Always);
            assert_eq!(o.set | o.cleared | o.from_product | o.from_result, 0);
            let terms = word(2);
            if terms == 0 {
                assert_eq!(o.from_prior, OF);
                assert!(o.overflow.is_none());
                preserved[model] += 1;
            } else {
                assert_eq!(o.from_prior, 0);
                let (operand_mask, carry) = if index < 10 {
                    (u64::from(terms & 255), terms & 256 != 0)
                } else {
                    let second = word(4);
                    assert!(terms < second && second <= 65);
                    let low = 1u64 << (terms - 1);
                    if second == 65 {
                        (low, true)
                    } else {
                        (low | 1u64 << (second - 1), false)
                    }
                };
                assert_eq!(
                    o.overflow,
                    Some(OverflowXor {
                        operand_mask,
                        carry,
                        invert: false,
                    }),
                    "{model} {raw:02x?}"
                );
            }
            let memory = matches!(i.operands[0], Operand::Mem(_));
            assert_eq!(u32::from(memory), word(8));
            if memory {
                assert_ne!(terms, 0);
                assert_eq!(u32::from(width(&i)), word(6));
                let size = match word(6) {
                    8 => 0,
                    32 => 1,
                    64 => 2,
                    _ => unreachable!(),
                };
                memory_rotates[model][size] += 1;
            } else {
                rotates[model] += 1;
            }
        } else if word(2) | word(4) | word(6) | word(8) == 0 {
            let i = read(raw);
            let r = flags_for(&i, MODELS[index], None);
            assert_eq!(r.architectural, flags(&i, None));
            assert_ne!(r.architectural.effects.undefined & AF, 0);
            assert!(r.observation.is_none(), "{index} {raw:02x?}");
            gaps[index] += 1;
        } else {
            check_rule(raw, MODELS[index], word(2), word(4), word(6), word(8));
            parity[index] += usize::from(word(8) == PF);
            counts[index] += 1;
        }
        records = next;
    }
    assert_eq!(counts, [677900, 687422, 687628, 687628, 676108]);
    assert_eq!(gaps, [11520, 192, 0, 0, 11520]);
    assert_eq!(parity, [45696, 45696, 0, 0, 0]);
    assert_eq!(rotates, [18240 + 31232; 5]);
    assert_eq!(memory_rotates, [[10944, 11520, 11904]; 5]);
    assert_eq!(preserved, [0, 0, 0, 25216, 25216]);
    assert_eq!(variable[..5], [49472, 45008, 48608, 49472, 49472]);
    assert_eq!(variable_gaps[..5], [0, 4464, 864, 0, 0]);
    assert_eq!(variable[5..], [34368, 32928, 34368, 34368, 34368]);
    assert_eq!(variable_gaps[5..], [0, 1440, 0, 0, 0]);
    assert_eq!(auxiliary[..5], [57760, 50484, 57760, 57760, 42316]);
    assert_eq!(aux_gaps[..5], [0, 7276, 0, 0, 15444]);
    assert_eq!(unchanged[..5], [1408; 5]);
    assert_eq!(auxiliary[5..], [71952, 62928, 71952, 71952, 49488]);
    assert_eq!(aux_gaps[5..], [0, 9024, 0, 0, 22464]);
    assert_eq!(unchanged[5..], [960; 5]);
    // One representative signed displacement per class. AF verified / unknown,
    // preserved at masked zero (CL only), and OF verified where undefined.
    assert_eq!(
        displaced_imm,
        [
            [77504, 6720, 75712],
            [80864, 3360, 79072],
            [84224, 0, 82432],
            [80864, 3360, 79072],
            [78944, 5280, 77152],
        ]
    );
    assert_eq!(
        displaced_cl,
        [
            [159768, 288232, 10752, 156464],
            [124992, 323008, 10752, 122752],
            [14000, 434000, 10752, 13664],
            [224000, 224000, 10752, 218624],
            [5264, 442736, 10752, 5152],
        ]
    );
    assert_eq!(shrd, [90352, 102324, 19516, 224000, 8292]);
    assert_eq!(shrd_gaps, [133648, 121676, 204484, 0, 215708]);
    assert_eq!(shld_gaps, [224000; 5]);
    assert_eq!(double_zero, [10752; 5]);
    assert_eq!(shld_of, [[218624, 0, 0]; 5]);
    assert_eq!(
        shrd_of,
        [
            [141840, 0, 76784],
            [118680, 0, 99944],
            [199560, 0, 19064],
            [42240, 176384, 0],
            [210488, 8136, 0],
        ]
    );
    assert_eq!(shift_of[..3], [[54464, 512, 30400]; 3]);
    assert_eq!(shift_of[3..], [[21344, 21344, 42688]; 2]);
    assert_eq!(cl_of, [85376, 69672, 85376, 85376, 48472]);
    assert_eq!(cl_cf, [17688, 16584, 17688, 17688, 12888]);
    assert_eq!(cl_gaps, [0, 15704, 0, 0, 36904]);
    assert_eq!(
        double_imm,
        [
            [226432, 199296, 0, 11520],
            [226432, 199296, 0, 11520],
            [226432, 210816, 0, 0],
            [226432, 0, 210816, 0],
            [226432, 0, 199296, 11520],
        ]
    );
}
