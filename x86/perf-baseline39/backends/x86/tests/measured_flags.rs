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
        && matches!(raw, [0xc4, _, _, 0xf2 | 0xf3 | 0xf5, _])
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
                    assert_eq!((o.set, o.cleared), expected);
                    assert_eq!(o.guard, Guard::Always);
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
            0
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
            &[0x0f, 0xad, 0xc1],
            &[0x0f, 0xa4, 0x42, 0, 1],
            &[0x66, 0x0f, 0xac, 0xc0, 1],
            &[0xc4, 0xe2, 0x68, 0xf7, 0x01],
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
    let mut preserved = [0; 5];
    let mut variable = [0; 5];
    let mut variable_gaps = [0; 5];
    let mut auxiliary = [0; 10];
    let mut aux_gaps = [0; 10];
    let mut unchanged = [0; 10];
    while !records.is_empty() {
        let (header, bytes) = records.split_at(10);
        let index = usize::from(header[0]);
        let (raw, next) = bytes.split_at(usize::from(header[1]));
        let word = |at| u32::from(u16::from_le_bytes([header[at], header[at + 1]]));
        if index >= 20 {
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
                assert_eq!((o.set, o.cleared), (word(2), word(4)));
                assert_eq!(o.from_prior | o.from_product | o.from_result, 0);
                assert!(o.overflow.is_none());
                auxiliary[slot] += 1;
            }
        } else if index >= 15 {
            // The archive checker proves a reduced XOR expression for
            // each full count byte, including aliases of CL.
            let model = index - 15;
            let i = read(raw);
            let cl = Some(u8::try_from(word(6)).unwrap());
            let f = flags_for(&i, MODELS[model], cl);
            assert_eq!(f.architectural, flags(&i, cl));
            assert_eq!(f.architectural.effects.undefined, OF);
            if word(8) == 2 {
                assert!(f.observation.is_none(), "gap {model} {raw:02x?} {cl:?}");
                variable_gaps[model] += 1;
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
                variable[model] += 1;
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
            rotates[model] += 1;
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
    assert_eq!(counts, [658316, 667838, 668044, 668044, 656524]);
    assert_eq!(gaps, [11520, 192, 0, 0, 11520]);
    assert_eq!(parity, [17920, 17920, 0, 0, 0]);
    assert_eq!(rotates, [18240 + 31232; 5]);
    assert_eq!(preserved, [0, 0, 0, 25216, 25216]);
    assert_eq!(variable, [49472, 45008, 48608, 49472, 49472]);
    assert_eq!(variable_gaps, [0, 4464, 864, 0, 0]);
    assert_eq!(auxiliary[..5], [57760, 50484, 57760, 57760, 42316]);
    assert_eq!(aux_gaps[..5], [0, 7276, 0, 0, 15444]);
    assert_eq!(unchanged[..5], [1408; 5]);
    assert_eq!(auxiliary[5..], [71952, 62928, 71952, 71952, 49488]);
    assert_eq!(aux_gaps[5..], [0, 9024, 0, 0, 22464]);
    assert_eq!(unchanged[5..], [960; 5]);
}
