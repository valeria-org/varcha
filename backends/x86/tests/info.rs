//! Operand-sensitive dependencies and architectural flag boundaries.
use varcha_core::{Effects, Instruction, Operand};
use varcha_x86::*;

fn read(b: &[u8]) -> Instruction<'_> {
    decode_fields(DEFAULT, b, 0, true).unwrap().0
}

#[test]
fn promoted_forms_retain_the_legacy_operands_and_flag_effects() {
    // LLVM MC 21.1, x86_64, Intel assembly with {evex} to select promotion.
    // The pinned iced InstructionInfo set has no APX forms.
    let pairs: &[(&[u8], &[u8])] = &[
        (&[0x01, 0xcb], &[0x62, 0xf4, 0x7c, 0x08, 0x01, 0xcb]), // ADD
        (&[0x11, 0xcb], &[0x62, 0xf4, 0x7c, 0x08, 0x11, 0xcb]), // ADC
        (&[0x29, 0xdb], &[0x62, 0xf4, 0x7c, 0x08, 0x29, 0xdb]), // SUB
        (&[0x31, 0xdb], &[0x62, 0xf4, 0x7c, 0x08, 0x31, 0xdb]), // XOR
        (&[0x0f, 0xa5, 0xcb], &[0x62, 0xf4, 0x7c, 0x08, 0xa5, 0xcb]), // SHLD
        (&[0x0f, 0xad, 0xcb], &[0x62, 0xf4, 0x7c, 0x08, 0xad, 0xcb]), // SHRD
        (&[0xd1, 0xfb], &[0x62, 0xf4, 0x7c, 0x08, 0xd1, 0xfb]), // SAR
        (&[0xc0, 0xd3, 10], &[0x62, 0xf4, 0x7c, 0x08, 0xc0, 0xd3, 10]), // RCL
        (
            &[0x66, 0xc1, 0xdb, 18],
            &[0x62, 0xf4, 0x7d, 0x08, 0xc1, 0xdb, 18],
        ), // RCR
        (&[0x0f, 0xaf, 0xd9], &[0x62, 0xf4, 0x7c, 0x08, 0xaf, 0xd9]), // IMUL
        (
            &[0xc4, 0xe2, 0x68, 0xf5, 0xd8],
            &[0x62, 0xf2, 0x6c, 0x08, 0xf5, 0xd8],
        ), // BZHI
        (&[0x0f, 0x93, 0xc3], &[0x62, 0xf4, 0x7f, 0x08, 0x43, 0xc3]), // SETAE
    ];
    for (old, promoted) in pairs {
        let a = read(old);
        let b = read(promoted);
        assert_eq!(
            (a.mnemonic, a.operands(), a.effects),
            (b.mnemonic, b.operands(), b.effects)
        );
        assert_eq!(flags(&a, None), flags(&b, None));
        assert_ne!(b.modifiers & EVEX, 0);
        for cl in 0..=u8::MAX {
            assert_eq!(flags(&a, Some(cl)), flags(&b, Some(cl)));
        }
    }
}

#[test]
fn virtual_interrupt_control_can_keep_if() {
    // Intel SDM CLI/STI decision tables and AMD APM vol. 2 table 8-12.
    // At CPL 3 with PVI enabled, IOPL < 3 and VIP clear, both
    // instructions can complete with a VIF update and no IF change.
    for model in PROCESSORS {
        for mode in [16, 32, 64] {
            let profile = model.profile(mode).unwrap();
            for (byte, set, cleared, preserved, definite) in [
                (0xfa, 0, IF, IF, 0),
                (0xfb, IF, 0, IF, 0),
                (0xf8, 0, CF, 0, CF),
                (0xf9, CF, 0, 0, CF),
            ] {
                let raw = [byte];
                let i = decode_fields(profile, &raw, 0, true).unwrap().0;
                assert!(i.available);
                let f = flags(&i, None);
                assert_eq!(f.effects, i.effects);
                assert_eq!((f.effects.set, f.effects.cleared), (set, cleared));
                assert_eq!(
                    (f.may_preserve, f.definitely_overwritten),
                    (preserved, definite),
                    "{} {mode} {}",
                    model.name,
                    i.mnemonic,
                );
                let model_flags = flags_for(&i, model.flags, Some(1));
                assert_eq!(model_flags.architectural, f);
                assert!(model_flags.observation.is_none());
            }
        }
    }
}

#[test]
fn syscall_mask_is_independent_of_cli_and_sti() {
    // Intel SDM SYSCALL and AMD APM vol. 2 section 6.1.1. Each
    // unselected flag survives, including all of them for a zero mask.
    let tracked = STATUS | IF | AC | DF;
    for model in PROCESSORS {
        for mode in [16, 32, 64] {
            let profile = model.profile(mode).unwrap();
            let syscall = decode_fields(profile, &[0x0f, 0x05], 0, true).unwrap().0;
            let f = flags_for(&syscall, model.flags, None).architectural;
            if mode == 64 {
                assert!(syscall.available);
                assert_eq!((f.effects.read, f.effects.written), (tracked, tracked));
                assert_eq!((f.may_preserve, f.definitely_overwritten), (tracked, 0));
            } else if syscall.available {
                // Processor::profile models legacy protected mode for
                // system-call features. Legacy SYSCALL clears IF.
                assert_eq!(f.may_preserve & IF, 0);
                assert_eq!(f.definitely_overwritten & IF, IF);
            }

            // SYSENTER has no programmable RFLAGS mask.
            let enter = decode_fields(profile, &[0x0f, 0x34], 0, true).unwrap().0;
            if enter.available {
                let f = flags(&enter, None);
                assert_eq!(f.effects.cleared, IF);
                assert_eq!((f.may_preserve, f.definitely_overwritten), (0, IF));
            }
        }
    }
}

#[test]
fn legacy_system_calls_affect_only_if() {
    // AMD APM 24594 rev. 3.36, SYSCALL and SYSRET. Legacy mode has
    // ECX linkage without the long-mode R11 flags image or SFMASK.
    for model in PROCESSORS {
        for mode in [16, 32] {
            let p = model.profile(mode).unwrap();
            for (op, form, access) in [
                (5, SystemOp::Syscall, Access::Write),
                (7, SystemOp::Sysret, Access::Read),
            ] {
                let expected = Effects {
                    cleared: if op == 5 { IF } else { 0 },
                    set: if op == 7 { IF } else { 0 },
                    ..Effects::default()
                };
                for raw in [&[0x0f, op][..], &[0x66, 0x0f, op], &[0x67, 0x0f, op]] {
                    let i = decode_fields(p, raw, 0, true).unwrap().0;
                    assert_eq!(system_op(&i), Some(form));
                    assert_eq!(i.available, model.vendor == Vendor::Amd);
                    assert_eq!(i.effects, expected);
                    let f = flags_for(&i, model.flags, None);
                    assert_eq!(f.architectural.effects, expected);
                    assert_eq!(f.architectural.may_preserve, 0);
                    assert_eq!(f.architectural.definitely_overwritten, IF);
                    assert!(f.observation.is_none());

                    let mut regs = Vec::new();
                    let u = usage(&i, |event| {
                        let Usage::Register(r) = event else {
                            panic!("unexpected memory use")
                        };
                        regs.push((r.register, r.access));
                    })
                    .unwrap();
                    assert_eq!(u.effects, expected);
                    assert_eq!(u.unknown & INVALID_USAGE == 0, i.available);
                    assert_eq!(regs.len(), 3);
                    assert!(regs.contains(&(Register::ECX, access)));
                    assert!(regs.contains(&(Register::CS, Access::Write)));
                    assert!(regs.contains(&(Register::SS, Access::Write)));
                }
                #[cfg(feature = "encode")]
                if model.vendor == Vendor::Amd {
                    assert_eq!(form.build(p, &[]).unwrap().effects, expected);
                }
            }
        }
        // 0F 07 executing in 64-bit code restores flags from R11 even
        // without REX.W. It returns to compatibility mode in that case.
        for raw in [&[15, 7][..], &[0x66, 15, 7], &[0x48, 15, 7]] {
            let i = decode_fields(model.profile(64).unwrap(), raw, 0, true)
                .unwrap()
                .0;
            let f = flags(&i, None);
            assert!(i.available);
            assert_eq!(
                f.effects,
                Effects {
                    written: STATUS | IF | DF | AC,
                    ..Effects::default()
                }
            );
            assert_eq!(
                (f.may_preserve, f.definitely_overwritten),
                (0, f.effects.written)
            );
        }
    }
}

#[test]
fn flag_stack_width_and_privilege() {
    for mode in [16, 32, 64] {
        let mut p = DEFAULT;
        p.mode = mode;
        for override_width in [false, true] {
            let wide = (mode != 16) != override_width;
            let fields = STATUS | DF | IF | if wide { AC } else { 0 };
            for op in [0x9c, 0x9d, 0xcf] {
                let b = [0x66, op];
                let i = decode_fields(p, &b[usize::from(!override_width)..], 0, true)
                    .unwrap()
                    .0;
                let detail = flags(&i, None);
                if op == 0x9c {
                    assert_eq!((i.effects.read, i.effects.written), (fields, 0));
                    assert_eq!(detail.may_preserve, 0);
                } else {
                    assert_eq!((i.effects.read, i.effects.written), (0, fields));
                    assert_eq!(detail.may_preserve, IF);
                    assert_eq!(detail.definitely_overwritten, fields & !IF);
                }
            }
        }
    }
}

#[test]
fn address_calculation_keeps_the_address_without_accessing_memory() {
    for op in [0x8d, 0x8b] {
        let raw = [0x48, op, 0x44, 0x8b, 0x10];
        let i = read(&raw);
        let Operand::Mem(m) = i.operands[1] else {
            panic!()
        };
        assert_eq!(
            (m.base, m.index, m.scale, m.displacement),
            (Register::RBX.id(), Register::RCX.id(), 4, 16)
        );
        assert_eq!(i.effects.reads, if op == 0x8d { 0 } else { 2 });
        assert_eq!(i.effects.writes, 1);
    }
    let i = read(&[0x48, 0x8d, 0x05, 0x34, 0x12, 0, 0]);
    assert!(matches!(i.operands[1], Operand::Mem(m) if m.target == Some(0x123b)));
    assert_eq!((i.effects.reads, i.effects.writes), (0, 1));
}

#[test]
fn integer_zero_results_are_independent_of_equal_source_registers() {
    for op in [0x29, 0x31] {
        for bytes in [
            &[op - 1, 0xe4][..], // AH
            &[0x66, op, 0xc9],   // CX
            &[op, 0xc9],
            &[0x48, op, 0xc9],
            &[0x62, 0xf4, 0x7c, 0x18, op, 0xc9], // NDD separate output
            &[0x62, 0xf4, 0x74, 0x1c, op, 0xc9], // NF and NDD, aliased output
        ] {
            let mut i = read(bytes);
            assert_eq!((i.effects.reads, i.effects.writes), (0, 1), "{bytes:x?}");
            if i.modifiers & NF != 0 {
                assert_eq!(
                    i.effects,
                    varcha_core::Effects {
                        writes: 1,
                        ..Default::default()
                    }
                );
            } else {
                assert_eq!(i.effects.set, PF | ZF);
                assert_eq!(i.effects.undefined, if op == 0x31 { AF } else { 0 });
            }
            let n = i.operands().len();
            i.operands[n - 1] = Register::gpr(2, width(&i)).unwrap().operand();
            assert_eq!(analyze(&i, None).reads, if n == 3 { 6 } else { 3 });
        }
    }
    // AH and AL are distinct. A memory source or a carry input is also significant.
    for b in [&[0x30, 0xe0][..], &[0x33, 0x09], &[0x1b, 0xc9]] {
        assert_eq!(read(b).effects.reads, 3);
    }
}

#[test]
fn vector_zero_results_and_masked_merge() {
    for (bytes, expected) in [
        (&[0x0f, 0x57, 0xc9][..], 0),   // XORPS
        (&[0x66, 0x0f, 0xef, 0xc9], 0), // PXOR
        (&[0x66, 0x0f, 0xe9, 0xc9], 0), // PSUBSW
        (&[0xc5, 0xe8, 0x57, 0xca], 0), // VXORPS
        (&[0xc5, 0xed, 0xf8, 0xca], 0), // VPSUBB
        (&[0x62, 0xf1, 0x6d, 0x4b, 0xf8, 0xca], 1),
        (&[0x62, 0xf1, 0x6d, 0xcb, 0xf8, 0xca], 0),
    ] {
        let mut i = read(bytes);
        assert_eq!((i.effects.reads, i.effects.writes), (expected, 1));
        let n = i.operands().len();
        i.operands[n - 1] = match width(&i) {
            128 => Register::xmm(3),
            256 => Register::ymm(3),
            512 => Register::zmm(3),
            _ => unreachable!(),
        }
        .unwrap()
        .operand();
        assert_eq!(
            analyze(&i, None).reads,
            expected | if n == 3 { 6 } else { 3 }
        );
    }
    // Equal floating-point sources can be NaNs or infinities.
    assert_eq!(read(&[0x0f, 0x5c, 0xc9]).effects.reads, 3);
    assert_eq!(read(&[0xc5, 0xe8, 0x5c, 0xca]).effects.reads, 6);
}

#[test]
fn variable_sar_has_a_constant_clear_on_the_only_defined_update() {
    let i = read(&[0xd3, 0xf8]); // SAR EAX,CL
    let f = flags(&i, None);
    assert_eq!(f.may_preserve, STATUS);
    assert_eq!(f.effects.written, CF | SF | ZF | PF);
    assert_eq!(f.effects.cleared, OF);
    assert_eq!(f.effects.undefined, AF | OF);
    assert_eq!(flags(&i, Some(0)).definitely_overwritten, 0);
    assert_eq!(flags(&i, Some(1)).effects.cleared, OF);
    assert_eq!(flags(&i, Some(2)).effects.undefined, AF | OF);
}

#[test]
fn rotate_through_carry_uses_the_masked_count_for_overflow() {
    // Intel SDM RCL/RCR: only (COUNT & COUNTMASK) == 1 defines OF.
    for (size, ring) in [(8, 9u8), (16, 17)] {
        for mr in [0xd0, 0xd8] {
            let op = if size == 8 { 0xc0 } else { 0xc1 };
            for count in [0, 1, ring, ring + 1, 33, 32 + ring + 1] {
                let b = [0x66, op, mr, count];
                let s = usize::from(size == 8);
                let i = read(&b[s..]);
                let cl = [0x66, op + 0x12, mr];
                let e = analyze(&read(&cl[s..]), Some(count));
                assert_eq!(e, i.effects);
                let flags = (e.read, e.written, e.undefined);
                assert_eq!(
                    flags,
                    match count & 31 {
                        c if c % ring == 0 => (0, 0, 0),
                        1 => (CF, CF | OF, 0),
                        _ => (CF, CF, OF),
                    }
                );
            }
        }
    }
}
