//! Operand-sensitive dependencies and architectural flag boundaries.
use varcha_core::{Instruction, Operand};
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
fn flag_stack_width_and_privilege() {
    for mode in [16, 32, 64] {
        let mut p = DEFAULT;
        p.mode = mode;
        for override_width in [false, true] {
            let wide = (mode != 16) != override_width;
            let fields = STATUS | DF | IF | if wide { AC } else { 0 };
            for op in [0x9c, 0x9d] {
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
