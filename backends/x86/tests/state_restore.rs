//! Public usage and flow checks against the state transitions in USAGE.md.
//! Instruction bytes are inputs only.
use varcha_core::{Flow, Operand, Profile};
use varcha_x86::{Register as R, *};

#[test]
fn xabort_fallthrough_and_rollback_preserve_the_immediate() {
    // Intel SDM Vol. 2D XABORT, and DynamoRIO 11.3.0 OP_xabort.
    for mode in [16, 32, 64] {
        let p = Profile { mode, ..DEFAULT };
        let decoder = CompactDecoder::new(p).unwrap();
        for status in 0..=u8::MAX {
            let raw = [0xc6, 0xf8, status];
            let mut i = decode_fields(p, &raw, 0, true).unwrap().0;
            assert_eq!(i.mnemonic, "xabort");
            assert_eq!(i.flow, Flow::Conditional);
            assert_eq!(i.operands(), [Operand::Imm(status.into())]);
            assert_eq!((i.effects.reads, i.effects.writes), (1, 0));
            assert!(!is_xbegin(&i));
            let view = decoder.decode(&raw, 0, true).unwrap();
            assert_eq!(view.expand(), i);
            assert_eq!(view.flow(), Flow::Conditional);
            let summary = decode_summary(p, &raw, 0, 17, true).unwrap();
            assert_eq!(summary.flow, Flow::Conditional);
            assert_eq!(summary, view.summary(17));
            i.mnemonic = "";
            let mut events = Vec::new();
            let result = usage(&i, |u| events.push(u)).unwrap();
            assert_eq!(result.effects, i.effects);
            assert_eq!(result.stack_delta, None);
            assert_eq!(
                result.unknown,
                UNKNOWN_REGISTERS | UNKNOWN_CONDITION | UNKNOWN_STACK
            );
            assert_eq!(
                events,
                [Usage::Register(RegisterUse {
                    register: R::EAX,
                    access: Access::ConditionalWrite,
                    role: UseRole::Implicit,
                    operand: None,
                    zero_extends_to: (mode == 64).then_some(R::RAX),
                })]
            );
        }
    }
}

#[test]
fn rsm_restores_visible_registers_without_a_pop() {
    // Intel SDM Vol. 3C Tables 32-1 and 32-3. QEMU 10.2.0 helper_rsm
    // loads GPRs from the system-management save area, including (E/R)SP.
    for (mode, stack) in [(16, 16), (16, 32), (32, 16), (32, 32), (64, 64)] {
        let p = Profile { mode, ..DEFAULT };
        let raw = [0x0f, 0xaa];
        let mut i = decode_fields(p, &raw, 0, true).unwrap().0;
        assert_eq!((i.mnemonic, i.flow), ("rsm", Flow::Return));
        assert!(i.operands().is_empty());
        i.mnemonic = "";
        let mut restored = Vec::new();
        let s = usage_with_stack(&i, stack, |u| {
            let Usage::Register(r) = u else {
                panic!("unexpected stack slot")
            };
            assert_eq!((r.role, r.access), (UseRole::Implicit, Access::Write));
            assert_eq!((r.operand, r.zero_extends_to), (None, None));
            restored.push(r.register);
        })
        .unwrap();
        assert_eq!(s.stack_delta, None);
        assert_eq!(
            s.unknown,
            UNKNOWN_REGISTERS | UNKNOWN_MEMORY | UNKNOWN_STACK
        );
        let count = if mode == 64 { 16 } else { 8 };
        for n in 0..count {
            assert!(restored.contains(&R::gpr(n, if mode == 64 { 64 } else { 32 }).unwrap()));
        }
        for r in [R::ES, R::CS, R::SS, R::DS, R::FS, R::GS] {
            assert!(restored.contains(&r));
        }
        assert_eq!(restored.len(), usize::from(count) + 6);
    }
}

#[test]
fn nominal_effects_survive_unavailability_but_not_early_aliases() {
    let no_features = DEFAULT.with_extensions(0);
    for raw in [&[0xc6, 0xf8, 0x5a][..], &[0x0f, 0xaa]] {
        let i = decode_fields(no_features, raw, 0, true).unwrap().0;
        assert!(!i.available);
        let s = usage(&i, |_| {}).unwrap();
        assert_ne!(s.unknown & INVALID_USAGE, 0);
        assert_eq!(s.stack_delta, None);
    }
    let p = Profile {
        mode: 16,
        ..DEFAULT
    }
    .with_extensions_2(EARLY_MOV_IMM);
    let i = decode_fields(p, &[0xc6, 0xf8, 0x5a], 0, true).unwrap().0;
    assert_eq!((i.mnemonic, i.flow), ("mov", Flow::Next));
    assert_eq!(usage(&i, |_| {}).unwrap().stack_delta, Some(0));
}
