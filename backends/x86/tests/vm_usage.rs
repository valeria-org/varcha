//! Static byte fixtures only. The source of each register set is in USAGE.md.
use varcha_core::{Flow, Profile};
use varcha_x86::{Register as R, *};

const TRANSFERS: [(&[u8], &str); 11] = [
    (&[0x0f, 0x01, 0xc1], "vmcall"),
    (&[0x0f, 0x01, 0xc2], "vmlaunch"),
    (&[0x0f, 0x01, 0xc3], "vmresume"),
    (&[0x0f, 0x01, 0xd8], "vmrun"),
    (&[0x67, 0x0f, 0x01, 0xd8], "vmrun"),
    (&[0x0f, 0x01, 0xd9], "vmmcall"),
    (&[0xf2, 0x0f, 0x01, 0xd9], "vmgexit"),
    (&[0xf3, 0x0f, 0x01, 0xd9], "vmgexit"),
    (&[0x66, 0x0f, 0x01, 0xcc], "tdcall"),
    (&[0x66, 0x0f, 0x01, 0xcd], "seamret"),
    (&[0x66, 0x0f, 0x01, 0xcf], "seamcall"),
];

const PARTIAL: u32 = UNKNOWN_REGISTERS | UNKNOWN_MEMORY | UNKNOWN_STACK | UNKNOWN_CONDITION;

#[test]
fn transfer_state_is_independent_of_stack_address_size() {
    for (mode, stack) in [(16, 16), (16, 32), (32, 16), (32, 32), (64, 64)] {
        let p = Profile { mode, ..DEFAULT };
        let (ax, sp) = if mode == 64 {
            (R::RAX, R::RSP)
        } else {
            (R::EAX, R::ESP)
        };
        for (raw, name) in TRANSFERS {
            let mut i = decode_fields(p, raw, 0, true).unwrap().0;
            assert_eq!(i.mnemonic, name);
            assert_eq!(
                i.flow,
                if name == "seamret" {
                    Flow::Return
                } else {
                    Flow::Call
                }
            );
            assert!(i.operands().is_empty());
            let invalid = mode != 64 && matches!(name, "seamcall" | "seamret");
            assert_eq!(i.available, !invalid);
            let mut expected = Vec::new();
            match name {
                // Intel SDM Vol. 3C 27.3.2.2-3, VM entry may fail.
                "vmlaunch" | "vmresume" => {
                    for r in [sp, R::ES, R::CS, R::SS, R::DS, R::FS, R::GS] {
                        expected.push((r, Access::ConditionalWrite));
                    }
                }
                // AMD APM Vol. 2 15.5, address input vs saved host state.
                "vmrun" => {
                    let pointer = match (mode, raw[0]) {
                        (16, 0x0f) | (32, 0x67) => R::AX,
                        (64, 0x0f) => R::RAX,
                        _ => R::EAX,
                    };
                    if pointer != ax {
                        expected.push((pointer, Access::Read));
                    }
                    for r in [ax, sp, R::ES, R::CS, R::SS, R::DS] {
                        expected.push((r, Access::ReadConditionalWrite));
                    }
                }
                "seamcall" => expected.push((R::RAX, Access::Read)),
                _ => {}
            }
            i.mnemonic = "";
            let mut events = Vec::new();
            let s = usage_with_stack(&i, stack, |u| {
                let Usage::Register(r) = u else {
                    panic!("unexpected memory event for {name}")
                };
                assert_eq!(
                    (r.role, r.operand, r.zero_extends_to),
                    (UseRole::Implicit, None, None)
                );
                events.push((r.register, r.access));
            })
            .unwrap();
            assert_eq!(s.effects, i.effects);
            assert_eq!(s.stack_delta, None);
            assert_eq!(s.unknown, PARTIAL | if invalid { INVALID_USAGE } else { 0 });
            assert_eq!(events, expected, "{mode}/{stack} {name} {raw:x?}");
        }
    }
}

#[test]
fn unavailable_transfers_still_have_nominal_state() {
    let disabled = DEFAULT.with_options(0).with_extensions_hi(0);
    for (raw, name) in TRANSFERS {
        let i = decode_fields(disabled, raw, 0, true).unwrap().0;
        assert_eq!(i.mnemonic, name);
        assert!(!i.available);
        let mut events = Vec::new();
        let s = usage(&i, |u| events.push(u)).unwrap();
        assert_eq!(s.unknown, PARTIAL | INVALID_USAGE);
        assert_eq!(s.stack_delta, None);
        let normal = decode_fields(DEFAULT, raw, 0, true).unwrap().0;
        let mut nominal = Vec::new();
        usage(&normal, |u| nominal.push(u)).unwrap();
        assert_eq!(events, nominal);
    }
}

#[test]
fn unrelated_system_operations_keep_a_zero_delta() {
    // VMLOAD and VMSAVE handle additional state outside VMRUN's register set.
    for (mode, stack) in [(16, 16), (16, 32), (32, 16), (32, 32), (64, 64)] {
        let p = Profile { mode, ..DEFAULT };
        for (op, name) in [
            (0xda, "vmload"),
            (0xdb, "vmsave"),
            (0xd4, "vmfunc"),
            (0xc4, "vmxoff"),
        ] {
            let raw = [0x0f, 0x01, op];
            let i = decode_fields(p, &raw, 0, true).unwrap().0;
            assert_eq!(i.mnemonic, name);
            let s = usage_with_stack(&i, stack, |_| {}).unwrap();
            assert_eq!(s.stack_delta, Some(0));
            assert_eq!(s.unknown & UNKNOWN_STACK, 0);
        }
    }
}
