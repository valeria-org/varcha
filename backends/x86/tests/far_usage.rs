//! Nominal same-privilege frames. See Intel SDM 090 vol. 2 and
//! AMD 24594 rev. 3.36, CALL (Far), JMP (Far), RET (Far) and IRET.
use varcha_core::{Instruction, Profile};
use varcha_x86::{Access::*, Register as R, *};

fn trace(i: &Instruction<'_>, stack: u32) -> (UsageSummary, Vec<Usage>) {
    let mut uses = Vec::new();
    let summary = usage_with_stack(i, stack, |u| uses.push(u)).unwrap();
    (summary, uses)
}

fn assert_cs(i: &Instruction<'_>, stack: u32, access: Access, delta: i64) {
    let (summary, events) = trace(i, stack);
    let cs: Vec<_> = events
        .iter()
        .filter_map(|u| match u {
            Usage::Register(r) if r.register == R::CS && r.role == UseRole::Implicit => Some(*r),
            _ => None,
        })
        .collect();
    assert_eq!(
        cs,
        [RegisterUse {
            register: R::CS,
            access,
            role: UseRole::Implicit,
            operand: None,
            zero_extends_to: None
        }]
    );
    assert_eq!(summary.stack_delta, Some(delta));
    let uncertain = if i.mnemonic == "jmp" && i.profile.mode == 64 {
        0
    } else {
        UNKNOWN_STACK | UNKNOWN_REGISTERS | UNKNOWN_MEMORY
    };
    assert_eq!(summary.unknown, uncertain);
    let mut bare = *i;
    bare.mnemonic = "";
    assert_eq!(trace(&bare, stack), (summary, events));
}

#[test]
fn same_level_transfer_selectors() {
    for mode in [16, 32, 64] {
        let p = Profile { mode, ..DEFAULT };
        for stack in if mode == 64 { &[64][..] } else { &[16, 32] } {
            let ins = |b: &'static [u8]| decode_fields(p, b, 0, true).unwrap().0;
            let unit = i64::from(mode.min(32) / 8);
            assert_cs(&ins(&[0xff, 0x18]), *stack, ReadWrite, -2 * unit);
            assert_cs(&ins(&[0xff, 0x28]), *stack, Write, 0);
            assert_cs(&ins(&[0xca, 0xff, 0xff]), *stack, Write, 2 * unit + 65535);
            assert_cs(&ins(&[0xcb]), *stack, Write, 2 * unit);
            assert_cs(
                &ins(&[0xcf]),
                *stack,
                Write,
                if mode == 64 { 5 * unit } else { 3 * unit },
            );
            if mode != 64 {
                assert_cs(
                    &ins(&[0x9a, 1, 2, 3, 4, 5, 6]),
                    *stack,
                    ReadWrite,
                    -2 * unit,
                );
                assert_cs(&ins(&[0xea, 1, 2, 3, 4, 5, 6]), *stack, Write, 0);
                // CS override on the memory pointer reads the *old* selector
                // independently of the jump's replacement of CS.
                let jump = ins(&[0x2e, 0xff, 0x28]);
                assert_cs(&jump, *stack, Write, 0);
                let (_, uses) = trace(&jump, *stack);
                assert!(uses.iter().any(|u| matches!(u, Usage::Register(r)
                    if r.register==R::CS && r.role==UseRole::Segment && r.access==Read)));
            } else {
                assert_cs(&ins(&[0x48, 0xff, 0x18]), *stack, ReadWrite, -16);
                assert_cs(&ins(&[0x48, 0xcf]), *stack, Write, 40);
            }
            for near in [ins(&[0xff, 0x10]), ins(&[0xff, 0x20]), ins(&[0xc3])] {
                let (_, uses) = trace(&near, *stack);
                assert!(
                    !uses
                        .iter()
                        .any(|u| matches!(u,Usage::Register(r) if r.register==R::CS))
                );
            }
        }
    }
}

#[cfg(feature = "encode")]
#[test]
fn typed_transfers_match_decoded_dependencies() {
    for mode in [16, 32, 64] {
        let p = Profile { mode, ..DEFAULT };
        let check = |i: Instruction<'_>| {
            let mut raw = [0; 15];
            let n = encode(&i, 0, &mut raw).unwrap();
            let d = decode_fields(p, &raw[..n], 0, true).unwrap().0;
            assert_eq!(trace(&i, mode), trace(&d, mode));
        };
        if mode != 64 {
            for ptr in [
                FarPointer::new16(0x1234, 0x5678),
                FarPointer::new32(0x5678, 0x12345678),
            ] {
                check(far_call(p, ptr).unwrap());
                check(far_jmp(p, ptr).unwrap());
            }
        }
        let base = R::gpr(3, mode as u16).unwrap();
        for bits in [16u8, 32, 64] {
            if mode != 64 && bits == 64 {
                continue;
            }
            check(retf(p, bits, Some(12)).unwrap());
            for call in [true, false] {
                check(far_indirect(p, call, base.memory(6, u16::from(bits) + 16)).unwrap());
            }
        }
    }
}
