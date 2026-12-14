//! Address dependencies of checked constructions, using static bytes only.
use varcha_core::{Instruction, Profile};
use varcha_x86::{Register as R, *};

fn read(mode: u32, bytes: &[u8]) -> Instruction<'_> {
    let p = Profile {
        mode,
        extensions_hi: DEFAULT.extensions_hi | MPX,
        ..DEFAULT
    };
    let (i, _) = decode_fields(p, bytes, 0x1000, true).unwrap();
    assert!(i.available, "{i:?}");
    assert_eq!(i.bytes, bytes);
    i
}

fn uses(i: &Instruction<'_>, stack: u32) -> (UsageSummary, Vec<Usage>) {
    let mut list = Vec::new();
    let summary = usage_with_stack(i, stack, |u| list.push(u)).unwrap();
    (summary, list)
}

// Every ordinary address below must survive construction, canonical
// encoding and a new decode with the same register dependencies.
fn inspect(i: &Instruction<'_>, stack: u32) -> (UsageSummary, Vec<Usage>) {
    let result = uses(i, stack);
    #[cfg(feature = "encode")]
    {
        let fresh = from_code(i.profile, i.code, i.modifiers, i.operands()).unwrap();
        assert_eq!(uses(&fresh, stack), result);
        let mut raw = [0; 15];
        let n = encode(&fresh, i.ip, &mut raw).unwrap();
        let reread = read(i.profile.mode, &raw[..n]);
        assert_eq!(uses(&reread, stack), result);
    }
    result
}

fn memory(list: &[Usage], role: UseRole) -> MemoryUse {
    let mut iter = list.iter().filter_map(|u| match u {
        Usage::Memory(m) if m.role == role => Some(*m),
        _ => None,
    });
    let event = iter.next().unwrap();
    assert_eq!(iter.next(), None);
    event
}

fn dependency(list: &[Usage], role: UseRole, access: Access, r: R) -> bool {
    list.iter()
        .any(|u| matches!(u, Usage::Register(v) if (v.role,v.access,v.register)==(role,access,r)))
}

#[test]
fn xlat_uses_address_width_and_unsigned_al() {
    for (mode, address) in [(16, 16), (16, 32), (32, 16), (32, 32), (64, 32), (64, 64)] {
        for fs in [false, true] {
            let mut raw = Vec::new();
            if mode != u32::from(address) {
                raw.push(0x67);
            }
            if fs {
                raw.push(0x64);
            }
            raw.push(0xd7);
            let (_, list) = inspect(&read(mode, &raw), mode);
            let m = memory(&list, UseRole::Operand);
            let base = R::gpr(3, address).unwrap();
            let seg = if fs { R::FS } else { R::DS };
            assert_eq!(m.access, Access::Read);
            assert!(dependency(&list, UseRole::AddressBase, Access::Read, base));
            assert!(dependency(
                &list,
                UseRole::AddressIndex,
                Access::Read,
                R::AL
            ));
            assert!(dependency(&list, UseRole::Implicit, Access::Write, R::AL));
            assert_eq!(
                m.virtual_address(0, |r, _, _| {
                    if r == base {
                        Some(u64::MAX - 127)
                    } else if r == R::AL {
                        Some(0x12ff)
                    } else if r == seg {
                        Some(0x30000)
                    } else {
                        None
                    }
                }),
                Ok(0x3007f)
            );
        }
    }
}

#[test]
fn mib_pointer_never_contributes_to_address() {
    for (mode, override_) in [(16, true), (32, false), (64, false), (64, true)] {
        let bits = if mode == 64 { 64 } else { 32 };
        let base = R::gpr(5, bits).unwrap();
        let pointer = R::gpr(6, bits).unwrap();
        for op in [0x1a, 0x1b] {
            for has_pointer in [false, true] {
                let mut raw = Vec::new();
                if override_ {
                    raw.push(0x67);
                }
                raw.extend([0x0f, op, 0x44, if has_pointer { 0xf5 } else { 0xe5 }, 0x10]);
                let (summary, list) = inspect(&read(mode, &raw), mode);
                assert_ne!(summary.unknown & UNKNOWN_MEMORY, 0);
                assert_eq!(
                    dependency(&list, UseRole::AddressIndex, Access::Read, pointer),
                    has_pointer
                );
                let m = memory(&list, UseRole::Operand);
                assert_eq!(m.address_bits as u16, bits);
                assert_eq!(m.access, Access::Address);
                assert_eq!(m.memory, base.memory(16, 0));
                assert_eq!(
                    m.virtual_address(0, |r, _, _| {
                        if r == base {
                            Some(0x104)
                        } else if r == R::SS {
                            Some(0x20000)
                        } else {
                            None
                        }
                    }),
                    Ok(0x20114)
                );
            }
        }
    }
}

#[test]
fn explicit_and_implicit_stack_addresses() {
    // Explicit FS override only applies to the destination or source.
    // The address and slot widths vary independently of the stack width.
    for mode in [16, 32] {
        for address in [16, 32] {
            for operand in [16, 32] {
                for stack in [16, 32] {
                    let sp = R::gpr(4, stack as u16).unwrap();
                    for pop in [false, true] {
                        let mut raw = vec![0x64];
                        if mode != address {
                            raw.push(0x67);
                        }
                        if mode != operand {
                            raw.push(0x66);
                        }
                        raw.push(if pop { 0x8f } else { 0xff });
                        if address == 16 {
                            raw.push(if pop { 0x42 } else { 0x72 }); // [bp+si+16]
                        } else {
                            raw.extend([if pop { 0x44 } else { 0x74 }, 0x24]); // [esp+16]
                        }
                        raw.push(0x10);
                        let (summary, list) = inspect(&read(mode, &raw), stack);
                        let stride = i64::from(operand / 8);
                        let adjusted = pop && address == 32;
                        assert_eq!(
                            summary.stack_delta,
                            Some(if pop { stride } else { -stride })
                        );
                        assert_eq!(
                            summary.unknown & UNKNOWN_MEMORY != 0,
                            adjusted && stack == 16
                        );
                        let m = memory(&list, UseRole::Operand);
                        assert_eq!(m.access, if pop { Access::Write } else { Access::Read });
                        assert_eq!(m.segment, Some(R::FS));
                        assert_eq!(
                            m.memory.displacement,
                            16 + if adjusted { stride } else { 0 }
                        );
                        let slot = memory(&list, UseRole::Stack);
                        assert_eq!(slot.segment, Some(R::SS));
                        assert_eq!(slot.access, if pop { Access::Read } else { Access::Write });
                        assert_eq!(
                            slot.memory,
                            sp.memory(if pop { 0 } else { -stride }, operand as u16)
                        );
                        let read = |r, _, _| match r {
                            R::SP | R::ESP => Some(0x1000),
                            R::BP | R::SI => Some(0x800),
                            R::FS => Some(0x80000),
                            R::SS => Some(0x20000),
                            _ => None,
                        };
                        assert_eq!(
                            m.virtual_address(0, read),
                            Ok(0x81010 + if adjusted { stride as u64 } else { 0 })
                        );
                        assert_eq!(
                            slot.virtual_address(0, read),
                            Ok(0x21000 - if pop { 0 } else { stride as u64 })
                        );
                    }
                }
            }
        }
    }
}
// Extended SIB register numbers with low bits 4 and 5 are distinct
// from ESP and EBP. Verify the bytes separately with LLVM MC.
const MOV: &[(&str, &[u8], u8, u8)] = &[
    (
        "[r20d+r21d*4+32]",
        &[0x67, 0xd5, 0x30, 0x8b, 0x44, 0xac, 0x20],
        20,
        21,
    ),
    (
        "[r13+r20*4+32]",
        &[0xd5, 0x21, 0x8b, 0x44, 0xa5, 0x20],
        13,
        20,
    ),
    ("[r12+r13*4+32]", &[0x43, 0x8b, 0x44, 0xac, 0x20], 12, 13),
    (
        "[r29+r28*4+32]",
        &[0xd5, 0x33, 0x8b, 0x44, 0xa5, 0x20],
        29,
        28,
    ),
    (
        "[rsp+r29*4+32]",
        &[0xd5, 0x22, 0x8b, 0x44, 0xac, 0x20],
        4,
        29,
    ),
    (
        "[rbp+r28*4+32]",
        &[0xd5, 0x22, 0x8b, 0x44, 0xa5, 0x20],
        5,
        28,
    ),
];
const POP: &[(&str, &[u8], u8)] = &[
    ("[r20+16]", &[0xd5, 0x10, 0x8f, 0x44, 0x24, 0x10], 20),
    ("[r28d+16]", &[0x67, 0xd5, 0x11, 0x8f, 0x44, 0x24, 0x10], 28),
    ("[r12+16]", &[0x41, 0x8f, 0x44, 0x24, 0x10], 12),
    ("[rsp+16]", &[0x8f, 0x44, 0x24, 0x10], 4),
];

#[test]
fn extended_registers_are_not_stack_aliases() {
    for &(_, raw, base, index) in MOV {
        let (_, list) = inspect(&read(64, raw), 64);
        let m = memory(&list, UseRole::Operand);
        let bits = if raw[0] == 0x67 { 32 } else { 64 };
        let seg = if matches!(base, 4 | 5) { R::SS } else { R::DS };
        let b = R::gpr(base, bits).unwrap();
        let x = R::gpr(index, bits).unwrap();
        assert_eq!(
            (m.memory.base, m.memory.index, m.segment),
            (b.id(), x.id(), Some(seg))
        );
        assert_eq!(
            m.virtual_address(0, |r, _, _| {
                if r == b {
                    Some(3)
                } else if r == x {
                    Some(5)
                } else if r == seg {
                    Some(0)
                } else {
                    None
                }
            }),
            Ok(55)
        );
    }
    for &(_, raw, base) in POP {
        let (_, list) = inspect(&read(64, raw), 64);
        let m = memory(&list, UseRole::Operand);
        let b = R::gpr(base, if raw[0] == 0x67 { 32 } else { 64 }).unwrap();
        assert_eq!(m.segment, Some(if base == 4 { R::SS } else { R::DS }));
        assert_eq!(m.memory, b.memory(if base == 4 { 24 } else { 16 }, 64));
    }
}

mod llvm;
#[test]
#[ignore = "Requires llvm-mc with APX support on PATH"]
fn llvm_sib_bytes() {
    let source = MOV
        .iter()
        .map(|(expr, ..)| format!("mov eax, dword ptr {expr}"))
        .chain(POP.iter().map(|(expr, ..)| format!("pop qword ptr {expr}")))
        .collect::<Vec<_>>();
    let actual = llvm::assemble(&source, varcha_core::Syntax::Intel);
    let expected = MOV
        .iter()
        .map(|t| t.1)
        .chain(POP.iter().map(|t| t.1))
        .collect::<Vec<_>>();
    assert_eq!(actual, expected);
}

#[test]
fn no_index_retains_ignored_scale() {
    for mode in [32, 64] {
        let (_, list) = inspect(&read(mode, &[0x8b, 0x44, 0xe4, 0x10]), mode);
        let m = memory(&list, UseRole::Operand);
        assert_eq!(
            (m.memory.index, m.memory.scale, m.segment),
            (0, 8, Some(R::SS))
        );
        let base = R::gpr(4, mode as u16).unwrap();
        assert_eq!(
            m.effective_address(0, |r, _, _| (r == base).then_some(16)),
            Ok(32)
        );
    }
}

#[cfg(feature = "encode")]
#[test]
fn checked_word_pairs_keep_original_operand_and_report_encoded_roles() {
    for mode in [16, 32] {
        let p = Profile { mode, ..DEFAULT };
        for (base, index) in [
            (R::SI.id(), R::BP.id()),
            (R::DI.id(), R::BX.id()),
            (0, R::SI.id()),
            (0, R::BP.id()),
        ] {
            let input = varcha_core::Operand::Mem(varcha_core::Memory {
                base,
                index,
                width: 16,
                ..Default::default()
            });
            let i = mov(p, R::AX.operand(), input).unwrap();
            let list = uses(&i, mode);
            let mut out = [0; 15];
            let n = encode(&i, 0, &mut out).unwrap();
            let canonical = read(mode, &out[..n]);
            assert_eq!(i.operands[1], input);
            assert_eq!(list, uses(&canonical, mode));
            let m = memory(&list.1, UseRole::Operand);
            assert_eq!(
                (m.memory.base, m.memory.index, m.memory.scale),
                (index, base, 1)
            );
            assert_eq!(
                m.segment,
                Some(if index == R::BP.id() { R::SS } else { R::DS })
            );
        }
    }
}
