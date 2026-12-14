//! Intel SDM Vol. 2 CMPXCHG8B/CMPXCHG16B and XACQUIRE/XRELEASE,
//! Vol. 3B reserved opcodes. No tested instruction is executed.
use varcha_core::*;
use varcha_x86::*;

fn profile(mode: u32) -> Profile {
    Profile::new(Target::X86, mode).with_options(ALL_FEATURES)
}

fn strict(p: Profile) -> Profile {
    p.with_options(p.options | STRICT_ENCODING)
}

fn read(p: Profile, bytes: &[u8]) -> Instruction<'_> {
    let (i, _) =
        decode_fields(p, bytes, 0x1000, true).unwrap_or_else(|e| panic!("{bytes:02x?}: {e:?}"));
    assert_eq!(i.bytes, bytes);
    i
}

#[cfg(feature = "encode")]
fn bytes(i: &Instruction<'_>) -> Vec<u8> {
    let mut dst = [0; 15];
    let len = encode(i, 0x1000, &mut dst).unwrap();
    assert_eq!(encode(i, 0x1000, &mut []), Err(Error::Capacity(len)));
    dst[..len].to_vec()
}

#[test]
fn memory_width_features_and_hle() {
    for mode in [16, 32, 64] {
        let p = profile(mode);
        for wide in [false, true] {
            if wide && mode != 64 {
                continue;
            }
            let w = if wide { 128 } else { 64 };
            let feature = if wide { CX16 } else { CX8 };
            let name = if wide { "cmpxchg16b" } else { "cmpxchg8b" };
            for prefix in [
                &[][..],
                &[0xf0],
                &[0xf0, 0xf2],
                &[0xf0, 0xf3],
                &[0xf2],
                &[0xf3],
            ] {
                let b = [prefix, if wide { &[0x48] } else { &[] }, &[15, 0xc7, 8]].concat();
                let i = read(p, &b);
                assert_eq!(i.mnemonic, name);
                assert_eq!(width(&i), w);
                assert!(matches!(i.operands(), [Operand::Mem(m)] if m.width==w));
                assert_eq!(
                    i.effects,
                    Effects {
                        reads: 1,
                        writes: 1,
                        written: ZF,
                        ..Effects::default()
                    }
                );
                assert_eq!(i.code, read(strict(p), &b).code);
                assert!(read(p.with_options(feature), &b).available);
                let absent = read(p.with_options(ALL_FEATURES & !feature), &b);
                assert!(!absent.available);
                let d = diagnostics(&i, None).unwrap();
                assert_eq!(d.fault, None);
                assert_eq!(
                    d.lock,
                    if prefix.contains(&0xf0) {
                        LockUse::Allowed
                    } else {
                        LockUse::Absent
                    }
                );
                assert_eq!(
                    d.hle,
                    match (wide, prefix) {
                        (false, [0xf0, 0xf2]) => Some(Hle::Xacquire),
                        (false, [0xf0, 0xf3]) => Some(Hle::Xrelease),
                        _ => None,
                    }
                );
                for n in 0..b.len() {
                    assert_eq!(decode_fields(p, &b[..n], 0, true), Err(Error::Truncated));
                }
                #[cfg(feature = "encode")]
                {
                    assert_eq!(bytes(&i), b);
                    assert_eq!(
                        bytes(&from_code(p, i.code, i.modifiers, i.operands()).unwrap()),
                        b
                    );
                    assert_eq!(encode(&absent, 0, &mut []), Err(Error::Profile));
                }
            }
        }
    }
}

#[test]
fn register_forms_are_structural_only() {
    for mode in [16, 32, 64] {
        let p = profile(mode);
        for op in 0xc8..=0xcf {
            for prefix in [&[][..], &[0xf0], &[0x49], &[0xf0, 0x49]] {
                if mode != 64 && prefix.contains(&0x49) {
                    continue;
                }
                let b = [prefix, &[15, 0xc7, op]].concat();
                let i = read(p, &b);
                assert!(!i.available);
                assert_eq!(decode_fields(strict(p), &b, 0, true), Err(Error::Invalid));
                let d = diagnostics(&i, None).unwrap();
                assert_eq!(d.fault, Some(Exception::InvalidOpcode));
                assert!(d.invalid_operand);
                assert_eq!(
                    d.lock,
                    if prefix.contains(&0xf0) {
                        LockUse::Forbidden
                    } else {
                        LockUse::Absent
                    }
                );
                let high = prefix.contains(&0x49);
                let expected = Register::gpr(
                    (op & 7) + if high { 8 } else { 0 },
                    if high { 64 } else { 32 },
                )
                .unwrap();
                assert_eq!(i.operands(), &[expected.operand()]);
                #[cfg(feature = "encode")]
                assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
            }
        }
    }
    for g in [0, 2] {
        assert_eq!(
            decode_fields(DEFAULT, &[15, 0xc7, g << 3], 0, true),
            Err(Error::Unsupported)
        );
    }
    // Adjacent C7 memory selectors belong to the state and VMX groups.
    for (g, name) in [
        (3, "xrstors"),
        (4, "xsavec"),
        (5, "xsaves"),
        (6, "vmptrld"),
        (7, "vmptrst"),
    ] {
        let b = [15, 0xc7, g << 3];
        let i = decode_fields(DEFAULT, &b, 0, true).unwrap().0;
        assert_eq!(i.mnemonic, name);
        assert!(varcha_x86::is_state(&i));
    }
}

#[test]
fn aliases_are_byte_for_byte_in_legacy_modes_only() {
    for mode in [16, 32, 64] {
        let p = profile(mode);
        for mr in 0..=255 {
            let b = [0x82, mr, 0x58, 0x23, 0, 0, 0, 0x37];
            let mut other = b;
            other[0] = 0x80;
            let (i, f) = decode_fields(p, &b, 0, true).unwrap();
            let (j, g) = decode_fields(p, &other, 0, true).unwrap();
            assert_eq!(f, g);
            assert_eq!(i.operands(), j.operands());
            assert_eq!(i.effects, j.effects);
            assert_eq!(i.advance, j.advance);
            assert_ne!(i.code, j.code);
            assert_eq!(i.available, mode != 64);
            let d = diagnostics(&i, None).unwrap();
            assert_eq!(d.invalid_mode, mode == 64);
            assert_eq!(d.fault, (mode == 64).then_some(Exception::InvalidOpcode));
            assert!(
                flags_for(&i, CpuProfile::Ryzen3900X, None)
                    .observation
                    .is_none()
            );
            if mode == 64 {
                assert_eq!(decode_fields(strict(p), &b, 0, true), Err(Error::Invalid));
                #[cfg(feature = "encode")]
                assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
            } else {
                assert_eq!(read(strict(p), i.bytes).code, i.code);
                #[cfg(feature = "encode")]
                {
                    let output = bytes(&i);
                    assert_eq!(output[0], 0x82);
                    let back = read(p, &output);
                    assert_eq!((back.code, back.operands), (i.code, i.operands));
                }
            }
        }
        let b = [0xf0, 0xf2, 0x82, 8, 0x55];
        let i = read(p, &b);
        assert_eq!(i.available, mode != 64);
        assert_eq!(i.mnemonic, "or");
        #[cfg(feature = "encode")]
        if mode != 64 {
            assert_eq!(bytes(&i), b);
        }
        let r = read(p, &[0xf0, 0x82, 0xd1, 3]);
        assert_eq!(diagnostics(&r, None).unwrap().lock, LockUse::Forbidden);
    }
    for raw in [
        &[0xd5, 0, 0x82, 0, 2][..],
        &[0x62, 0xf4, 0x7c, 8, 0x82, 0, 2],
    ] {
        assert!(decode_fields(DEFAULT, raw, 0, true).is_err());
    }
}

#[test]
fn d6_salc_and_udb_have_different_form_ids() {
    for mode in [16, 32, 64] {
        let p = profile(mode);
        let i = read(p, &[0x66, 0xd6]);
        let trap = mode == 64;
        assert!(i.available);
        assert_eq!(i.code, read(strict(p), &[0xd6]).code);
        assert_eq!(i.mnemonic, if trap { "udb" } else { "salc" });
        assert_eq!(i.flow, if trap { Flow::Trap } else { Flow::Next });
        assert_eq!(
            i.effects,
            Effects {
                read: if trap { 0 } else { CF },
                ..Effects::default()
            }
        );
        assert_eq!(
            diagnostics(&i, None).unwrap().fault,
            trap.then_some(Exception::InvalidOpcode)
        );
        #[cfg(feature = "encode")]
        {
            assert_eq!(bytes(&i), [0xd6]);
            assert!(from_code(profile(if trap { 32 } else { 64 }), i.code, 0, &[]).is_err());
        }
        #[cfg(feature = "asm")]
        {
            let op = if trap { Mnemonic::Udb } else { Mnemonic::Salc };
            let typed = select(p, op, &[], Modifiers::NONE).unwrap();
            assert_eq!(typed.code, i.code);
            assert!(
                select(
                    profile(if trap { 32 } else { 64 }),
                    op,
                    &[],
                    Modifiers::NONE
                )
                .is_err()
            );
        }
    }
    assert_ne!(read(profile(16), &[0xd6]).code, read(DEFAULT, &[0xd6]).code);
    assert!(decode_fields(DEFAULT, &[0xd5, 0, 0xd6], 0, true).is_err());
}

#[cfg(feature = "asm")]
#[test]
fn typed_selection_edits_and_relocation() {
    use Mnemonic::*;
    for (op, w) in [(Cmpxchg8b, 64), (Cmpxchg16b, 128)] {
        let args = [Operand::Mem(Register::RAX.memory(0, w))];
        let i = select(DEFAULT, op, &args, Modifiers::LOCK).unwrap();
        let other = if w == 64 { 128 } else { 64 };
        assert!(exact(&i, &[Operand::Mem(Register::RAX.memory(0, other))]).is_err());
        assert!(exact(&i, &[Register::RAX.operand()]).is_err());
        for hint in [Modifiers::XACQUIRE, Modifiers::XRELEASE] {
            assert!(select(DEFAULT, op, &args, hint).is_err());
            let h = select(DEFAULT, op, &args, hint | Modifiers::LOCK);
            assert_eq!(h.is_ok(), op == Cmpxchg8b);
        }
    }
    assert!(
        select(
            profile(32),
            Cmpxchg16b,
            &[Operand::Mem(Register::EAX.memory(0, 128))],
            Modifiers::NONE
        )
        .is_err()
    );
    let rip = read(DEFAULT, &[0xf0, 0x48, 15, 0xc7, 13, 7, 0, 0, 0]);
    assert!(matches!(rip.operands[0],Operand::Mem(m) if m.target==Some(0x1010)));
    let mut output = [0; 9];
    assert_eq!(encode(&rip, 0x1007, &mut output), Ok(9));
    assert_eq!(output, [0xf0, 0x48, 15, 0xc7, 13, 0, 0, 0, 0]);
}

#[cfg(all(feature = "asm", feature = "format"))]
mod llvm;

#[cfg(all(feature = "asm", feature = "format"))]
#[test]
#[ignore = "Requires llvm-mc with APX support on PATH"]
fn llvm_canonical_address_forms() {
    let mut source = Vec::new();
    for lock in ["", "lock "] {
        for (name, size) in [("cmpxchg8b", "qword"), ("cmpxchg16b", "xmmword")] {
            for addr in [
                "rax",
                "r9+r10*2+16",
                "r20+r21*2+16",
                "r8d+ecx*4-128",
                "r13+4096",
            ] {
                source.push(format!("{lock}{name} {size} ptr [{addr}]"));
            }
        }
    }
    let raw = llvm::assemble(&source, Syntax::Intel);
    for syntax in [Syntax::Intel, Syntax::Gas] {
        let mut lines = Vec::new();
        let mut reordered = 0;
        for b in &raw {
            let i = read(DEFAULT, b);
            let mut canonical = b.clone();
            if canonical.starts_with(&[0x67, 0xf0]) {
                // LLVM puts the address override first. Varcha follows
                // the iced order with LOCK before the address override.
                canonical.swap(0, 1);
                reordered += 1;
            }
            assert_eq!(bytes(&i), canonical);
            assert_eq!(read(DEFAULT, &canonical).operands, i.operands);
            let mut s = String::new();
            format(&i, syntax, &mut s).unwrap();
            lines.push(s);
        }
        assert_eq!(reordered, 2);
        assert_eq!(llvm::assemble(&lines, syntax), raw);
    }
}

// A fixed denominator independent of decoded lengths. Sample every ModRM
// field (all /1 fields for the wide pair) and one no-base SIB. Deliberately
// distinguish an encoding violation from a defined trapping instruction.
#[test]
fn structural_alias_matrix() {
    let mut count = 0;
    for mode in [16, 32, 64] {
        let p = profile(mode);
        for rex in core::iter::once(0).chain((0x40..=0x4f).filter(|_| mode == 64)) {
            for mask in 0..8 {
                let mut prefix = Vec::new();
                let lock = mask & 1 != 0;
                let small = (mode == 16 && mask & 4 == 0) || (mode == 32 && mask & 4 != 0);
                if lock {
                    prefix.push(0xf0);
                }
                if mask & 2 != 0 {
                    prefix.push(0x66);
                }
                if mask & 4 != 0 {
                    prefix.push(0x67);
                }
                if rex != 0 {
                    prefix.push(rex);
                }
                for selector in 0..=288 {
                    let mut data = prefix.clone();
                    let alias = selector < 256;
                    let wide = (256..288).contains(&selector);
                    let mr = if alias {
                        selector as u8
                    } else {
                        let n = selector - 256;
                        ((n >> 3) << 6 | 8 | (n & 7)) as u8
                    };
                    let memory = (alias || wide) && mr < 0xc0;
                    let can_lock = memory && (wide || mr & 0x38 != 0x38);
                    if wide {
                        data.extend([15, 0xc7]);
                    } else {
                        data.push(if alias { 0x82 } else { 0xd6 });
                    }
                    let op_at = data.len() - 1;
                    if alias || wide {
                        data.push(mr);
                    }
                    if memory {
                        let sib = !small && mr & 7 == 4;
                        if sib {
                            data.push(0xad);
                        }
                        let displacement = match mr >> 6 {
                            1 => 1,
                            2 if small => 2,
                            2 => 4,
                            _ if small && mr & 7 == 6 => 2,
                            _ if !small && (mr & 7 == 5 || sib) => 4,
                            _ => 0,
                        };
                        data.extend_from_slice(&[0x01, 0x02, 0x03, 0x04][..displacement]);
                    }
                    if alias {
                        data.push(0xf1);
                    }
                    let (i, f) = decode_fields(p, &data, 0, true)
                        .unwrap_or_else(|e| panic!("{mode} {data:02x?} {e:?}"));
                    assert_eq!(i.bytes, data);
                    assert_eq!(f.opcode.offset as usize, op_at);
                    assert_eq!(f.modrm.is_some(), alias || wide);
                    assert_eq!(f.immediate.is_some(), alias);
                    let d = diagnostics(&i, Some(3)).unwrap();
                    let bad_mode = alias && mode == 64;
                    let bad_operand = wide && !memory;
                    let invalid = bad_mode || bad_operand || (lock && !can_lock);
                    let udb = !alias && !wide && mode == 64;
                    assert_eq!(d.invalid_mode, bad_mode);
                    assert_eq!(d.invalid_operand, bad_operand);
                    assert_eq!(
                        d.lock,
                        if !lock {
                            LockUse::Absent
                        } else if can_lock {
                            LockUse::Allowed
                        } else {
                            LockUse::Forbidden
                        },
                        "{mode} {data:02x?}"
                    );
                    assert_eq!(
                        d.fault,
                        (invalid || udb).then_some(Exception::InvalidOpcode)
                    );
                    assert_eq!(i.available, !invalid);
                    if alias {
                        assert_eq!(i.operands[1], Operand::Imm(0xf1));
                        assert_eq!(width(&i), 8);
                    } else if wide {
                        assert_eq!(width(&i), if rex & 8 == 0 { 64 } else { 128 });
                    } else {
                        assert_eq!(i.mnemonic, if udb { "udb" } else { "salc" });
                    }
                    let check = decode_fields(strict(p), &data, 0, true);
                    if invalid {
                        assert_eq!(check, Err(Error::Invalid), "{mode} {data:02x?}");
                        #[cfg(feature = "encode")]
                        assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
                    } else {
                        assert_eq!(check.unwrap().0.code, i.code);
                    }
                    count += 1;
                }
            }
        }
    }
    assert_eq!(count, 43_928);
}
