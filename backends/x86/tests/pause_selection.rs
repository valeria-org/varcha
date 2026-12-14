//! Prefix-qualified primary 90..97. Static instruction bytes only.
#![cfg(feature = "asm")]
mod llvm;
use varcha_core::{Error, Memory, Operand, Profile, Syntax};
use varcha_x86::{
    Mnemonic::{Nop, Xchg},
    Modifiers as M, Register as R, *,
};

fn no_pause(p: Profile) -> Profile {
    p.with_extensions_hi(p.extensions_hi | NO_PAUSE)
}

fn gpr(index: u8, bits: u16) -> Operand<'static> {
    R::gpr(index, bits).unwrap().operand()
}

fn check(p: Profile, op: Mnemonic, args: &[Operand<'_>], flags: M, raw: &[u8]) {
    let selected = select(p, op, args, flags).unwrap();
    let mut out = [0; 15];
    let len = encode(&selected, 0, &mut out).unwrap();
    assert_eq!(&out[..len], raw);
    let read = decode_fields(p, raw, 0, true).unwrap().0;
    assert_eq!(read.bytes, raw);
    assert_eq!(read.mnemonic, selected.mnemonic);
    assert_eq!(read.operands(), selected.operands());
    assert_eq!(read.effects, selected.effects);
    assert_eq!(
        (read.code, read.modifiers),
        (selected.code, selected.modifiers)
    );
    assert!(read.available);
}

#[test]
fn short_exchange_and_nop_prefixes_keep_the_selected_operation() {
    let mut accepted = [0, 0];
    let mut rejected = [0, 0];
    for mode in [16, 32, 64] {
        let p = Profile { mode, ..DEFAULT };
        for p in [p, no_pause(p)] {
            let pause_enabled = p.extensions_hi & NO_PAUSE == 0;
            for p in [p, p.with_options(p.options | STRICT_ENCODING)] {
                for (flags, prefix) in [(M::REP, 0xf3), (M::REPNE, 0xf2)] {
                    if pause_enabled && flags == M::REP {
                        assert_eq!(select(p, Nop, &[], flags), Err(Error::Operand));
                        rejected[0] += 1;
                    } else {
                        check(p, Nop, &[], flags, &[prefix, 0x90]);
                        accepted[0] += 1;
                    }
                    for width in [16, 32, 64] {
                        if width == 64 && mode != 64 {
                            continue;
                        }
                        for index in 1..if mode == 64 { 32 } else { 8 } {
                            let acc = gpr(0, width);
                            let other = gpr(index, width);
                            let mut raw = Vec::new();
                            if (mode == 16 && width == 32) || (mode != 16 && width == 16) {
                                raw.push(0x66);
                            }
                            raw.push(prefix);
                            let w = if width == 64 { 8 } else { 0 };
                            if index >= 16 {
                                raw.extend([0xd5, 0x10 | w | ((index >> 3) & 1)]);
                            } else if w != 0 || index >= 8 {
                                raw.push(0x40 | w | (index >> 3));
                            }
                            raw.push(0x90 | (index & 7));
                            for args in [[acc, other], [other, acc]] {
                                // F3 with a low opcode of 90 selects PAUSE, with
                                // any REX or REX2 payload.
                                if flags == M::REP && index % 8 == 0 && pause_enabled {
                                    assert_eq!(select(p, Xchg, &args, flags), Err(Error::Operand));
                                    rejected[1] += 1;
                                } else {
                                    check(p, Xchg, &args, flags, &raw);
                                    accepted[1] += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!((accepted, rejected), ([18, 1900], [6, 36]));
}

#[test]
fn prefix_controls_stay_local_to_the_short_forms() {
    let p = no_pause(DEFAULT);
    let m = Operand::Mem(Memory {
        base: R::RAX.id(),
        scale: 1,
        width: 32,
        ..Memory::default()
    });
    for flags in [M::REP, M::REPNE] {
        for args in [
            [m, gpr(0, 32)],
            [gpr(0, 32), m],
            [gpr(1, 32), gpr(2, 32)],
            [gpr(0, 32), gpr(0, 32)],
            [gpr(0, 8), gpr(1, 8)],
        ] {
            assert_eq!(select(p, Xchg, &args, flags), Err(Error::Operand));
        }
        assert_eq!(select(p, Nop, &[m], flags), Err(Error::Operand));
        assert_eq!(select(p, Mnemonic::Pause, &[], flags), Err(Error::Operand));
        for other in [
            M::LOCK,
            M::REP | M::REPNE,
            M::XACQUIRE,
            M::XRELEASE,
            M::ADDRESS_OVERRIDE,
            M::OPERAND_OVERRIDE,
        ] {
            assert!(select(p, Nop, &[], flags | other).is_err());
            assert!(select(p, Xchg, &[gpr(0, 32), gpr(8, 32)], flags | other).is_err());
        }
    }
    check(DEFAULT, Mnemonic::Pause, &[], M::NONE, &[0xf3, 0x90]);
    check(
        DEFAULT,
        Xchg,
        &[gpr(8, 32), gpr(0, 32)],
        M::NONE,
        &[0x41, 0x90],
    );
}

#[test]
fn rex2_pause_has_its_own_form_and_no_pause_keeps_xchg() {
    let old = no_pause(DEFAULT);
    let (eax, r16) = (gpr(0, 32), gpr(16, 32));
    // Selection adds no redundant REX2. The decoded form rebuilds by ID.
    check(DEFAULT, Mnemonic::Pause, &[], M::NONE, &[0xf3, 0x90]);
    for payload in [0, 0x01, 0x08, 0x10, 0x11, 0x7f] {
        let raw = [0xf3, 0xd5, payload, 0x90];
        let read = decode_fields(DEFAULT, &raw, 0, true).unwrap().0;
        assert_eq!(
            (read.mnemonic, read.code, read.modifiers),
            ("pause", 0x10_6390, REX2)
        );
        let built = from_code(DEFAULT, read.code, read.modifiers, &[]).unwrap();
        let mut out = [0; 15];
        let len = encode(&built, 0, &mut out).unwrap();
        assert_eq!(&out[..len], [0xf3, 0xd5, 0, 0x90]);
        assert_eq!(
            from_code(old, read.code, read.modifiers, &[]).map(|i| i.code),
            Err(Error::Profile)
        );
    }
    // F3 REX2 90 is PAUSE by default, so a REP request on XCHG with R16
    // or R24 is refused there and kept under NO_PAUSE.
    for args in [[eax, r16], [r16, eax]] {
        assert_eq!(select(DEFAULT, Xchg, &args, M::REP), Err(Error::Operand));
        check(old, Xchg, &args, M::REP, &[0xf3, 0xd5, 0x10, 0x90]);
        check(DEFAULT, Xchg, &args, M::REPNE, &[0xf2, 0xd5, 0x10, 0x90]);
    }
    check(
        old,
        Xchg,
        &[gpr(24, 64), gpr(0, 64)],
        M::REP,
        &[0xf3, 0xd5, 0x19, 0x90],
    );
}

#[test]
#[ignore = "Requires LLVM MC 21.1 or later on PATH"]
fn llvm_prefixes_and_amd_selector() {
    let p = no_pause(DEFAULT);
    let requests: &[(&str, &str, &[Operand<'_>], M)] = &[
        ("rep nop", "nop", &[], M::REP),
        ("repne nop", "nop", &[], M::REPNE),
        (
            "rep xchg eax, r8d",
            "xchg",
            &[gpr(0, 32), gpr(8, 32)],
            M::REP,
        ),
        (
            "repne xchg r8d, eax",
            "xchg",
            &[gpr(8, 32), gpr(0, 32)],
            M::REPNE,
        ),
        (
            "rep xchg r9d, eax",
            "xchg",
            &[gpr(9, 32), gpr(0, 32)],
            M::REP,
        ),
        (
            "rep xchg rcx, rax",
            "xchg",
            &[gpr(1, 64), gpr(0, 64)],
            M::REP,
        ),
        (
            "rep xchg eax, r17d",
            "xchg",
            &[gpr(0, 32), gpr(17, 32)],
            M::REP,
        ),
        (
            "repne xchg r16, rax",
            "xchg",
            &[gpr(16, 64), gpr(0, 64)],
            M::REPNE,
        ),
        ("rmpquery", "rmpquery", &[], M::NONE),
        ("rdpru", "rdpru", &[], M::NONE),
    ];
    let lines: Vec<_> = requests.iter().map(|r| r.0.to_owned()).collect();
    let encodings = llvm::assemble(&lines, Syntax::Intel);
    assert_eq!(encodings.len(), requests.len());
    for (&(_, name, args, flags), raw) in requests.iter().zip(encodings) {
        check(p, Mnemonic::named(name).unwrap(), args, flags, &raw);
    }
}
