//! All cases are data. No machine state or host features are queried.
use varcha_core::{Error, Flow, Instruction, Profile, Summary};
use varcha_x86::{Fixed01::*, *};
#[cfg(all(feature = "encode", feature = "format"))]
mod llvm;

fn profile(mode: u32) -> Profile {
    Profile { mode, ..DEFAULT }
}
fn read(p: Profile, raw: &[u8]) -> Instruction<'_> {
    let (i, f) = decode_fields(p, raw, 0, true).unwrap_or_else(|e| panic!("{e:?} {raw:02x?}"));
    let kind = fixed01_op(&i).unwrap();
    assert_eq!(i.mnemonic, kind.mnemonic());
    assert_eq!(i.bytes, raw);
    assert!(i.operands().is_empty());
    assert_eq!(i.effects, analyze(&i, None));
    assert_eq!(f.modrm, Some(raw.len() as u8 - 1));
    assert_eq!(f.opcode.offset, raw.len() as u8 - 2);
    assert_eq!(
        decode_summary(p, raw, 0, 9, true),
        Ok(Summary::from_instruction(&i, 9))
    );
    i
}

#[test]
fn mandatory_prefixes_modes_and_flow() {
    for (raw, kind, flow) in [
        (&[0x0f, 0x01, 0xc1][..], Vmcall, Flow::Call),
        (&[0x0f, 0x01, 0xc6], Wrmsrns, Flow::Next),
        (&[0xf2, 0x0f, 0x01, 0xc6], Rdmsrlist, Flow::Next),
        (&[0xf3, 0x0f, 0x01, 0xc6], Wrmsrlist, Flow::Next),
        (&[0x0f, 0x01, 0xca], Clac, Flow::Next),
        (&[0xf2, 0x0f, 0x01, 0xca], Erets, Flow::Return),
        (&[0xf3, 0x0f, 0x01, 0xca], Eretu, Flow::Return),
        (&[0x66, 0x0f, 0x01, 0xcd], Seamret, Flow::Return),
        (&[0x66, 0x0f, 0x01, 0xcf], Seamcall, Flow::Call),
        (&[0x0f, 0x01, 0xcf], Encls, Flow::Next),
        (&[0x0f, 0x01, 0xde], Skinit, Flow::Indirect),
        (&[0x0f, 0x01, 0xe8], Serialize, Flow::Next),
        (&[0xf2, 0x0f, 0x01, 0xe8], Xsusldtrk, Flow::Next),
        (&[0xf3, 0x0f, 0x01, 0xe8], Setssbsy, Flow::Next),
        (&[0x0f, 0x01, 0xee], Rdpkru, Flow::Next),
        (&[0xf3, 0x0f, 0x01, 0xee], Clui, Flow::Next),
        (&[0x0f, 0x01, 0xff], Tlbsync, Flow::Next),
        (&[0xf2, 0x0f, 0x01, 0xff], Pvalidate, Flow::Next),
        (&[0xf3, 0x0f, 0x01, 0xff], Psmash, Flow::Next),
    ] {
        let i = read(DEFAULT, raw);
        assert!(i.available);
        assert_eq!((fixed01_op(&i), i.flow), (Some(kind), flow));
        for n in 0..raw.len() {
            assert!(matches!(
                decode_fields(DEFAULT, &raw[..n], 0, false),
                Err(Error::NeedMore(_))
            ));
            assert_eq!(
                decode_fields(DEFAULT, &raw[..n], 0, true),
                Err(Error::Truncated)
            );
        }
    }
    for mode in [16, 32] {
        for raw in [
            &[0x0f, 0x01, 0xc7][..],
            &[0x0f, 0x01, 0xf8],
            &[0xf3, 0x0f, 0x01, 0xec],
            &[0x66, 0x0f, 0x01, 0xcd],
            &[0xf3, 0x0f, 0x01, 0xff],
            &[0xf2, 0x0f, 0x01, 0xca],
        ] {
            let p = profile(mode);
            let strict = p.with_options(p.options | STRICT_ENCODING);
            assert_eq!(decode_fields(strict, raw, 0, true), Err(Error::Invalid));
            assert!(!read(p, raw).available);
        }
    }
}

#[test]
fn profile_alias_and_feature_boundaries() {
    let only_svm = DEFAULT.with_extensions_1(SVM);
    for (prefix, kind, hint) in [(0xf3, Vmgexit, HINT_F3), (0xf2, VmgexitF2, HINT_F2)] {
        let raw = [prefix, 0x0f, 0x01, 0xd9];
        let guest = read(DEFAULT, &raw);
        let host = read(only_svm, &raw);
        assert_eq!(fixed01_op(&guest), Some(kind));
        assert_eq!(fixed01_op(&host), Some(Vmmcall));
        assert_eq!(host.modifiers, hint);
        assert!(host.available && guest.available);
        assert_eq!(diagnostics(&host, None).unwrap().fault, None);
        let absent = read(DEFAULT.with_extensions_1(0), &raw);
        assert_eq!(absent.code, guest.code);
        assert!(!absent.available);
        #[cfg(feature = "encode")]
        {
            assert_eq!(bytes(&host), raw);
            assert_eq!(bytes(&guest), raw);
            assert!(from_code(DEFAULT, host.code, hint, &[]).is_err());
            assert_eq!(kind.build(only_svm), Err(Error::Profile));
            assert_eq!(encode(&absent, 0, &mut []), Err(Error::Profile));
        }
    }
    for byte in [0xdc, 0xde] {
        let raw = [0x0f, 0x01, byte];
        assert!(read(only_svm, &raw).available);
        assert!(read(DEFAULT.with_extensions_1(SKINIT), &raw).available);
        assert!(!read(DEFAULT.with_extensions_1(SEV_ES), &raw).available);
    }
    let raw = [0xd5, 0x80, 0x01, 0xe8];
    assert!(read(DEFAULT, &raw).available);
    assert!(!read(DEFAULT.with_options(ALL_FEATURES & !APX), &raw).available);
    assert!(!read(DEFAULT.with_extensions_1(0), &[0x0f, 0x01, 0xe8]).available);
    assert!(
        !read(
            DEFAULT.with_options(ALL_FEATURES & !CET_SS),
            &[0xf3, 0x0f, 0x01, 0xe8]
        )
        .available
    );
    assert!(!read(DEFAULT.with_extensions(0), &[0x0f, 0x01, 0xd0]).available);
}

#[test]
fn user_interrupt_and_status_masks() {
    let full = STATUS | AC | DF | IF;
    for (raw, op, read_flags, write, set, clear, uif) in [
        (&[0x0f, 0x01, 0xca][..], Clac, 0, 0, 0, AC, None),
        (&[0x0f, 0x01, 0xcb], Stac, 0, 0, AC, 0, None),
        // VMRUN saves the host RFLAGS and loads the guest RFLAGS (AMD APM 15.5.1).
        (&[0x0f, 0x01, 0xd8], Vmrun, full, full, 0, 0, None),
        (&[0x0f, 0x01, 0xc2], Vmlaunch, 0, full, 0, 0, None),
        (&[0x0f, 0x01, 0xc3], Vmresume, 0, full, 0, 0, None),
        (&[0x0f, 0x01, 0xde], Skinit, 0, 0, 0, full, None),
        (&[0xf2, 0x0f, 0x01, 0xca], Erets, 0, full, 0, 0, None),
        (&[0xf3, 0x0f, 0x01, 0xea], Saveprevssp, CF, 0, 0, 0, None),
        (
            &[0xf3, 0x0f, 0x01, 0xec],
            Uiret,
            0,
            full & !IF,
            0,
            0,
            Some(UifAccess::Set),
        ),
        (
            &[0xf3, 0x0f, 0x01, 0xed],
            Testui,
            0,
            CF,
            0,
            STATUS & !CF,
            Some(UifAccess::Read),
        ),
        (
            &[0xf3, 0x0f, 0x01, 0xee],
            Clui,
            0,
            0,
            0,
            0,
            Some(UifAccess::Clear),
        ),
        (
            &[0xf3, 0x0f, 0x01, 0xef],
            Stui,
            0,
            0,
            0,
            0,
            Some(UifAccess::Set),
        ),
        (
            &[0xf2, 0x0f, 0x01, 0xfe],
            Rmpupdate,
            0,
            STATUS & !CF,
            0,
            0,
            None,
        ),
    ] {
        let i = read(DEFAULT, raw);
        assert_eq!(fixed01_op(&i), Some(op));
        assert_eq!(op.uif(), uif);
        assert_eq!(
            i.effects,
            varcha_core::Effects {
                read: read_flags,
                written: write,
                set,
                cleared: clear,
                ..Default::default()
            }
        );
    }
}

#[test]
fn privilege_and_fault_precedence() {
    for (raw, ring0, fault) in [
        (&[15, 1, 0xca][..], true, Some(Exception::InvalidOpcode)),
        (&[15, 1, 0xcb], true, Some(Exception::InvalidOpcode)),
        (&[15, 1, 0xf8], true, Some(Exception::GeneralProtection)),
        (&[15, 1, 0xd1], true, None),
        (&[0xf3, 15, 1, 0xca], true, None),
        (&[0x66, 15, 1, 0xcd], true, None),
        (&[15, 1, 0xd8], true, None),
        (&[15, 1, 0xC1], false, None),
        (&[15, 1, 0xd9], false, None),
        (&[0xf3, 15, 1, 0xd9], false, None),
        (&[0xf0, 15, 1, 0xf8], true, Some(Exception::InvalidOpcode)),
    ] {
        let i = read(DEFAULT, raw);
        let d = diagnostics(&i, Some(3)).unwrap();
        assert_eq!((d.requires_ring0, d.fault), (ring0, fault), "{raw:02x?}");
        if i.available {
            assert_eq!(diagnostics(&i, Some(0)).unwrap().fault, None);
        }
    }
}

#[test]
fn reserved_bytes_and_rtm_are_disjoint() {
    let strict = DEFAULT.with_options(ALL_FEATURES | STRICT_ENCODING);
    for end in [0xd2, 0xd3, 0xe9, 0xea, 0xeb, 0xec, 0xed] {
        assert!(decode_fields(strict, &[15, 1, end], 0, true).is_err());
    }
    for end in [0xd5, 0xd6] {
        let raw = [15, 1, end];
        let i = decode_fields(strict, &raw, 0, true).unwrap().0;
        assert!(matches!(i.mnemonic, "xend" | "xtest"));
        assert_eq!(fixed01_op(&i), None);
    }
    let bad = [0xf0, 0xf3, 15, 1, 0xe8];
    let i = read(DEFAULT, &bad);
    assert_eq!(i.modifiers, LOCK | INVALID_LOCK);
    assert!(!i.available);
    assert_eq!(decode_fields(strict, &bad, 0, true), Err(Error::Invalid));
}

#[cfg(feature = "encode")]
fn bytes(i: &Instruction<'_>) -> Vec<u8> {
    let mut dst = [0; 15];
    let (n, f) = encode_fields(i, 0, &mut dst).unwrap_or_else(|e| panic!("{e:?} {i:?}"));
    assert_eq!(encode(i, 0, &mut []), Err(Error::Capacity(n)));
    let (j, g) = decode_fields(i.profile, &dst[..n], 0, true).unwrap();
    assert_eq!(f, g);
    assert_eq!(
        (i.code, i.effects, i.flow, i.modifiers),
        (j.code, j.effects, j.flow, j.modifiers)
    );
    dst[..n].to_vec()
}

#[cfg(feature = "encode")]
#[test]
fn prefix_grid() {
    // Frozen counts from the valeria-org iced fork with ordinary options.
    // Dispatch to memory forms, RTM, SMSW and LMSW is checked separately.
    for mode in [16, 32, 64] {
        let p = profile(mode).with_options(ALL_FEATURES | STRICT_ENCODING);
        let mut ids = std::collections::BTreeSet::new();
        let (mut accepted, mut rejected) = (0, 0);
        for last in 0xc0..=0xff {
            if matches!(last,0xd5|0xd6|0xe0..=0xe7|0xf0..=0xf7) {
                continue;
            }
            for prefix in [
                0u16, 0x66, 0xf2, 0xf3, 0x66f2, 0x66f3, 0xf266, 0xf366, 0xf2f3, 0xf3f2,
            ] {
                for rex in 0x3f..=if mode == 64 { 0x4f } else { 0x3f } {
                    let mut raw = [0, 0, 0, 0, 0, 15, 1, last];
                    let mut start = 5;
                    if rex != 0x3f {
                        start -= 1;
                        raw[start] = rex;
                    }
                    for b in prefix.to_le_bytes() {
                        if b != 0 {
                            start -= 1;
                            raw[start] = b;
                        }
                    }
                    for (seg, addr) in [(false, false), (true, false), (false, true), (true, true)]
                    {
                        let mut n = start;
                        if addr {
                            n -= 1;
                            raw[n] = 0x67;
                        }
                        if seg {
                            n -= 1;
                            raw[n] = 0x64;
                        }
                        let Ok((i, _)) = decode_fields(p, &raw[n..], 0, true) else {
                            rejected += 1;
                            continue;
                        };
                        assert!(fixed01_op(&i).is_some() && i.available);
                        assert_eq!(i.bytes, &raw[n..]);
                        assert_eq!(diagnostics(&i, None).unwrap().fault, None);
                        ids.insert(i.code);
                        accepted += 1;
                        let canonical = bytes(&exact(&i, &[]).unwrap());
                        assert_eq!(canonical, bytes(&i));
                    }
                }
            }
        }
        let expected = if mode == 64 {
            (14348, 16932, 69)
        } else {
            (596, 1244, 52)
        };
        assert_eq!((accepted, rejected, ids.len()), expected);
    }
}

#[cfg(feature = "encode")]
#[test]
fn typed_reconstruction_and_rejected_edits() {
    let mut ids = std::collections::BTreeSet::new();
    for (n, kind) in Fixed01::ALL.into_iter().enumerate() {
        assert_eq!(kind as usize, n);
        for mode in [16, 32, 64] {
            let p = profile(mode);
            let result = kind.build(p);
            if mode != 64 && result.is_err() {
                continue;
            }
            let i = result.unwrap();
            assert_eq!(fixed01_op(&i), Some(kind));
            let raw = bytes(&i);
            let j = read(p, &raw);
            ids.insert(j.code);
            assert_eq!(bytes(&exact(&j, &[]).unwrap()), raw);
            assert_eq!(bytes(&from_code(p, j.code, j.modifiers, &[]).unwrap()), raw);
            assert!(exact(&j, &[Register::AX.operand()]).is_err());
            for modifier in [LOCK, PPX, EVEX, HINT_66, NDD, NF, u64::MAX] {
                assert!(from_code(p, i.code, modifier, &[]).is_err());
            }
            if kind.address_sized() {
                let alternate = if mode == 32 { 16 } else { 32 };
                let changed = kind.build_address(p, alternate).unwrap();
                let expected = [&[0x67][..], &raw].concat();
                assert_eq!(bytes(&changed), expected);
                assert_eq!(width(&changed), u16::from(alternate));
                assert_ne!(changed.code, i.code);
                assert!(from_code(p, i.code, ADDR_OVERRIDE, &[]).is_err());
                ids.insert(changed.code);
            } else {
                assert!(kind.build_address(p, mode as u8).is_err());
            }
            #[cfg(feature = "asm")]
            {
                let op = Mnemonic::named(i.mnemonic).unwrap();
                let wanted = if kind == VmgexitF2 { Vmgexit } else { kind };
                assert_eq!(op, Mnemonic::Fixed(wanted));
                assert_eq!(
                    select(p, op, &[], Modifiers::NONE).unwrap().code,
                    wanted.build(p).unwrap().code
                );
                assert!(select(p, op, &[], Modifiers::LOCK).is_err());
            }
        }
    }
    assert_eq!(ids.len(), 78);
    let noncanonical = [0x67, 0x66, 0x4f, 15, 1, 0xd9];
    let i = read(DEFAULT, &noncanonical);
    assert_eq!(bytes(&i), [15, 1, 0xd9]);
    let fixed = Fixed01::Serialize.build(DEFAULT).unwrap();
    for n in 60u32..64 {
        let forged =
            (fixed.code & !((15 << 10) | (7 << 27))) | ((8 | (n >> 3)) << 10) | ((n & 7) << 27);
        assert!(from_code(DEFAULT, forged, 0, &[]).is_err());
    }
}

#[cfg(feature = "format")]
#[test]
fn implicit_register_spelling() {
    use varcha_core::Syntax;
    for (raw, mode, expected) in [
        (&[0x67, 15, 1, 0xc8][..], 64, "addr32 monitor"),
        (&[0x67, 15, 1, 0xd8], 32, "addr16 vmrun"),
        (&[0x64, 0xf3, 15, 1, 0xfe], 64, "fs rmpadjust"),
        (&[0xf2, 15, 1, 0xd9], 64, "vmgexit"),
        (&[0xf3, 15, 1, 0xda], 64, "rep vmload"),
        (&[0x66, 15, 1, 0xcc], 64, "tdcall"),
    ] {
        let i = read(profile(mode), raw);
        let mut text = String::new();
        format(&i, Syntax::Intel, &mut text).unwrap();
        assert_eq!(text, expected);
    }
}

#[cfg(all(feature = "encode", feature = "format"))]
#[test]
#[ignore = "Requires llvm-mc on PATH"]
fn llvm_fixed01() {
    use varcha_core::Syntax;
    for syntax in [Syntax::Intel, Syntax::Gas] {
        let mut lines = Vec::new();
        let mut expected = Vec::new();
        let mut aliases = 0;
        for op in Fixed01::ALL {
            let i = op.build(DEFAULT).unwrap();
            let mut s = String::new();
            format(&i, syntax, &mut s).unwrap();
            assert_eq!(s, op.mnemonic());
            // LLVM 21 spells VMGEXIT and MCOMMIT through their prefixed forms.
            if let Some(alias) = match op {
                Vmgexit => Some("rep vmmcall"),
                VmgexitF2 => Some("repne vmmcall"),
                Mcommit => Some("rep monitorx"),
                _ => None,
            } {
                s = alias.to_owned();
                aliases += 1;
            }
            lines.push(s);
            expected.push(bytes(&i));
        }
        let actual = llvm::assemble(&lines, syntax);
        for ((got, want), s) in actual.iter().zip(&expected).zip(&lines) {
            assert_eq!(got, want, "{s}");
        }
        assert_eq!((actual.len(), aliases), (60, 3));
    }
}

#[test]
fn legacy_modes_preserve_long_only_selectors_even_with_lock() {
    for (select, byte, expected) in [
        (0xf2, 0xc6, Rdmsrlist),
        (0xf3, 0xc6, Wrmsrlist),
        (0, 0xc7, Pbndkb),
        (0xf2, 0xca, Erets),
        (0xf3, 0xca, Eretu),
        (0x66, 0xcd, Seamret),
        (0x66, 0xce, Seamops),
        (0x66, 0xcf, Seamcall),
        (0xf3, 0xec, Uiret),
        (0xf3, 0xed, Testui),
        (0xf3, 0xee, Clui),
        (0xf3, 0xef, Stui),
        (0, 0xf8, Swapgs),
        (0xf3, 0xfd, Rmpquery),
        (0xf2, 0xfe, Rmpupdate),
        (0xf3, 0xfe, Rmpadjust),
        (0xf3, 0xff, Psmash),
    ] {
        for locked in [false, true] {
            let mut wire = vec![];
            if locked {
                wire.push(0xf0);
            }
            if select != 0 {
                wire.push(select);
            }
            wire.extend([15, 1, byte]);
            for mode in [16, 32] {
                let p = profile(mode);
                let strict = p.with_options(p.options | STRICT_ENCODING);
                let i = read(p, &wire);
                assert_eq!(fixed01_op(&i), Some(expected));
                assert!(!i.available);
                let d = diagnostics(&i, Some(3)).unwrap();
                assert!(d.invalid_mode);
                assert_eq!(d.fault, Some(Exception::InvalidOpcode));
                assert_eq!(
                    d.lock,
                    if locked {
                        LockUse::Forbidden
                    } else {
                        LockUse::Absent
                    }
                );
                assert_eq!(decode_fields(strict, &wire, 0, true), Err(Error::Invalid));
                #[cfg(feature = "encode")]
                {
                    assert!(expected.build(p).is_err());
                    let mut out = [0xcc; 15];
                    assert_eq!(encode(&i, 0, &mut out), Err(Error::Profile));
                    assert_eq!(out, [0xcc; 15]);
                }
            }
        }
    }
}
