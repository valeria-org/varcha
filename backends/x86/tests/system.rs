#[cfg(feature = "encode")]
use varcha_core::Error;
use varcha_core::{Flow, Operand, Profile, Target};
use varcha_x86::{Register as R, *};
fn profile(mode: u32) -> Profile {
    Profile::new(Target::X86, mode)
        .with_options(ALL_FEATURES)
        .with_extensions(ALL_EXTENSIONS)
}

#[test]
fn mov_cr_dr_ignores_address_bits_but_preserves_original_encoding() {
    for mode in [16, 32, 64] {
        let p = profile(mode);
        let bits = if mode == 64 { 64 } else { 32 };
        for op in 0x20..=0x23 {
            for rex in [0, 0x41, 0x44, 0x4f] {
                if mode != 64 && rex != 0 {
                    continue;
                }
                for mr in 0..=255u8 {
                    let bytes = [rex, 0xf, op, mr, 0x90];
                    let raw = &bytes[usize::from(rex == 0)..];
                    let (i, f) = decode_fields(p, raw, 0, true).unwrap();
                    let n = (mr >> 3 & 7) | ((rex & 4) << 1);
                    let gpr = R::gpr(mr & 7 | (rex & 1) << 3, bits).unwrap().operand();
                    let sys = if op & 1 == 0 {
                        R::cr(n, bits)
                    } else {
                        R::dr(n, bits)
                    }
                    .unwrap()
                    .operand();
                    assert_eq!(
                        i.operands(),
                        if op < 0x22 { [gpr, sys] } else { [sys, gpr] }
                    );
                    assert_eq!(i.bytes, &raw[..raw.len() - 1]);
                    assert!(f.sib.is_none() && f.displacement.is_none());
                    assert_eq!(
                        (i.effects.reads, i.effects.writes, i.effects.undefined),
                        (2, 1, STATUS)
                    );
                    let valid = if op & 1 == 0 {
                        matches!(n, 0 | 2..=4 | 8)
                    } else {
                        n < 8
                    };
                    assert_eq!(i.available, valid);
                    let d = diagnostics(&i, Some(3)).unwrap();
                    assert_eq!(d.invalid_operand, !valid);
                    assert_eq!(
                        d.fault,
                        Some(if valid {
                            Exception::GeneralProtection
                        } else {
                            Exception::InvalidOpcode
                        })
                    );
                    let strict = p.with_options(ALL_FEATURES | STRICT_ENCODING);
                    assert_eq!(decode_fields(strict, raw, 0, true).is_ok(), valid);
                    #[cfg(feature = "encode")]
                    if valid {
                        let j = mov(p, i.operands[0], i.operands[1]).unwrap();
                        let mut out = [0; 15];
                        let n = encode(&j, 0, &mut out).unwrap();
                        assert_eq!(out[n - 1], 0xc0 | mr);
                        let (k, _) = decode_fields(p, &out[..n], 0, true).unwrap();
                        assert_eq!(k.operands(), i.operands());
                    } else {
                        assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
                    }
                }
            }
        }
    }
}

#[test]
fn rex2_cr_dr_keep_the_entire_register_field() {
    let strict = DEFAULT.with_options(DEFAULT.options | STRICT_ENCODING);
    for r in 0x80..=0xffu8 {
        for op in 0x20..=0x23 {
            for mr in 0..=255u8 {
                let raw = [0xd5, r, op, mr, 0x90];
                let (i, f) = decode_fields(DEFAULT, &raw, 0, true).unwrap();
                let n = ((r & 0x40) >> 2) | ((r & 4) << 1) | ((mr >> 3) & 7);
                let g = (r & 16) | ((r & 1) << 3) | (mr & 7);
                let sys = if op & 1 == 0 {
                    R::cr(n, 64)
                } else {
                    R::dr(n, 64)
                }
                .unwrap();
                assert_eq!(sys.index(), n);
                assert_eq!(sys.bits(), 64);
                assert_eq!(R::from_id(sys.id()), Ok(sys));
                let slot = usize::from(op & 2 == 0);
                assert_eq!(i.operands[slot], sys.operand());
                assert_eq!(i.operands[1 - slot], R::gpr(g, 64).unwrap().operand());
                assert_eq!(i.bytes, &raw[..4]);
                assert!(f.sib.is_none() && f.displacement.is_none());
                let valid = if op & 1 == 0 {
                    matches!(n, 0 | 2..=4 | 8)
                } else {
                    n < 8
                };
                assert_eq!(i.available, valid, "{raw:02x?}");
                let checked = decode_fields(strict, &raw, 0, true);
                if valid {
                    assert_eq!(checked.unwrap().0.operands(), i.operands());
                } else {
                    assert_eq!(checked, Err(varcha_core::Error::Invalid));
                    let d = diagnostics(&i, Some(3)).unwrap();
                    assert!(d.invalid_operand);
                    assert_eq!(d.fault, Some(Exception::InvalidOpcode));
                    #[cfg(feature = "encode")]
                    assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
                }
            }
        }
    }
}

#[test]
fn historic_mov_tr_is_structural_without_selecting_a_historic_cpu() {
    assert!(R::tr(8).is_err());
    for mode in [16, 32, 64] {
        let p = profile(mode);
        let legacy = p.with_extensions_hi(MOV_TR);
        for op in [0x24, 0x26] {
            for mr in 0..=255u8 {
                let raw = [0xf, op, mr, 0x90];
                let (i, f) = decode_fields(p, &raw, 0, true).unwrap();
                let tr = R::tr(mr >> 3 & 7).unwrap();
                let gpr = R::gpr(mr & 7, 32).unwrap();
                assert_eq!(i.bytes, &raw[..3]);
                assert!(f.sib.is_none() && f.displacement.is_none());
                assert_eq!(
                    i.operands(),
                    if op == 0x24 {
                        [gpr.operand(), tr.operand()]
                    } else {
                        [tr.operand(), gpr.operand()]
                    }
                );
                assert!(!i.available);
                let d = diagnostics(&i, Some(3)).unwrap();
                assert!(d.requires_ring0);
                assert_eq!(d.invalid_mode, mode == 64);
                assert_eq!(d.invalid_operand, tr.index() < 3);
                let valid = tr.index() >= 3 && mode != 64;
                let j = decode_fields(legacy, &raw, 0, true).unwrap().0;
                assert_eq!(j.available, valid);
                assert_eq!(
                    decode_fields(
                        legacy.with_options(ALL_FEATURES | STRICT_ENCODING),
                        &raw,
                        0,
                        true
                    )
                    .is_ok(),
                    valid
                );
                #[cfg(feature = "encode")]
                if valid {
                    let k = mov(legacy, j.operands[0], j.operands[1]).unwrap();
                    let mut out = [0; 15];
                    assert_eq!(encode(&k, 0, &mut out), Ok(3));
                    assert_eq!(out[..3], [15, op, mr | 0xc0]);
                }
            }
        }
    }
}

#[test]
#[cfg(feature = "encode")]
fn special_registers_cannot_substitute_for_gprs() {
    let p = DEFAULT.with_extensions_hi(MOV_TR);
    for reg in [
        R::cr(0, 64).unwrap(),
        R::dr(2, 64).unwrap(),
        R::tr(3).unwrap(),
        R::tmm(1).unwrap(),
    ] {
        assert!(add(p, reg, R::RAX).is_err());
        assert!(lea(p, R::RAX, reg.memory(8, 64)).is_err());
        let mut m = R::RBX.memory(8, 64);
        m.index = reg.id();
        assert!(lea(p, R::RAX, m).is_err());
        assert!(DescriptorOp::Sgdt.build(p, reg.operand()).is_err());
    }
}

#[test]
fn alternate_cr8_and_short_ud0_are_independent_dialects() {
    for mode in [16, 32, 64] {
        let p = profile(mode);
        let a = p.with_extensions(ALL_EXTENSIONS | ALT_MOV_CR8);
        let s = p.with_extensions(ALL_EXTENSIONS | SHORT_UD0);
        let bytes = [0xf0, 0x0f, 0x20, 0xc1];
        for q in [p, s] {
            let (i, _) = decode_fields(q, &bytes, 0, true).unwrap();
            assert!(!i.available);
            assert_eq!(diagnostics(&i, None).unwrap().lock, LockUse::Forbidden);
            assert_eq!(i.bytes, bytes);
        }
        let (j, _) = decode_fields(a, &bytes, 0, true).unwrap();
        assert_eq!(
            j.operands[1],
            R::cr(8, if mode == 64 { 64 } else { 32 })
                .unwrap()
                .operand()
        );
        assert_eq!(diagnostics(&j, None).unwrap().lock, LockUse::Absent);
        assert!(j.available);
        let bytes = [0x0f, 0xff, 0xc0, 0x90];
        for q in [p, a, s] {
            let (i, fields) = decode_fields(q, &bytes, 0, true).unwrap();
            assert_eq!(i.flow, Flow::Trap);
            assert_eq!(i.bytes.len(), if q == s { 2 } else { 3 });
            assert_eq!(fields.modrm.is_none(), q == s);
            assert_eq!((i.effects.reads, i.effects.writes), (0, 0));
            assert_eq!(
                diagnostics(&i, None).unwrap().fault,
                Some(Exception::InvalidOpcode)
            );
            #[cfg(feature = "encode")]
            {
                let j = SystemOp::Ud0.build(q, i.operands()).unwrap();
                assert_eq!(i.code, j.code);
                let mut out = [0; 15];
                let n = encode(&j, 0, &mut out).unwrap();
                assert_eq!(&out[..n], i.bytes);
            }
        }
    }
}

#[test]
fn descriptor_widths_and_privilege_are_distinct() {
    for (op, segment) in [(0xb2, R::SS), (0xb4, R::FS), (0xb5, R::GS)] {
        for (rex, bits) in [(0x66, 16), (0x40, 32), (0x48, 64)] {
            let bytes = [rex, 15, op, 0x18];
            let (i, _) = decode_fields(DEFAULT, &bytes, 0, true).unwrap();
            assert_eq!(loaded_segment(&i), Some(segment));
            assert!(matches!(i.operands[1],Operand::Mem(m) if m.width==bits+16));
            assert_eq!((i.effects.reads, i.effects.writes), (2, 1));
            let bad = [rex, 15, op, 0xd3];
            let (j, _) = decode_fields(DEFAULT, &bad, 0, true).unwrap();
            assert!(!j.available);
            assert_eq!(
                diagnostics(&j, None).unwrap().fault,
                Some(Exception::InvalidOpcode)
            );
        }
    }
    for op in [2, 3] {
        let bytes = [0x48, 15, op, 0x18];
        let (i, _) = decode_fields(DEFAULT, &bytes, 0, true).unwrap();
        assert!(matches!(i.operands[1],Operand::Mem(m) if m.width==16));
        assert_eq!(i.effects.written, ZF);
    }
    for (bytes, feature) in [(&[0xf, 0x78, 0xce][..], VMX), (&[0xf, 0x79, 0xce], VMX)] {
        let (i, _) = decode_fields(
            DEFAULT.with_options(ALL_FEATURES & !feature),
            bytes,
            0,
            true,
        )
        .unwrap();
        assert!(!i.available);
        assert_eq!(i.effects.written, CF | ZF);
        assert_eq!(i.effects.cleared, STATUS & !(CF | ZF));
    }
    for (raw, ext) in [
        (&[0xf, 5][..], SYSCALL),
        (&[0xf, 7], SYSCALL),
        (&[15, 0x34], SEP),
        (&[15, 0x35], SEP),
        (&[15, 0x30], MSR),
        (&[15, 0x32], MSR),
        (&[15, 0x33], RDPMC),
        (&[15, 0x37], SMX),
        (&[15, 0xaa], SMM),
        (&[0xf3, 15, 9], WBNOINVD),
    ] {
        let (i, _) =
            decode_fields(DEFAULT.with_extensions(ALL_EXTENSIONS & !ext), raw, 0, true).unwrap();
        assert!(!i.available);
    }
    let (b, _) = decode_fields(DEFAULT, &[0x66, 0xf, 0xc8], 0, true).unwrap();
    assert_eq!(b.mnemonic, "bswap");
    assert_eq!(b.operands(), [R::AX.operand()]);
    assert!(diagnostics(&b, None).unwrap().fault.is_none());
}

#[cfg(feature = "asm")]
mod llvm;
#[cfg(feature = "asm")]
#[test]
#[ignore = "Requires llvm-mc with APX"]
fn llvm_registers_and_descriptors() {
    use varcha_core::Syntax;
    let mut inputs: Vec<String> = [
        "syscall", "sysret", "sysretq", "sysexit", "sysexitq", "sysenter", "getsec", "clts",
        "invd", "wbinvd", "wbnoinvd", "rdmsr", "wrmsr", "rdpmc", "rsm", "ud2",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    for gpr in ["rax", "r13", "r27"] {
        for reg in [
            "cr0", "cr2", "cr3", "cr4", "cr8", "dr0", "dr1", "dr2", "dr3", "dr4", "dr5", "dr6",
            "dr7",
        ] {
            inputs.push(format!("mov {gpr},{reg}"));
            inputs.push(format!("mov {reg},{gpr}"));
        }
        for other in ["rcx", "[rbx]", "[r11+r12*4+32]", "[r21]"] {
            inputs.push(format!("vmread {other},{gpr}"));
            inputs.push(format!("vmwrite {gpr},{other}"));
        }
    }
    for (d, s) in [
        ("ax", "cx"),
        ("r10d", "r13d"),
        ("r11", "r14"),
        ("r21", "r25"),
    ] {
        for name in ["lar", "lsl", "ud1", "lfs", "lgs", "lss"] {
            for mem in ["[r13-128]", "[r21+r25*4+17]"] {
                inputs.push(format!("{name} {d},{mem}"));
            }
            if matches!(name, "lar" | "lsl" | "ud1") {
                inputs.push(format!("{name} {d},{s}"));
            }
        }
    }
    assert_eq!(inputs.len(), 178);
    let expected = llvm::assemble(&inputs, Syntax::Intel);
    for syntax in [Syntax::Intel, Syntax::Gas] {
        let mut lines = Vec::new();
        for (src, bytes) in inputs.iter().zip(&expected) {
            let (i, _) =
                decode_fields(DEFAULT, bytes, 0, true).unwrap_or_else(|e| panic!("{src} {e:?}"));
            let j = select(
                DEFAULT,
                Mnemonic::named(i.mnemonic).unwrap(),
                i.operands(),
                Modifiers::NONE,
            )
            .unwrap_or_else(|e| panic!("{src} {e:?}"));
            let mut out = [0; 15];
            let n = encode(&j, 0, &mut out).unwrap();
            assert_eq!(&out[..n], bytes, "{src}");
            let mut text = String::new();
            format(&j, syntax, &mut text).unwrap();
            lines.push(text);
        }
        for ((bytes, actual), line) in expected
            .iter()
            .zip(llvm::assemble(&lines, syntax))
            .zip(lines)
        {
            assert_eq!(bytes, &actual, "{line}");
        }
    }
}

// GETSEC is NP 0F 37 (Intel SDM vol. 2D). XED's pattern requires
// no_refining_prefix, so 66 0F 37 has no XED decode, and iced marks the
// opcode NP. The default decoder keeps the structural record unavailable.
#[test]
fn getsec_rejects_operand_size_prefix() {
    for mode in [16, 32, 64] {
        let p = profile(mode);
        let strict = p.with_options(p.options | STRICT_ENCODING);
        let (plain, _) = decode_fields(p, &[0x0f, 0x37], 0, true).unwrap();
        assert!(plain.available);
        let (i, _) = decode_fields(p, &[0x66, 0x0f, 0x37], 0, true).unwrap();
        assert_eq!(
            (i.code, i.mnemonic, i.bytes.len()),
            (plain.code, "getsec", 3)
        );
        assert!(!i.available);
        assert_ne!(i.modifiers & INVALID_ENCODING, 0);
        let d = diagnostics(&i, None).unwrap();
        assert_eq!(d.fault, Some(Exception::InvalidOpcode));
        assert_eq!(
            decode_fields(strict, &[0x66, 0x0f, 0x37], 0, true).map(|x| x.0.code),
            Err(varcha_core::Error::Invalid)
        );
        #[cfg(feature = "encode")]
        {
            assert_eq!(encode(&i, 0, &mut [0; 15]), Err(Error::Profile));
            let mut out = [0; 15];
            assert_eq!(encode(&plain, 0, &mut out), Ok(2));
            assert_eq!(out[..2], [0x0f, 0x37]);
        }
        // Reproducers from fuzz/regressions/x86-*-diff_iced-getsec*: further
        // segment and 67 prefixes and, in long mode, REX and REX.W (GETSECQ).
        let mut cases = vec![
            &[0x66, 0x65, 0x0f, 0x37][..],
            &[0x26, 0x66, 0x26, 0x0f, 0x37],
        ];
        if mode == 64 {
            cases.extend([&[0x66, 0x41, 0x0f, 0x37][..], &[0x66, 0x4a, 0x0f, 0x37]]);
        }
        for raw in cases {
            let (i, _) = decode_fields(p, raw, 0, true).unwrap();
            assert!(
                i.mnemonic.starts_with("getsec") && !i.available,
                "{raw:02x?}"
            );
            assert!(decode_fields(strict, raw, 0, true).is_err(), "{raw:02x?}");
        }
    }
}
