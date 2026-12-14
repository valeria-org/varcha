use varcha_core::{Effects, Error, Memory, Operand, Profile, Target};
use varcha_x86::{MpxOp::*, Register as R, *};

fn profile(mode: u32) -> Profile {
    Profile::new(Target::X86, mode).with_extensions_hi(MPX)
}

fn bnd(n: u8) -> Operand<'static> {
    R::bnd(n).unwrap().operand()
}

#[test]
fn feature_gate_and_register_nop_exceptions() {
    assert_eq!(DEFAULT.extensions_hi & MPX, 0);
    for (bytes, op) in [
        (&[15, 0x1a, 8][..], Bndldx),
        (&[15, 0x1b, 8], Bndstx),
        (&[0x66, 15, 0x1a, 8], Bndmov),
        (&[0x66, 15, 0x1b, 8], Bndmov),
        (&[0xf3, 15, 0x1a, 8], Bndcl),
        (&[0xf3, 15, 0x1b, 8], Bndmk),
        (&[0xf2, 15, 0x1a, 8], Bndcu),
        (&[0xf2, 15, 0x1b, 8], Bndcn),
    ] {
        let fallback = decode_fields(DEFAULT, bytes, 0, true).unwrap().0;
        assert_eq!(fallback.mnemonic, "reservednop");
        assert_eq!(hint_status(&fallback), Some(HintStatus::Reserved));
        let p = profile(64);
        let mut i = decode_fields(p, bytes, 0, true).unwrap().0;
        assert_eq!(mpx_op(&i), Some(op));
        assert!(i.available);
        assert_ne!(i.code, fallback.code);
        assert_eq!(hint_status(&i), None);
        #[cfg(feature = "encode")]
        {
            assert!(from_code(DEFAULT, i.code, i.modifiers, i.operands()).is_err());
            assert!(from_code(p, fallback.code, fallback.modifiers, fallback.operands()).is_err());
        }
        i.profile.target = Target::Arm;
        assert_eq!(mpx_op(&i), None);
    }
    for bytes in [
        &[15, 0x1a, 0xcf][..],
        &[15, 0x1b, 0xcf],
        &[0xf3, 15, 0x1b, 0xcf],
    ] {
        let p = profile(64).with_options(STRICT_ENCODING);
        let i = decode_fields(p, bytes, 0, true).unwrap().0;
        assert_eq!(i.mnemonic, "reservednop");
        assert_eq!(hint_status(&i), Some(HintStatus::Inactive));
        assert_eq!(i.effects, Effects::default());
        assert!(i.available);
        #[cfg(feature = "encode")]
        {
            let mut edited = i;
            edited.operands[0] = Operand::Mem(R::RAX.memory(0, 32));
            assert!(encode(&edited, 0, &mut []).is_err());
        }
    }
}

#[test]
fn bounds_register_identity_including_extended_fields() {
    assert_eq!(R::bnd(16), Err(Error::Operand));
    for n in 0..16 {
        let r = R::bnd(n).unwrap();
        assert_eq!(R::from_id(341 + u16::from(n)), Ok(r));
        assert_eq!((r.index(), r.bits()), (n, 128));
        assert!(r.is_bnd() && !r.is_system());
        let raw = [
            0x66,
            if n >= 8 { 0x45 } else { 0x40 },
            15,
            0x1b,
            0xc0 | ((n & 7) * 9),
        ];
        let p = profile(64);
        let i = decode_fields(p, &raw, 0, true).unwrap().0;
        assert_eq!(i.operands(), [bnd(n), bnd(n)]);
        assert_eq!(i.available, n <= 3);
        assert_eq!(diagnostics(&i, None).unwrap().invalid_operand, n >= 4);
        let strict = decode_fields(p.with_options(STRICT_ENCODING), &raw, 0, true);
        assert_eq!(strict.is_ok(), n <= 3);
    }
}

#[test]
fn forbidden_encodings_retain_full_fields() {
    for (mode, raw) in [
        (16, &[15, 0x1a, 0x86, 1, 2][..]),
        (32, &[0x67, 0x66, 15, 0x1b, 0x86, 1, 2]),
        (64, &[0x67, 15, 0x1a, 0x0d, 1, 2, 3, 4]),
        (64, &[15, 0x1b, 0x0d, 1, 2, 3, 4]),
        (64, &[0xf3, 15, 0x1b, 0x05, 1, 2, 3, 4]),
        (64, &[0x66, 0x41, 15, 0x1a, 0xc1]),
        (64, &[0xf2, 0x44, 15, 0x1a, 0x0c, 0x14]),
        (64, &[0xf0, 0x66, 15, 0x1b, 0x08]),
        (64, &[0xf0, 0xf3, 15, 0x1a, 0xc1]),
    ] {
        let p = profile(mode);
        for n in 0..raw.len() {
            assert_eq!(decode_fields(p, &raw[..n], 0, true), Err(Error::Truncated));
        }
        let (i, _) = decode_fields(p, raw, 0, true).unwrap();
        assert_eq!(i.bytes, raw);
        assert!(!i.available);
        let d = diagnostics(&i, None).unwrap();
        assert_eq!(d.fault, Some(Exception::InvalidOpcode));
        assert_eq!(d.lock == LockUse::Forbidden, raw[0] == 0xf0);
        assert_eq!(d.invalid_operand, raw[0] != 0xf0);
        assert_eq!(
            decode_fields(p.with_options(STRICT_ENCODING), raw, 0, true),
            Err(Error::Invalid)
        );
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
    }
}

#[test]
fn address_only_vs_memory_access_and_prefix_selection() {
    let p = profile(64);
    for (raw, op, bits, scale, reads, writes) in [
        (&[15, 0x1a, 0x0c, 0xf2][..], Bndldx, 0, 1, 0, 1),
        (&[15, 0x1b, 0x0c, 0xf2], Bndstx, 0, 1, 2, 0),
        (&[0x66, 15, 0x1b, 0x0c, 0xf2], Bndmov, 128, 8, 2, 1),
        (&[0xf3, 15, 0x1b, 0x0c, 0xf2], Bndmk, 64, 8, 0, 1),
        (&[0xf3, 0x66, 15, 0x1a, 0x0c, 0xf2], Bndcl, 64, 8, 1, 0),
        (&[0x66, 0xf2, 15, 0x1a, 0x0c, 0xf2], Bndcu, 64, 8, 1, 0),
        (&[0xf3, 0xf2, 15, 0x1b, 0x0c, 0xf2], Bndcn, 64, 8, 1, 0),
    ] {
        let i = decode_fields(p, raw, 0, true).unwrap().0;
        assert_eq!(mpx_op(&i), Some(op));
        assert_eq!(
            i.effects,
            Effects {
                reads,
                writes,
                ..Effects::default()
            }
        );
        let m = Memory {
            index: R::RSI.id(),
            scale,
            ..R::RDX.memory(0, bits)
        };
        assert!(i.operands().contains(&Operand::Mem(m)));
        #[cfg(feature = "encode")]
        if op.uses_mib() {
            assert_eq!(encoded(&i, 0), [15, raw[1], 0x0c, 0x32]);
        }
    }
    for mode in [16, 32, 64] {
        let bytes = [0x67, 0xf3, 15, 0x1a, 0xc4];
        let i = decode_fields(profile(mode), &bytes, 0, true).unwrap().0;
        assert_eq!(i.modifiers, 0);
        assert_eq!(i.effects.reads, 3);
        assert_eq!(
            i.operands[1],
            if mode == 64 { R::RSP } else { R::ESP }.operand()
        );
    }
}

#[cfg(feature = "encode")]
fn encoded(i: &varcha_core::Instruction<'_>, ip: u64) -> Vec<u8> {
    let mut out = [0; 15];
    let n = encode_fields(i, ip, &mut out).unwrap().0;
    assert_eq!(encode(i, ip, &mut []), Err(Error::Capacity(n)));
    out[..n].to_vec()
}

#[cfg(feature = "encode")]
#[test]
fn all_modrm_fields_and_rex_extensions() {
    for mode in [16, 32, 64] {
        let p = profile(mode);
        for rex in 0..if mode == 64 { 16 } else { 1 } {
            for prefix in [0, 0x66, 0xf2, 0xf3] {
                for opcode in [0x1a, 0x1b] {
                    for mr in 0..=255 {
                        let mut raw = Vec::new();
                        if mode != 32 {
                            raw.push(0x67);
                        }
                        if prefix != 0 {
                            raw.push(prefix);
                        }
                        if rex != 0 {
                            raw.push(0x40 | rex);
                        }
                        raw.extend([15, opcode, mr, 0x8c, 1, 0, 0, 0]);
                        let i = decode_fields(p, &raw, 0, true).unwrap().0;
                        let nop = mr >= 0xc0 && (prefix == 0 || (prefix == 0xf3 && opcode == 0x1b));
                        assert_eq!(mpx_op(&i).is_none(), nop);
                        let bad_reg = mr & 0x20 != 0
                            || rex & 4 != 0
                            || mr >= 0xc0 && prefix == 0x66 && (mr & 4 != 0 || rex & 1 != 0);
                        let bad_rip = mode == 64
                            && mr & 0xc7 == 5
                            && (prefix == 0 || (prefix == 0xf3 && opcode == 0x1b));
                        assert_eq!(i.available, nop || !(bad_reg || bad_rip), "{i:?}");
                        assert_eq!(
                            decode_summary(p, &raw, 0, 1, true).unwrap(),
                            varcha_core::Summary::from_instruction(&i, 1)
                        );
                        let strict = decode_fields(p.with_options(STRICT_ENCODING), &raw, 0, true);
                        if !i.available {
                            assert_eq!(strict, Err(Error::Invalid));
                            assert!(encode(&i, 0, &mut []).is_err());
                            continue;
                        }
                        assert_eq!(strict.unwrap().0.code, i.code);
                        let canonical = encoded(&i, 0);
                        let again = decode_fields(p, &canonical, 0, true).unwrap().0;
                        assert_eq!(again.code, i.code);
                        assert_eq!(again.effects, i.effects);
                        for (a, b) in i.operands().iter().zip(again.operands()) {
                            match (a, b) {
                                (Operand::Mem(m), Operand::Mem(n)) if m.target.is_some() => {
                                    assert_eq!(m.target, n.target)
                                }
                                _ => assert_eq!(a, b),
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(feature = "encode")]
#[test]
fn gas_reference_and_checked_edits() {
    use Operand::Mem;
    // GNU binutils 2.42 gas/testsuite/gas/i386/x86-64-mpx.d
    let p = profile(64);
    let r11 = R::gpr(11, 64).unwrap();
    let mib = Mem(Memory {
        index: R::RBX.id(),
        ..R::RAX.memory(3, 0)
    });
    for (op, args, expected) in [
        (
            Bndcl,
            [bnd(1), r11.operand()],
            &[0xf3, 0x41, 15, 0x1a, 0xcb][..],
        ),
        (
            Bndcu,
            [bnd(1), r11.operand()],
            &[0xf2, 0x41, 15, 0x1a, 0xcb],
        ),
        (
            Bndcn,
            [bnd(1), r11.operand()],
            &[0xf2, 0x41, 15, 0x1b, 0xcb],
        ),
        (Bndmov, [bnd(0), bnd(2)], &[0x66, 15, 0x1a, 0xc2]),
        (
            Bndmov,
            [bnd(1), Mem(r11.memory(0, 128))],
            &[0x66, 0x41, 15, 0x1a, 0x0b],
        ),
        (
            Bndmov,
            [Mem(r11.memory(0, 128)), bnd(1)],
            &[0x66, 0x41, 15, 0x1b, 0x0b],
        ),
        (
            Bndmk,
            [bnd(1), Mem(r11.memory(0, 64))],
            &[0xf3, 0x41, 15, 0x1b, 0x0b],
        ),
        (Bndldx, [bnd(0), mib], &[15, 0x1a, 0x44, 0x18, 3]),
        (Bndstx, [mib, bnd(0)], &[15, 0x1b, 0x44, 0x18, 3]),
    ] {
        let i = op.build(p, &args).unwrap();
        assert_eq!(encoded(&i, 0), expected);
        let decoded = decode_fields(p, expected, 0, true).unwrap().0;
        assert_eq!(decoded.operands(), args);
        assert_eq!(decoded.effects, i.effects);
        assert!(op.build(DEFAULT, &args).is_err());
    }
    let mut bad = Bndmov.build(p, &[bnd(2), bnd(1)]).unwrap();
    bad.operands[1] = R::RAX.operand();
    assert!(encode(&bad, 0, &mut []).is_err());
    bad.operands[1] = bnd(9);
    assert!(encode(&bad, 0, &mut []).is_err());
    let mut x = Bndldx.build(p, &[bnd(0), mib]).unwrap();
    for a in [
        Mem(Memory {
            index: R::RBX.id(),
            scale: 2,
            ..R::RAX.memory(0, 0)
        }),
        Mem(Memory {
            target: Some(1024),
            ..Memory::default()
        }),
        R::RAX.operand(),
        Mem(R::RAX.memory(0, 64)),
    ] {
        x.operands[1] = a;
        let mut out = [0x55; 15];
        assert!(encode(&x, 0, &mut out).is_err());
        assert_eq!(out, [0x55; 15]);
    }
    let a = Mem(Memory {
        width: 64,
        displacement: 0x4321,
        ..Memory::default()
    });
    let load = Bndmov.build(profile(16), &[bnd(0), a]).unwrap();
    assert_eq!(
        encoded(&load, 0),
        [0x67, 0x66, 15, 0x1a, 5, 0x21, 0x43, 0, 0]
    );
}

#[cfg(feature = "encode")]
#[test]
fn rip_relative_canonicalization_uses_actual_next_ip() {
    let p = profile(64);
    let ip = 0x1_0000_0000;
    for (prefix, op) in [
        (0x66, 0x1a),
        (0x66, 0x1b),
        (0xf3, 0x1a),
        (0xf2, 0x1a),
        (0xf2, 0x1b),
    ] {
        let raw = [0x67, prefix, 0x48, 15, op, 0x0d, 0x30, 0, 0, 0];
        let (i, fields) = decode_fields(p, &raw, ip, true).unwrap();
        assert_eq!(i.bytes, raw);
        assert_eq!(i.modifiers, 0);
        assert_eq!(fields.displacement, Some(Span { offset: 6, len: 4 }));
        let k = usize::from(op == 0x1a || prefix != 0x66);
        let Operand::Mem(m) = i.operands[k] else {
            panic!()
        };
        assert_eq!(m.target, Some(ip + 0x3a));
        let moved = encoded(&i, ip + 16);
        assert_eq!(moved, [prefix, 15, op, 0x0d, 0x22, 0, 0, 0]);
        let (again, f) = decode_fields(p, &moved, ip + 16, true).unwrap();
        assert_eq!(f.displacement, Some(Span { offset: 4, len: 4 }));
        assert!(matches!(again.operands[k],Operand::Mem(n) if n.target==m.target));
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Range));
    }
}

#[cfg(feature = "format")]
#[test]
fn bounds_and_unscaled_pointer_spelling() {
    use varcha_core::Syntax::*;
    for (raw, syntax, expected) in [
        (
            &[15, 0x1a, 0x44, 0xd8, 3][..],
            Intel,
            "bndldx bnd0, [rax + rbx + 3]",
        ),
        (
            &[15, 0x1b, 0x44, 0xd8, 3],
            Nasm,
            "bndstx [rax + 3, rbx], bnd0",
        ),
        (
            &[15, 0x1b, 0x44, 0xd8, 3],
            Gas,
            "bndstx %bnd0, 3(%rax,%rbx,1)",
        ),
        (&[0xf2, 0x41, 15, 0x1b, 0xcb], Gas, "bndcn %r11, %bnd1"),
        (&[0x66, 15, 0x1a, 8], Masm, "bndmov bnd1, xmmword ptr [rax]"),
        (&[0x66, 0x41, 15, 0x1a, 0xca], Intel, "bndmov bnd1, bnd10"),
    ] {
        let i = decode_fields(profile(64), raw, 0, true).unwrap().0;
        let mut text = String::new();
        format(&i, syntax, &mut text).unwrap();
        assert_eq!(text, expected);
    }
}
