use varcha_core::*;
use varcha_x86::*;

// LLVM 21.1 llvm-mc -triple=x86_64 -show-encoding with .intel_syntax noprefix.
// Register restrictions below follow Intel APX rev. 7, sections 3.1.3.1.1–2 and ch. 9.
// llvm-mc itself also accepts e.g. "push2 rax,rsp" and "pop2 rax,rax".
const STACK: &[(&[u8], &str, &str)] = &[
    (
        &[0x62, 0xf4, 0x7c, 0x18, 0xff, 0xf3],
        "push2 rax, rbx",
        "push2 %rbx, %rax",
    ),
    (
        &[0x62, 0xf4, 0x64, 0x18, 0x8f, 0xc0],
        "pop2 rbx, rax",
        "pop2 %rax, %rbx",
    ),
    (
        &[0x62, 0xf4, 0xfc, 0x18, 0xff, 0xf3],
        "push2p rax, rbx",
        "push2p %rbx, %rax",
    ),
    (
        &[0x62, 0xf4, 0xe4, 0x18, 0x8f, 0xc0],
        "pop2p rbx, rax",
        "pop2p %rax, %rbx",
    ),
    (
        &[0x62, 0xfc, 0x04, 0x10, 0xff, 0xf4],
        "push2 r31, r20",
        "push2 %r20, %r31",
    ),
    (
        &[0x62, 0xdc, 0x5c, 0x10, 0x8f, 0xc7],
        "pop2 r20, r31",
        "pop2 %r31, %r20",
    ),
    (
        &[0x62, 0xfc, 0xbc, 0x18, 0xff, 0xf1],
        "push2p r8, r17",
        "push2p %r17, %r8",
    ),
    (
        &[0x62, 0xd4, 0xec, 0x10, 0x8f, 0xc1],
        "pop2p r18, r9",
        "pop2p %r9, %r18",
    ),
    (
        &[0x62, 0xd4, 0x1c, 0x18, 0xff, 0xf4],
        "push2 r12, r12",
        "push2 %r12, %r12",
    ),
    (
        &[0x62, 0xdc, 0x1c, 0x18, 0xff, 0xf4],
        "push2 r12, r28",
        "push2 %r28, %r12",
    ),
    (&[0xd5, 0x08, 0x50], "pushp rax", "pushp %rax"),
    (&[0xd5, 0x08, 0x58], "popp rax", "popp %rax"),
    (&[0xd5, 0x08, 0x54], "pushp rsp", "pushp %rsp"),
    (&[0xd5, 0x08, 0x5c], "popp rsp", "popp %rsp"),
    (&[0xd5, 0x09, 0x50], "pushp r8", "pushp %r8"),
    (&[0xd5, 0x18, 0x50], "pushp r16", "pushp %r16"),
    (&[0xd5, 0x18, 0x5c], "popp r20", "popp %r20"),
    (&[0xd5, 0x19, 0x5f], "popp r31", "popp %r31"),
];

fn read(b: &[u8]) -> Instruction<'_> {
    decode_fields(DEFAULT, b, 0x1000, true).unwrap().0
}

#[test]
fn stack_llvm_fixtures() {
    for &(b, intel, _gas) in STACK {
        let (i, fields) = decode_fields(DEFAULT, b, 0x1000, true).unwrap();
        let name = intel.split_once(' ').unwrap().0;
        let paired = name.contains('2');
        let hint = name.ends_with('p');
        assert_eq!(i.mnemonic, name);
        assert!(i.available);
        assert_eq!(i.bytes, b);
        assert_eq!(
            i.modifiers,
            (if paired { EVEX } else { REX2 }) | if hint { PPX } else { 0 }
        );
        assert_eq!(width(&i), 64);
        assert_eq!(fields.prefixes.len, if paired { 4 } else { 2 });
        assert_eq!(fields.modrm, paired.then_some(5));
        assert_eq!(fields.opcode.offset, fields.prefixes.len);
        let all = if paired { 3 } else { 1 };
        let push = name.starts_with("push");
        assert_eq!(
            i.effects,
            Effects {
                reads: if push { all } else { 0 },
                writes: if push { 0 } else { all },
                ..Effects::default()
            }
        );
        let (disabled, _) = decode_fields(DEFAULT.with_options(0), b, i.ip, true).unwrap();
        assert!(!disabled.available);
        assert_eq!(disabled.code, i.code);
        for n in 0..b.len() {
            assert!(matches!(
                decode_fields(DEFAULT, &b[..n], 0, false),
                Err(Error::NeedMore(_))
            ));
            assert_eq!(
                decode_fields(DEFAULT, &b[..n], 0, true),
                Err(Error::Truncated)
            );
        }
        #[cfg(feature = "format")]
        for (syntax, expected) in [(Syntax::Intel, intel), (Syntax::Gas, _gas)] {
            let mut out = String::new();
            format(&i, syntax, &mut out).unwrap();
            assert_eq!(out, expected);
        }
        #[cfg(feature = "encode")]
        {
            assert_eq!(encode(&disabled, 0, &mut []), Err(Error::Profile));
            assert_eq!(encode(&i, 0, &mut []), Err(Error::Capacity(b.len())));
            let mut out = [0; 15];
            for record in [
                i,
                exact(&i, i.operands()).unwrap(),
                from_code(DEFAULT, i.code, i.modifiers, i.operands()).unwrap(),
            ] {
                assert_eq!(
                    encode_fields(&record, i.ip, &mut out),
                    Ok((b.len(), fields))
                );
                assert_eq!(&out[..b.len()], b);
            }
        }
    }
}

#[test]
fn pairs_reserved_fields_and_operands() {
    for (opcode, reg) in [(0xff, 0xf0), (0x8f, 0xc0)] {
        for w in [0, 0x80] {
            for (p1, p2, rm) in [
                (0x78, 0x18, reg + 3),    // U=0
                (0x7d, 0x18, reg + 3),    // pp=1
                (0x7e, 0x18, reg + 3),    // pp=2
                (0x7c, 0x08, reg + 3),    // ND=0
                (0x7c, 0x1c, reg + 3),    // NF=1
                (0x7c, 0x38, reg + 3),    // L=1
                (0x7c, 0x19, reg + 3),    // reserved bit
                (0x7c, 0x18, reg - 0x40), // memory with a missing disp32 must already be invalid
                (0x5c, 0x18, reg + 3),    // RSP as V
                (0x7c, 0x18, reg + 4),    // RSP as B
            ] {
                let b = [0x62, 0xf4, p1 | w, p2, opcode, rm];
                assert_eq!(
                    decode_fields(DEFAULT, &b, 0, true),
                    Err(Error::Invalid),
                    "{b:x?}"
                );
            }
            if opcode == 0x8f {
                let b = [0x62, 0xf4, 0x7c | w, 0x18, opcode, reg];
                assert_eq!(decode_fields(DEFAULT, &b, 0, true), Err(Error::Invalid));
            }
        }
    }
}

#[test]
fn stack_prefix_collisions() {
    let redundant = read(&[0x66, 0xd5, 0x08, 0x50]);
    assert_eq!(redundant.mnemonic, "pushp");
    assert_eq!(width(&redundant), 64);
    assert_eq!(redundant.bytes.len(), 4);
    let ordinary = read(&[0x48, 0x50]);
    assert_eq!(ordinary.mnemonic, "push");
    assert_eq!(ordinary.modifiers, 0);
    let plain = read(&[0xd5, 0, 0x50]);
    assert_eq!(plain.mnemonic, "push");
    assert_eq!(plain.modifiers, REX2);
    assert_ne!(redundant.code, plain.code);
    let small = read(&[0x66, 0xd5, 0x10, 0x58]);
    assert_eq!(small.mnemonic, "pop");
    assert_eq!(
        small.operands(),
        &[Register::gpr(16, 16).unwrap().operand()]
    );
    for mode in [16, 32] {
        let p = Profile::new(Target::X86, mode).with_options(APX);
        let (aad, _) = decode_fields(p, &[0xd5, 0x08, 0x50], 0, true).unwrap();
        assert_eq!(aad.mnemonic, "aad");
        assert_eq!(aad.bytes.len(), 2);
        assert!(decode_fields(p, STACK[0].0, 0, true).is_err());
    }
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 3];
        assert_eq!(encode(&redundant, 0, &mut out), Ok(3));
        assert_eq!(out, [0xd5, 8, 0x50]);
    }
}

#[cfg(feature = "encode")]
#[test]
fn stack_constructor_matrix_and_edits() {
    let r = |n| Register::gpr(n, 64).unwrap();
    let mut out = [0u8; 15];
    for a in 0..32 {
        for single in [pushp(DEFAULT, r(a)), popp(DEFAULT, r(a))] {
            let single = single.unwrap();
            let n = encode(&single, 0, &mut out).unwrap();
            let back = read(&out[..n]);
            assert_eq!(back.code, single.code);
            assert_eq!(back.operands(), single.operands());
        }
        for b in 0..32 {
            for (popping, result) in [
                (false, push2(DEFAULT, r(a), r(b))),
                (true, pop2(DEFAULT, r(a), r(b))),
                (false, push2p(DEFAULT, r(a), r(b))),
                (true, pop2p(DEFAULT, r(a), r(b))),
            ] {
                if a == 4 || b == 4 || popping && a == b {
                    assert_eq!(result, Err(Error::Invalid));
                    continue;
                }
                let i = result.unwrap();
                let n = encode(&i, 0, &mut out).unwrap();
                assert_eq!(n, 6);
                let back = read(&out[..n]);
                assert_eq!(back.code, i.code);
                assert_eq!(back.operands(), i.operands());
                assert_eq!(back.effects, i.effects);
            }
        }
    }
    assert!(push2(DEFAULT, Register::EAX, r(1)).is_err());
    assert!(popp(DEFAULT, Register::AX).is_err());
    assert!(pushp(DEFAULT, Register::opmask(0).unwrap()).is_err());
    assert_eq!(
        pop2(DEFAULT.with_options(0), r(0), r(1)),
        Err(Error::Profile)
    );
    assert!(pop2(Profile::new(Target::X86, 32).with_options(APX), r(0), r(1)).is_err());
    let mut i = read(STACK[0].0);
    i.operands[0] = r(31).into();
    i.operands[1] = r(20).into();
    assert_eq!(encode(&i, 0, &mut out), Ok(6));
    assert_eq!(&out[..6], STACK[4].0);
    let sentinel = out;
    i.operands[1] = Operand::Mem(r(0).memory(0, 64));
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
    i.operands[1] = r(20).into();
    i.modifiers |= PPX;
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
    let mut invalid = read(&[0x48, 1, 0xd8]);
    invalid.modifiers |= PPX;
    invalid.code |= 1 << 22;
    assert_eq!(encode(&invalid, 0, &mut out), Err(Error::Operand));
    assert_eq!(out, sentinel);
}
