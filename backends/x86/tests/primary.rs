use varcha_core::{Error, Flow, Instruction, Operand, Profile, Target};
use varcha_x86::{Register as R, *};
#[cfg(all(feature = "format", feature = "asm"))]
mod llvm;

fn decode_all(p: Profile, bytes: &[u8]) -> Instruction<'_> {
    let (i, _) = decode_fields(p, bytes, 0, true).unwrap();
    assert_eq!(i.bytes, bytes);
    for end in 0..bytes.len() {
        assert_eq!(
            decode_fields(p, &bytes[..end], 0, true).unwrap_err(),
            Error::Truncated
        );
        assert!(matches!(
            decode_fields(p, &bytes[..end], 0, false),
            Err(Error::NeedMore(_))
        ));
    }
    i
}

#[test]
fn legacy_shapes_are_visible_even_when_unavailable() {
    for (bytes, mnemonic) in [
        (&[0x27][..], "daa"),
        (&[0x2f], "das"),
        (&[0x37], "aaa"),
        (&[0x3f], "aas"),
        (&[0x60], "pushad"),
        (&[0x61], "popad"),
        (&[0xce], "into"),
        (&[0xd4, 10], "aam"),
    ] {
        let i = decode_all(DEFAULT, bytes);
        assert_eq!(i.mnemonic, mnemonic);
        assert!(!i.available);
        let d = diagnostics(&i, None).unwrap();
        assert_eq!(d.fault, Some(Exception::InvalidOpcode));
        assert!(d.invalid_mode);
        assert_eq!(
            decode_fields(
                DEFAULT.with_options(ALL_FEATURES | STRICT_ENCODING),
                bytes,
                0,
                true
            )
            .unwrap_err(),
            Error::Invalid
        );
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut [0; 15]), Err(Error::Profile));
        let j = decode_all(Profile::new(Target::X86, 32), bytes);
        assert_eq!(j.mnemonic, mnemonic);
        assert!(j.available);
        assert_eq!(j.effects, i.effects);
        let f = j.effects;
        match bytes[0] {
            0x27 | 0x2f => assert_eq!(
                (f.read, f.written, f.undefined),
                (CF | AF, STATUS & !OF, OF)
            ),
            0x37 | 0x3f => assert_eq!(
                (f.read, f.written, f.undefined),
                (AF, CF | AF, STATUS & !(CF | AF))
            ),
            // INTO tests OF and pushes the flags image. Delivery through an
            // interrupt gate clears IF.
            0xce => assert_eq!(
                (j.flow, f.read, f.cleared),
                (Flow::Trap, STATUS | IF | DF | AC, IF)
            ),
            _ => {}
        }
    }
    assert_eq!(decode_all(DEFAULT, &[0xf1]).flow, Flow::Trap);
    // D5 starts a REX2 instruction in long mode.
    assert!(matches!(
        decode_fields(DEFAULT, &[0xd5, 0], 0, true),
        Err(Error::Truncated)
    ));
}

#[test]
fn port_and_table_accesses_have_distinct_implicit_widths() {
    for p in [
        Profile::new(Target::X86, 16),
        Profile::new(Target::X86, 32),
        DEFAULT,
    ] {
        for addr in [false, true] {
            let b = [0x67, 0xd7];
            let i = decode_all(p, if addr { &b } else { &b[1..] });
            let [Operand::Mem(m)] = i.operands() else {
                panic!()
            };
            assert_eq!(m.index, R::AL.id());
            assert_eq!(m.width, 8);
            let base = R::from_id(m.base).unwrap();
            assert_eq!(base.index(), 3);
            assert_eq!(base.bits(), address_bits(p, i.modifiers) as u16);
            assert_eq!((i.effects.reads, i.effects.writes), (1, 0));
        }
    }
    let i = decode_all(DEFAULT, &[0x4f, 0xed]);
    assert_eq!(i.operands(), [R::EAX.operand(), R::DX.operand()]);
    assert_eq!((i.effects.reads, i.effects.writes), (2, 1));
    let i = decode_all(DEFAULT, &[0x66, 0xe7, 0xff]);
    assert_eq!(i.operands(), [Operand::Imm(255), R::AX.operand()]);
    assert_eq!((i.effects.reads, i.effects.writes), (3, 0));
    assert_eq!(diagnostics(&i, Some(3)).unwrap().fault, None);
}

#[test]
fn bound_or_evex_is_decided_before_parsing_the_map() {
    for mode in [16, 32] {
        let p = Profile::new(Target::X86, mode);
        let i = decode_all(p, &[0x62, 0x18]);
        assert_eq!(i.mnemonic, "bound");
        assert_eq!(i.effects.writes, 0);
        assert_eq!(i.effects.reads, 3);
        assert!(matches!(i.operands[1], Operand::Mem(m) if u32::from(m.width)==mode*2));
        let i = decode_all(p, &[0x62, 0xf1, 0x7c, 0x48, 0x58, 0xc0]);
        assert_eq!(i.mnemonic, "vaddps");
    }
    assert_ne!(
        decode_fields(DEFAULT, &[0x62, 0x18], 0, true)
            .ok()
            .map(|(i, _)| i.mnemonic),
        Some("bound")
    );
}

#[test]
fn return_width_and_two_separate_immediate_fields() {
    for (op, bits) in [(&[0x66, 0xcf][..], 16), (&[0xcf], 32), (&[0x48, 0xcf], 64)] {
        let i = decode_all(DEFAULT, op);
        assert_eq!((width(&i), i.flow), (bits, Flow::Return));
        assert_eq!(
            i.effects.written,
            STATUS | DF | IF | if bits > 16 { AC } else { 0 }
        );
        assert_eq!(flags(&i, None).may_preserve, IF);
    }
    let raw = [0x66, 0xc8, 0x34, 0x12, 0xff];
    let i = decode_all(DEFAULT, &raw);
    let fields = decode_fields(DEFAULT, &raw, 0, true).unwrap().1;
    assert_eq!(fields.immediate, Some(Span { offset: 2, len: 2 }));
    assert_eq!(fields.immediate2, Some(Span { offset: 4, len: 1 }));
    assert_eq!(i.operands(), [Operand::Imm(0x1234), Operand::Imm(255)]);
    assert_eq!((i.effects.reads, i.effects.writes), (3, 0));
    #[cfg(feature = "encode")]
    {
        let mut j = i;
        let mut b = [0xcc; 5];
        j.operands[1] = Operand::Imm(256);
        assert_eq!(encode(&j, 0, &mut b), Err(Error::Range));
        assert_eq!(b, [0xcc; 5]);
        j.operands[1] = Operand::Imm(1);
        assert_eq!(encode(&j, 0, &mut b[..4]), Err(Error::Capacity(5)));
        assert_eq!(b, [0xcc; 5]);
        assert_eq!(encode_fields(&j, 0, &mut b), Ok((5, fields)));
        assert_eq!(b, [0x66, 0xc8, 0x34, 0x12, 1]);
    }
}

#[cfg(feature = "asm")]
#[test]
fn rejects_stale_indices_and_incompatible_widths() {
    use Mnemonic::*;
    use Modifiers as M;
    let mut i = select(DEFAULT, Xlatb, &[], M::ADDRESS_OVERRIDE).unwrap();
    let mut b = [0; 15];
    assert_eq!(encode(&i, 0, &mut b), Ok(2));
    assert_eq!(b[..2], [0x67, 0xd7]);
    let Operand::Mem(m) = &mut i.operands[0] else {
        panic!()
    };
    m.index = R::CL.id();
    assert_eq!(encode(&i, 0, &mut b), Err(Error::Operand));
    assert!(select(DEFAULT, In, &[R::AH.operand(), R::DX.operand()], M::NONE).is_err());
    assert!(select(DEFAULT, Out, &[Operand::Imm(0), R::RAX.operand()], M::NONE).is_err());
    assert!(select(DEFAULT, Out, &[R::EDX.operand(), R::AL.operand()], M::NONE).is_err());
    assert!(select(DEFAULT, In, &[R::AL.operand(), Operand::Imm(256)], M::NONE).is_err());
    let p = Profile::new(Target::X86, 32);
    assert!(
        select(
            p,
            Bound,
            &[R::EAX.operand(), Operand::Mem(R::ECX.memory(0, 32))],
            M::NONE
        )
        .is_err()
    );
}

#[cfg(all(feature = "format", feature = "asm"))]
#[test]
#[ignore = "Requires llvm-mc"]
fn llvm_primary_assembly() {
    use Mnemonic::*;
    use Modifiers as M;
    use varcha_core::Syntax::*;
    let mut cases = Vec::new();
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode);
        let mut add = |op, args: &[Operand<'_>]| cases.push(select(p, op, args, M::NONE).unwrap());
        for r in [R::AL, R::AX, R::EAX] {
            for port in [Operand::Imm(255), R::DX.operand()] {
                add(In, &[r.operand(), port]);
                add(Out, &[port, r.operand()]);
            }
        }
        add(Xlatb, &[]);
        add(Enter, &[Operand::Imm(0x1234), Operand::Imm(255)]);
        add(Iret, &[]);
        add(Iretd, &[]);
        if mode != 64 {
            for op in [Daa, Das, Aaa, Aas, Pusha, Pushad, Popa, Popad, Into] {
                add(op, &[]);
            }
            for r in [R::AX, R::EAX] {
                add(
                    Bound,
                    &[r.operand(), Operand::Mem(R::EBX.memory(4, r.bits() * 2))],
                );
            }
        } else {
            add(Iretq, &[]);
        }
        for bits in [32, 64] {
            if mode != 64 && bits == 64 {
                continue;
            }
            for release in [None, Some(12)] {
                cases.push(retf(p, bits, release).unwrap());
            }
        }
    }
    for syntax in [Intel, Gas] {
        let lines = cases
            .iter()
            .map(|i| {
                let mut s = format!(".code{}\n", i.profile.mode);
                format(i, syntax, &mut s).unwrap();
                s
            })
            .collect::<Vec<_>>();
        let output = llvm::assemble(&lines, syntax);
        for ((bytes, i), src) in output.iter().zip(&cases).zip(&lines) {
            let mut b = [0; 15];
            let len = encode(i, 0, &mut b).unwrap();
            // LLVM places the address override ahead of the operand override.
            if i.mnemonic == "bound" && b[..2] == [0x66, 0x67] && bytes.starts_with(&[0x67, 0x66]) {
                b.swap(0, 1);
            }
            assert_eq!(&b[..len], bytes, "{src}");
        }
    }
    eprintln!("{} independent Intel and GAS assemblies", cases.len() * 2);
}
