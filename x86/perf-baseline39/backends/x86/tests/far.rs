use varcha_core::{Error, Flow, Operand, Profile, Target};
use varcha_x86::*;

#[cfg(all(feature = "encode", feature = "format"))]
mod llvm;

fn profile(mode: u32) -> Profile {
    Profile::new(Target::X86, mode).with_options(ALL_FEATURES)
}

#[cfg(feature = "encode")]
fn encoded(i: &varcha_core::Instruction<'_>, ip: u64) -> Vec<u8> {
    let mut dst = [0; 15];
    let n = encode(i, ip, &mut dst).unwrap();
    assert_eq!(encode(i, ip, &mut []), Err(Error::Capacity(n)));
    dst[..n].to_vec()
}

#[test]
fn direct_offsets_precede_selectors_and_do_not_rebase() {
    // iced DecoderTest16/32 Call_ptr1616, Call_ptr1632, Jmp_ptr1616, Jmp_ptr1632.
    for mode in [16, 32] {
        let p = profile(mode);
        for opcode in [0x9a, 0xea] {
            for pointer in [
                FarPointer::new16(0x7856, 0x3412),
                FarPointer::new32(0xbc9a, 0x78563412),
            ] {
                let bits = pointer.offset_bits();
                let mut src = Vec::new();
                if mode != u32::from(bits) {
                    src.push(0x66);
                }
                src.push(opcode);
                let pos = src.len() as u8;
                let len = bits / 8;
                src.extend_from_slice(&pointer.offset().to_le_bytes()[..usize::from(len)]);
                src.extend_from_slice(&pointer.selector().to_le_bytes());
                let (i, f) = decode_fields(p, &src, 0xfffc, true).unwrap();
                assert!(i.available);
                assert_eq!(
                    i.flow,
                    if opcode == 0x9a {
                        Flow::Call
                    } else {
                        Flow::Branch
                    }
                );
                assert_eq!(i.operands(), [pointer.operand()]);
                assert_eq!(
                    i.operands[0],
                    Operand::Imm(if bits == 16 {
                        0x7856_3412
                    } else {
                        0xbc9a_7856_3412
                    })
                );
                assert_eq!(far_pointer(&i), Some(pointer));
                assert_eq!(far_offset_bits(&i), Some(u16::from(bits)));
                assert_eq!((i.effects.reads, i.effects.writes), (1, 0));
                assert_eq!(f.immediate, Some(Span { offset: pos, len }));
                assert_eq!(
                    f.immediate2,
                    Some(Span {
                        offset: pos + len,
                        len: 2
                    })
                );
                assert_eq!(f.displacement, None);
                assert_eq!(
                    decode_summary(p, &src, 0xfffc, 9, true).unwrap(),
                    varcha_core::Summary::from_instruction(&i, 9)
                );
                for n in 0..src.len() {
                    assert_eq!(decode_fields(p, &src[..n], 0, true), Err(Error::Truncated));
                    assert!(matches!(
                        decode_summary(p, &src[..n], 0, 0, false),
                        Err(Error::NeedMore(_))
                    ));
                }
                #[cfg(feature = "encode")]
                {
                    let built = if opcode == 0x9a {
                        far_call(p, pointer)
                    } else {
                        far_jmp(p, pointer)
                    }
                    .unwrap();
                    assert_eq!(encoded(&built, 0x234567), src);
                    assert_eq!(
                        encoded(&from_code(p, i.code, 0, i.operands()).unwrap(), 0),
                        src
                    );
                    let mut dst = [0; 15];
                    assert_eq!(encode_fields(&i, u64::MAX, &mut dst), Ok((src.len(), f)));
                    assert_eq!(&dst[..src.len()], src);
                }
            }
        }
    }
}

#[test]
fn memory_pointer_includes_the_selector_and_amd_rex_w_is_distinct() {
    // Intel SDM Vol. 2A CALL FF /3, JMP FF /5. AMD64 APM Vol. 3
    // limits offsets in these memory forms to 16 or 32 bits.
    for mode in [16, 32, 64] {
        for amd in [0, AMD_BRANCHES] {
            let p = profile(mode).with_options(ALL_FEATURES | amd);
            for mr in [0x18, 0x28] {
                for (prefix, bits) in [
                    (&[][..], if mode == 16 { 16 } else { 32 }),
                    (&[0x66][..], if mode == 16 { 32 } else { 16 }),
                    (&[0x44][..], 32),
                    (&[0x48][..], if amd == 0 { 64 } else { 32 }),
                    (&[0x66, 0x4c][..], if amd == 0 { 64 } else { 32 }),
                ] {
                    if mode != 64 && prefix.iter().any(|b| *b < 0x50) {
                        continue;
                    }
                    let src = [prefix, &[0xff, mr]].concat();
                    let (i, fields) = decode_fields(p, &src, 0, true).unwrap();
                    assert_eq!(
                        i.flow,
                        if mr == 0x18 {
                            Flow::Call
                        } else {
                            Flow::Indirect
                        }
                    );
                    assert!(i.available);
                    assert_eq!(i.bytes, src);
                    assert_eq!(far_offset_bits(&i), Some(bits));
                    assert_eq!(far_pointer(&i), None);
                    assert_eq!(fields.modrm, Some(prefix.len() as u8 + 1));
                    assert_eq!((i.effects.reads, i.effects.writes), (1, 0));
                    let [Operand::Mem(mem)] = i.operands() else {
                        panic!()
                    };
                    assert_eq!(mem.width, bits + 16);
                    #[cfg(feature = "encode")]
                    {
                        let mut canonical = match (mode, bits) {
                            (_, 64) => vec![0x48],
                            (16, 32) | (32 | 64, 16) => vec![0x66],
                            _ => vec![],
                        };
                        canonical.extend([0xff, mr]);
                        assert_eq!(encoded(&i, 0), canonical);
                        assert_eq!(
                            encoded(&far_indirect(p, mr == 0x18, *mem).unwrap(), 0),
                            canonical
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn invalid_shapes_are_unavailable_and_strictly_rejected() {
    for b in [
        &[0x9a, 1, 2, 3, 4, 5, 6][..],
        &[0x66, 0xea, 1, 2, 3, 4],
        &[0x48, 0x9a, 1, 2, 3, 4, 5, 6],
        &[0xff, 0xd8],
        &[0xff, 0xeb],
        &[0xf0, 0xff, 0x18],
    ] {
        let (i, _) = decode_fields(DEFAULT, b, 0, true).unwrap();
        let d = diagnostics(&i, None).unwrap();
        assert_eq!(d.fault, Some(Exception::InvalidOpcode));
        assert_eq!(d.invalid_mode, b.contains(&0x9a) || b.contains(&0xea));
        assert_eq!(d.invalid_operand, matches!(b, [0xff, 0xd8 | 0xeb]));
        assert!(!i.available);
        assert_eq!(i.bytes, b);
        let strict = DEFAULT.with_options(ALL_FEATURES | STRICT_ENCODING);
        assert_eq!(decode_fields(strict, b, 0, true), Err(Error::Invalid));
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
    }
    for b in [
        &[0xe9, 0, 0, 0, 0][..],
        &[0xff, 0x10],
        &[0xff, 0x20],
        &[0x9b],
    ] {
        let (i, _) = decode_fields(DEFAULT, b, 0, true).unwrap();
        assert_eq!(far_offset_bits(&i), None);
        assert_eq!(far_pointer(&i), None);
    }
}

#[cfg(feature = "encode")]
#[test]
fn checked_edits_enforce_both_fields_and_full_memory_sizes() {
    let mut out = [0xcc; 15];
    for pointer in [
        FarPointer::new16(u16::MAX, u16::MAX),
        FarPointer::new32(u16::MAX, u32::MAX),
    ] {
        assert!(far_call(DEFAULT, pointer).is_err());
        let mut i = far_jmp(profile(32), pointer).unwrap();
        let high = 1u64 << (pointer.offset_bits() + 16);
        for bad in [Operand::Imm(high), Operand::Signed(-1), Operand::Target(0)] {
            i.operands[0] = bad;
            assert!(far_pointer(&i).is_none());
            assert!(encode_fields(&i, 0, &mut out).is_err());
            assert_eq!(out, [0xcc; 15]);
        }
        i.operands[0] = Operand::Imm(0);
        assert_eq!(far_pointer(&i).unwrap().offset(), 0);
        assert_eq!(encoded(&i, 0).last(), Some(&0));
        i.profile.target = Target::Arm;
        assert_eq!(far_offset_bits(&i), None);
    }
    let mem = Register::RAX.memory(0, 80);
    let amd = DEFAULT.with_options(ALL_FEATURES | AMD_BRANCHES);
    assert!(far_indirect(amd, true, mem).is_err());
    let mut i = far_indirect(DEFAULT, false, mem).unwrap();
    for bad in [
        Register::RAX.operand(),
        Operand::Mem(Register::RAX.memory(0, 64)),
        Operand::Target(0),
    ] {
        i.operands[0] = bad;
        assert!(encode(&i, 0, &mut out).is_err());
        assert_eq!(out, [0xcc; 15]);
    }
}

#[cfg(feature = "encode")]
#[test]
fn rebase_the_pointer_location_only() {
    let b = [0x48, 0xff, 0x1d, 0xf9, 0x0f, 0, 0];
    let (i, f) = decode_fields(DEFAULT, &b, 0x1000, true).unwrap();
    let Operand::Mem(m) = i.operands[0] else {
        panic!()
    };
    assert_eq!((m.width, m.target), (80, Some(0x2000)));
    assert_eq!(f.displacement, Some(Span { offset: 3, len: 4 }));
    assert_eq!(f.immediate, None);
    assert_eq!(
        encoded(&i, 0x2000),
        [0x48, 0xff, 0x1d, 0xf9, 0xff, 0xff, 0xff]
    );
    assert_eq!(encode(&i, 1 << 40, &mut []), Err(Error::Range));
}

#[cfg(feature = "asm")]
#[test]
fn far_names_resolve_without_confusing_near_pointers() {
    let p = profile(32);
    for (name, op, byte) in [
        ("lcall", Mnemonic::CallFar, 0x9a),
        ("ljmp", Mnemonic::JmpFar, 0xea),
    ] {
        assert_eq!(Mnemonic::named(name), Ok(op));
        let short = FarPointer::new16(0x5678, 0x1234);
        let i = select(p, op, &[short.operand()], Modifiers::BRANCH16).unwrap();
        assert_eq!(encoded(&i, 0), [0x66, byte, 0x34, 0x12, 0x78, 0x56]);
        let long = FarPointer::new32(0xabcd, 0x12345678);
        let i = select(p, op, &[long.operand()], Modifiers::NONE).unwrap();
        assert_eq!(encoded(&i, 0), [byte, 0x78, 0x56, 0x34, 0x12, 0xcd, 0xab]);
        assert!(select(p, op, &[Operand::Target(0)], Modifiers::NONE).is_err());
        assert!(select(p, op, &[long.operand()], Modifiers::NEAR).is_err());
        let mem = Operand::Mem(Register::RAX.memory(0, 32));
        let i = select(DEFAULT, op, &[mem], Modifiers::NONE).unwrap();
        assert_eq!(far_offset_bits(&i), Some(16));
        assert!(select(DEFAULT, op, &[mem], Modifiers::BND).is_err());
    }
}

#[cfg(feature = "format")]
#[test]
fn prints_selector_first_without_label_resolution() {
    use varcha_core::Syntax::*;
    for (p, bytes, expected) in [
        (
            profile(32),
            &[0x66, 0x9a, 0x12, 0x34, 0x56, 0x78][..],
            [
                "data16 call far 0x7856:0x3412",
                "lcallw $0x7856, $0x3412",
                "call word 0x7856:0x3412",
                "data16 call far ptr 7856h:3412h",
            ],
        ),
        (
            DEFAULT,
            &[0x48, 0xff, 0x28],
            [
                "jmp far tbyte ptr [rax]",
                "ljmpq *(%rax)",
                "jmp qword far [rax]",
                "jmp far tbyte ptr [rax]",
            ],
        ),
    ] {
        let (i, _) = decode_fields(p, bytes, 0, true).unwrap();
        for (syntax, want) in [Intel, Gas, Nasm, Masm].into_iter().zip(expected) {
            let mut out = String::new();
            format(&i, syntax, &mut out).unwrap();
            assert_eq!(out, want);
        }
    }
}

#[cfg(all(feature = "encode", feature = "format"))]
#[test]
#[ignore = "Requires llvm-mc"]
fn gas_far_encodings_with_llvm() {
    use varcha_core::Syntax::Gas;
    let mut cases = Vec::new();
    for mode in [16, 32, 64] {
        let p = profile(mode);
        let base = Register::gpr(3, mode as u16).unwrap();
        for call in [true, false] {
            if mode != 64 {
                for ptr in [
                    FarPointer::new16(0x7654, 0x3210),
                    FarPointer::new32(0x7654, 0xabcdef01),
                ] {
                    cases.push(
                        if call {
                            far_call(p, ptr)
                        } else {
                            far_jmp(p, ptr)
                        }
                        .unwrap(),
                    );
                }
            }
            for width in [32, 48, 80] {
                if width == 80 && mode != 64 {
                    continue;
                }
                for disp in [0, 7, -128, 0x4321] {
                    cases.push(far_indirect(p, call, base.memory(disp, width)).unwrap());
                }
            }
        }
    }
    let lines = cases
        .iter()
        .map(|i| {
            let mut line = format!(".code{}\n", i.profile.mode);
            format(i, Gas, &mut line).unwrap();
            line
        })
        .collect::<Vec<_>>();
    let output = llvm::assemble(&lines, Gas);
    for ((i, b), line) in cases.iter().zip(output).zip(&lines) {
        assert_eq!(encoded(i, 0), b, "{line}");
    }
    assert_eq!(cases.len(), 64);
}
