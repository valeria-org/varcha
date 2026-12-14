use varcha_core::{Error, Operand, Profile, Target};
use varcha_x86::{Register as R, *};
#[cfg(all(feature = "format", feature = "asm"))]
mod llvm;

#[test]
fn segment_moves_keep_the_field_distinct_from_the_gpr_width() {
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode);
        for field in 0..8 {
            for op in [0x8c, 0x8e] {
                for (prefix, wide, extended) in [
                    (&[][..], false, false),
                    (&[0x66][..], false, false),
                    (&[0x45][..], false, true),
                    (&[0x66, 0x4d][..], true, true),
                ] {
                    if extended && mode != 64 {
                        continue;
                    }
                    let bits = if wide {
                        64
                    } else if (mode == 16) ^ prefix.contains(&0x66) {
                        16
                    } else {
                        32
                    };
                    for mem in [false, true] {
                        let mut b = prefix.to_vec();
                        b.extend([op, (if mem { 0x40 } else { 0xc0 }) | field << 3 | 2]);
                        if mem {
                            b.push(7)
                        }
                        let i = decode_fields(p, &b, 0, true).unwrap().0;
                        assert_eq!(i.bytes, b);
                        let idx = usize::from(op == 0x8c);
                        let Operand::Reg(id) = i.operands[idx] else {
                            panic!()
                        };
                        let reg = R::from_id(id).unwrap();
                        assert_eq!(
                            (reg.index(), reg.bits(), reg.is_segment()),
                            (field, 16, field < 6)
                        );
                        if field < 6 {
                            assert_eq!(R::segment(field), Ok(reg));
                        } else {
                            assert_eq!(R::segment(field), Err(Error::Operand));
                        }
                        if mem {
                            let Operand::Mem(m) = i.operands[1 - idx] else {
                                panic!()
                            };
                            assert_eq!(m.width, 16);
                        } else {
                            assert_eq!(
                                i.operands[1 - idx],
                                R::gpr(if extended { 10 } else { 2 }, bits)
                                    .unwrap()
                                    .operand()
                            );
                        }
                        assert_eq!((i.effects.reads, i.effects.writes), (2, 1));
                        let valid = field < 6 && !(op == 0x8e && field == 1);
                        let d = diagnostics(&i, None).unwrap();
                        assert_eq!((i.available, d.invalid_operand), (valid, !valid));
                        let strict = decode_fields(p.with_options(STRICT_ENCODING), &b, 0, true);
                        if !valid {
                            assert_eq!(strict.unwrap_err(), Error::Invalid);
                            assert_eq!(d.fault, Some(Exception::InvalidOpcode));
                            #[cfg(feature = "encode")]
                            assert_eq!(encode(&i, 0, &mut [0; 15]), Err(Error::Profile));
                        } else {
                            assert!(strict.is_ok());
                            #[cfg(feature = "asm")]
                            {
                                let j = select(p, Mnemonic::Mov, i.operands(), Modifiers::NONE)
                                    .unwrap();
                                let mut out = [0; 15];
                                let len = encode(&j, 0, &mut out).unwrap();
                                let k = decode_fields(p, &out[..len], 0, true).unwrap().0;
                                assert_eq!(k.operands(), i.operands());
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn stack_forms_use_fixed_segments_and_mode_specific_sizes() {
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode);
        for (seg, opcode) in [
            (R::ES, 6),
            (R::CS, 14),
            (R::SS, 22),
            (R::DS, 30),
            (R::FS, 0xa0),
            (R::GS, 0xa8),
        ] {
            for pop in [false, true] {
                for alternate in [false, true] {
                    let bits = match (mode, alternate) {
                        (16, true) => 32,
                        (_, true) => 16,
                        _ => mode as u8,
                    };
                    let valid = (seg != R::CS || !pop) && (mode != 64 || seg.index() >= 4);
                    #[cfg(feature = "encode")]
                    assert_eq!(
                        segment_stack(p, seg, pop, bits).is_ok(),
                        valid,
                        "{mode} {seg:?} pop={pop} {bits}"
                    );
                    if seg == R::CS && pop {
                        continue;
                    }
                    let mut b = Vec::new();
                    if alternate {
                        b.push(0x66)
                    }
                    if seg.index() >= 4 {
                        b.push(0x0f)
                    }
                    b.push(opcode + u8::from(pop));
                    let i = decode_fields(p, &b, 0, true).unwrap().0;
                    assert_eq!(i.operands(), [seg.operand()]);
                    assert_eq!(i.available, valid);
                    assert_eq!(diagnostics(&i, None).unwrap().invalid_mode, !valid);
                    assert_eq!(
                        (i.effects.reads, i.effects.writes),
                        (u8::from(!pop), u8::from(pop))
                    );
                    if valid {
                        assert_eq!(width(&i), bits.into());
                        #[cfg(feature = "encode")]
                        {
                            let j = segment_stack(p, seg, pop, bits).unwrap();
                            let mut out = [0; 15];
                            let n = encode(&j, 0, &mut out).unwrap();
                            assert_eq!(out[..n], b);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(feature = "asm")]
#[test]
fn editing_rejects_reserved_fields_and_wrong_register_classes() {
    let fs = R::FS.operand();
    let mut i = select(DEFAULT, Mnemonic::Push, &[fs], Modifiers::NONE).unwrap();
    assert_eq!(i.code, push(DEFAULT, R::FS).unwrap().code);
    assert_eq!(pop(DEFAULT, R::GS).unwrap().operands(), [R::GS.operand()]);
    assert!(pop(Profile::new(Target::X86, 16), R::CS).is_err());
    i.operands[0] = R::GS.operand();
    let mut out = [0xcc; 15];
    assert!(encode(&i, 0, &mut out).is_err());
    let mut j = mov(DEFAULT, fs, R::AX.operand()).unwrap();
    for invalid in [R::CS, R::AX, R::from_id(260).unwrap()] {
        j.operands[0] = invalid.operand();
        assert!(encode(&j, 0, &mut out).is_err());
    }
    assert!(mov(DEFAULT, fs, Operand::Mem(R::RAX.memory(0, 32))).is_err());
    assert!(mov(DEFAULT, fs, R::GS.operand()).is_err());
    assert!(mov(DEFAULT, R::AL.operand(), fs).is_err());
    let mut k = mov(DEFAULT, R::AX.operand(), R::DX.operand()).unwrap();
    k.operands[1] = fs;
    assert!(encode(&k, 0, &mut out).is_err());
    assert_eq!(out, [0xcc; 15]);
}

#[cfg(all(feature = "format", feature = "asm"))]
#[test]
#[ignore = "Requires llvm-mc"]
fn llvm_segments() {
    use varcha_core::Syntax::*;
    let mut cases = Vec::new();
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode);
        for s in [R::ES, R::CS, R::SS, R::DS, R::FS, R::GS] {
            for pop in [false, true] {
                if pop && s == R::CS {
                    continue;
                }
                if mode != 64 || s.index() >= 4 {
                    cases.push(segment_stack(p, s, pop, mode as u8).unwrap());
                    cases.push(segment_stack(p, s, pop, if mode == 16 { 32 } else { 16 }).unwrap());
                }
                let base = match mode {
                    16 => R::gpr(3, 16).unwrap(),
                    32 => R::EBX,
                    _ => R::RBX,
                };
                for r in [
                    Operand::Mem(base.memory(7, 16)),
                    if mode == 16 { R::AX } else { R::EAX }.operand(),
                ] {
                    let (dst, src) = if pop {
                        (s.operand(), r)
                    } else {
                        (r, s.operand())
                    };
                    cases.push(mov(p, dst, src).unwrap());
                }
            }
        }
    }
    let mut total = 0;
    for syntax in [Intel, Gas] {
        // llvm-mc Intel syntax infers a word operand from a segment name
        // even in 32/64-bit modes. GAS has an explicit size suffix.
        let cases = cases
            .iter()
            .copied()
            .filter(|i| {
                syntax == Gas || i.mnemonic == "mov" || (i.profile.mode == 16 && width(i) == 16)
            })
            .collect::<Vec<_>>();
        total += cases.len();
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
            assert_eq!(&b[..len], bytes, "{src}");
        }
    }
    eprintln!("{total} independent Intel and GAS assemblies");
}
