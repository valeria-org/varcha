use varcha_core::*;
use varcha_x86::*;

// LLVM 21.1 llvm-mc -triple=x86_64 -show-encoding --output-asm-variant=1.
// Text uses Intel's FCOMIP spelling, hexadecimal displacements and st for the fixed top.
const LLVM: &[(&[u8], &str)] = &[
    (&[0x41, 0xd8, 0x42, 8], "fadd dword ptr [r10 + 8]"),
    (&[0xdc, 0x0d, 4, 0, 0, 0], "fmul qword ptr [rip + 4]"),
    (&[0xd8, 0xe4], "fsub st, st(4)"),
    (&[0xdc, 0xe3], "fsubr st(3), st"),
    (&[0xde, 0xe9], "fsubp st(1), st"),
    (&[0xde, 0xf2], "fdivrp st(2), st"),
    (&[0xde, 0xc3], "faddp st(3), st"),
    (&[0xd8, 0xd5], "fcom st(5)"),
    (&[0xdb, 0xea], "fucomi st, st(2)"),
    (&[0xdf, 0xf4], "fcomip st, st(4)"),
    (&[0xd9, 0xcd], "fxch st(5)"),
    (&[0xdd, 0xeb], "fucomp st(3)"),
    (&[0x41, 0xdb, 0x6a, 0xf0], "fld tbyte ptr [r10 - 0x10]"),
    (&[0x41, 0xdb, 0x7c, 0x24, 8], "fstp tbyte ptr [r12 + 8]"),
    (&[0xdd, 0x0d, 4, 0, 0, 0], "fisttp qword ptr [rip + 4]"),
    (&[0xdf, 3], "fild word ptr [rbx]"),
    (&[0xdf, 0xe0], "fnstsw ax"),
    (&[0xdb, 0xe3], "fninit"),
    (&[0xd9, 0xeb], "fldpi"),
    (&[0xdd, 0x30], "fnsave [rax]"),
    (&[0xdd, 0x20], "frstor [rax]"),
    (&[0xd9, 0x20], "fldenv [rax]"),
    (&[0xd9, 0x30], "fnstenv [rax]"),
    (&[0xdb, 0xdf], "fcmovnu st, st(7)"),
    (&[0xda, 0xd6], "fcmovbe st, st(6)"),
    (&[0xd5, 0x11, 0xdd, 0], "fld qword ptr [r24]"),
    (&[0xdf, 0x6d, 0], "fild qword ptr [rbp]"),
    (&[0xdf, 0x7d, 8], "fistp qword ptr [rbp + 8]"),
    (&[0xdb, 8], "fisttp dword ptr [rax]"),
    (&[0xdf, 0x13], "fist word ptr [rbx]"),
    (&[0x41, 0xdf, 0x22], "fbld tbyte ptr [r10]"),
    (&[0xdf, 0x75, 0], "fbstp tbyte ptr [rbp]"),
    (&[0xde, 0xd9], "fcompp"),
    (&[0xda, 0xe9], "fucompp"),
    (&[0xdd, 0xc7], "ffree st(7)"),
    (&[0xd9, 0xf3], "fpatan"),
    (&[0xd9, 0xfd], "fscale"),
    (&[0xd9, 0xf9], "fyl2xp1"),
    (&[0xd9, 0xfb], "fsincos"),
    (&[0xd9, 0x7d, 0], "fnstcw word ptr [rbp]"),
    (&[0xd9, 0xf6], "fdecstp"),
    (&[0xd9, 0xf7], "fincstp"),
    (&[0x9b], "wait"),
];

fn read(b: &[u8]) -> Instruction<'_> {
    decode_fields(DEFAULT, b, 0x1000, true).unwrap().0
}
#[cfg(feature = "format")]
fn render(i: &Instruction<'_>, syntax: Syntax) -> String {
    let mut out = String::new();
    format(i, syntax, &mut out).unwrap();
    out
}
#[cfg(feature = "encode")]
fn bytes(i: &Instruction<'_>, ip: u64) -> Vec<u8> {
    let mut out = [0u8; 15];
    let len = encode(i, ip, &mut out).unwrap();
    out[..len].to_vec()
}
#[test]
fn llvm_examples_all_splits() {
    assert_eq!(LLVM.len(), 43);
    for &(b, text) in LLVM {
        let state = State { a: 20, b: 42 };
        let (i, f) = decode_fields(DEFAULT, b, 0x1000, true).unwrap();
        assert_eq!(i.mnemonic, text.split_ascii_whitespace().next().unwrap());
        assert_eq!(i.bytes, b);
        assert!(i.available);
        assert_eq!(i.flow, Flow::Next);
        assert_eq!(
            f.modrm,
            if b[0] == 0x9b {
                None
            } else {
                Some(f.opcode.offset + 1)
            }
        );
        assert_eq!(decode(DEFAULT, b, i.ip, state, true), Ok((i, state)));
        for cut in 0..b.len() {
            assert!(matches!(
                decode(DEFAULT, &b[..cut], i.ip, state, false),
                Err(Error::NeedMore(_))
            ));
            assert_eq!(
                decode(DEFAULT, &b[..cut], i.ip, state, true),
                Err(Error::Truncated)
            );
        }
        #[cfg(feature = "format")]
        assert_eq!(render(&i, Syntax::Intel), text);
        #[cfg(feature = "encode")]
        {
            assert_eq!(encode(&i, i.ip, &mut []), Err(Error::Capacity(b.len())));
            let mut out = [0x5a; 15];
            assert_eq!(
                encode(&i, i.ip, &mut out[..b.len() - 1]),
                Err(Error::Capacity(b.len()))
            );
            assert_eq!(out, [0x5a; 15]);
            assert_eq!(
                encode_fields(&i, i.ip, &mut out[..b.len()]),
                Ok((b.len(), f))
            );
            assert_eq!(&out[..b.len()], b);
            assert_eq!(bytes(&exact(&i, i.operands()).unwrap(), i.ip), b);
            assert_eq!(
                bytes(
                    &from_code(DEFAULT, i.code, i.modifiers, i.operands()).unwrap(),
                    i.ip
                ),
                b
            );
        }
    }
}

#[test]
fn x87_register_domain_and_modrm_inventory() {
    for n in 0..8 {
        let r = Register::st(n).unwrap();
        assert_eq!(r.bits(), 80);
        assert_eq!(r.index(), n);
        assert!(r.is_st() && !r.is_opmask());
        assert_eq!(Register::from_id(r.id()), Ok(r));
    }
    assert_eq!(Register::st(8), Err(Error::Operand));
    assert!(!Register::opmask(7).unwrap().is_st());
    let mut codes = std::collections::BTreeMap::new();
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode);
        let mut counts = [0usize; 2];
        for op in 0xd8..=0xdf {
            for mr in 0u8..=255 {
                // Zero-padded so SIB or displacement fields are complete in every mode.
                let raw = [op, mr, 0, 0, 0, 0, 0, 0];
                match decode_fields(p, &raw, 0, true) {
                    Ok((i, fields)) => {
                        counts[0] += 1;
                        let historical = matches!((op, mr), (0xdb, 0xe5) | (0xdf, 0xe1 | 0xe2));
                        assert_eq!(i.available, !historical);
                        assert_eq!(fields.modrm, Some(1));
                        assert!(!i.mnemonic.is_empty());
                        let descriptor = (i.mnemonic, width(&i), i.operands().len());
                        assert_eq!(*codes.entry(i.code).or_insert(descriptor), descriptor);
                        if mr >= 0xc0 {
                            assert_eq!(i.bytes.len(), 2);
                            for arg in i.operands() {
                                assert!(matches!(arg, Operand::Reg(_)));
                            }
                        } else {
                            assert!(matches!(i.operands(),[Operand::Mem(m)] if m.width==width(&i)));
                        }
                        #[cfg(feature = "encode")]
                        {
                            if historical {
                                assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
                                continue;
                            }
                            let out = bytes(&i, 0);
                            let fresh = decode_fields(p, &out, 0, true).unwrap().0;
                            assert_eq!(i.code, fresh.code);
                            assert_eq!(i.operands(), fresh.operands());
                            if mr >= 0xc0 {
                                assert_eq!(out, &raw[..2]);
                            }
                        }
                    }
                    Err(Error::Invalid) => counts[1] += 1,
                    other => panic!("{raw:x?}: {other:?}"),
                }
            }
        }
        assert_eq!(counts, [1863, 185]);
        assert_eq!(codes.len(), if mode == 16 { 147 } else { 151 });
    }
}

#[test]
fn historical_coprocessors_mode_prefix_and_policy() {
    assert_eq!(DEFAULT.extensions_hi & OLD_FPU, 0);
    let mut cases = 0;
    for (esc, mr, name) in [
        (0xdb, 0xe5, "frstpm"),
        (0xdf, 0xe1, "fnstdw"),
        (0xdf, 0xe2, "fnstsg"),
    ] {
        let ax = [Register::AX.operand()];
        let args = if esc == 0xdf { &ax[..] } else { &[] };
        let raw = [0x66, esc, mr];
        for b in [&raw[..], &raw[1..]] {
            for cut in 0..b.len() {
                assert!(matches!(
                    decode_fields(DEFAULT, &b[..cut], 0, false),
                    Err(Error::NeedMore(_))
                ));
                assert_eq!(
                    decode_fields(DEFAULT, &b[..cut], 0, true),
                    Err(Error::Truncated)
                );
            }
            for mode in [16, 32, 64] {
                for hi in [0, OLD_FPU] {
                    for options in [
                        0,
                        ALL_FEATURES,
                        NO_X87,
                        STRICT_ENCODING,
                        STRICT_ENCODING | ALL_FEATURES,
                        STRICT_ENCODING | NO_X87,
                    ] {
                        cases += 1;
                        let p = Profile::new(Target::X86, mode)
                            .with_extensions_hi(hi)
                            .with_options(options);
                        let recognized = mode != 64 && hi == OLD_FPU;
                        let result = decode_fields(p, b, 0x1234, true);
                        if !recognized && options & STRICT_ENCODING != 0 {
                            assert_eq!(result, Err(Error::Invalid));
                            assert_eq!(decode_summary(p, b, 0x1234, 17, true), Err(Error::Invalid));
                            continue;
                        }
                        let (i, f) = result.unwrap();
                        assert_eq!(i.available, recognized && options & NO_X87 == 0);
                        assert_eq!(i.bytes, b);
                        assert_eq!(i.mnemonic, name);
                        assert_eq!(i.operands(), args);
                        assert_eq!(i.flow, Flow::Next);
                        assert_eq!(f.modrm, Some(b.len() as u8 - 1));
                        assert_eq!(
                            decode_summary(p, b, 0x1234, 17, true),
                            Ok(Summary::from_instruction(&i, 17))
                        );
                        assert_eq!(
                            i.effects,
                            Effects {
                                writes: args.len() as u8,
                                ..Effects::default()
                            }
                        );
                        assert_eq!(x87_stack(&i), Some(X87StackEffect::Unchanged));
                        let d = diagnostics(&i, Some(3)).unwrap();
                        assert_eq!(d.invalid_mode, mode == 64);
                        assert_eq!(d.fault, (mode == 64).then_some(Exception::InvalidOpcode));
                        #[cfg(feature = "format")]
                        for syntax in [Syntax::Intel, Syntax::Nasm, Syntax::Gas] {
                            let operand = match (esc, syntax) {
                                (0xdb, _) => "",
                                (_, Syntax::Gas) => " %ax",
                                _ => " ax",
                            };
                            assert_eq!(render(&i, syntax), format!("{name}{operand}"));
                        }
                        #[cfg(feature = "encode")]
                        {
                            let op = match mr {
                                0xe5 => X87Op::Frstpm,
                                0xe1 => X87Op::Fnstdw,
                                _ => X87Op::Fnstsg,
                            };
                            let made = x87(p, op, args);
                            if !i.available {
                                assert_eq!(made, Err(Error::Profile));
                                let mut stale = i;
                                stale.available = true;
                                assert_eq!(encode(&stale, 0, &mut []), Err(Error::Profile));
                                continue;
                            }
                            let made = made.unwrap();
                            assert_eq!((made.code, made.effects), (i.code, i.effects));
                            assert_eq!(bytes(&made, 0), [esc, mr]);
                            assert_eq!(bytes(&i, 0x4321), [esc, mr]);
                            let mut short = [0xaa];
                            assert_eq!(encode(&i, 0, &mut short), Err(Error::Capacity(2)));
                            assert_eq!(short, [0xaa]);
                        }
                    }
                }
            }
        }
    }
    assert_eq!(cases, 216);
}

#[cfg(feature = "encode")]
#[test]
fn historical_fixed_ax_and_neighbouring_escapes() {
    let p = Profile::new(Target::X86, 32).with_extensions_hi(OLD_FPU);
    for op in [X87Op::Fnstdw, X87Op::Fnstsg] {
        let mut i = x87(p, op, &[Register::AX.into()]).unwrap();
        assert!(x87(p, op, &[]).is_err());
        for bad in [
            Register::EAX.into(),
            Register::st(1).unwrap().into(),
            Operand::Mem(Register::EAX.memory(0, 16)),
        ] {
            assert!(x87(p, op, &[bad]).is_err());
            i.operands[0] = bad;
            assert_eq!(encode(&i, 0, &mut []), Err(Error::Operand));
        }
    }
    assert!(x87(p, X87Op::Frstpm, &[Register::AX.into()]).is_err());
    // DB F4 appears in an early datasheet. It selects FCOMI, not FRSTPM.
    for raw in [[0xdb, 0xe4], [0xdb, 0xf4], [0xdf, 0xe0], [0xdf, 0xe8]] {
        let plain = decode_fields(p.with_extensions_hi(0), &raw, 0, true)
            .unwrap()
            .0;
        let historical = decode_fields(p, &raw, 0, true).unwrap().0;
        assert!(plain.available && historical.available);
        assert_eq!(plain.code, historical.code);
        assert_eq!(bytes(&historical, 0), raw);
    }
    assert_eq!(
        decode_fields(p, &[0xdb, 0xf4], 0, true).unwrap().0.mnemonic,
        "fcomi"
    );
}

#[test]
fn explicit_effects_rflags_and_x87_top() {
    use X87StackEffect::*;
    for (n, reads, writes, stack) in [
        (0, 1, 0, Unchanged),
        (2, 3, 1, Unchanged),
        (4, 3, 1, Pop),
        (7, 3, 0, Unchanged),
        (10, 3, 3, Unchanged),
        (12, 1, 0, Push),
        (13, 0, 1, Pop),
        (14, 0, 1, Pop),
        (16, 0, 1, Unchanged),
        (17, 0, 0, Reset),
        (18, 0, 0, Push),
        (19, 0, 1, Reset),
        (20, 1, 0, Restore),
        (21, 1, 0, Restore),
        (22, 0, 1, Unchanged),
        (23, 3, 1, Unchanged),
        (30, 1, 0, Push),
        (31, 0, 1, Pop),
        (32, 0, 0, PopTwice),
        (33, 0, 0, PopTwice),
        (35, 0, 0, Pop),
        (38, 0, 0, ConditionalPush),
        (40, 0, 0, DecrementTop),
        (41, 0, 0, IncrementTop),
    ] {
        let i = read(LLVM[n].0);
        assert_eq!(
            (i.effects.reads, i.effects.writes),
            (reads, writes),
            "{}",
            LLVM[n].1
        );
        assert_eq!(x87_stack(&i), Some(stack));
        assert_eq!((i.effects.pop, i.effects.push), (None, None));
        assert_eq!(flags(&i, None).definitely_overwritten, 0);
    }
    for op in [0xda, 0xdb] {
        for (n, mask) in [CF, ZF, CF | ZF, PF].into_iter().enumerate() {
            assert_eq!(read(&[op, 0xc1 + n as u8 * 8]).effects.read, mask);
        }
    }
    for (op, movement) in [(0xdd, Unchanged), (0xdf, Pop)] {
        let b = [op, 0xc3];
        let i = read(&b);
        assert_eq!(i.operands(), &[Register::st(3).unwrap().operand()]);
        assert_eq!((i.effects.reads, i.effects.writes), (0, 0));
        assert_eq!(x87_stack(&i), Some(movement));
    }
    for op in [0xdb, 0xdf] {
        for mr in [0xe8, 0xf7] {
            let b = [op, mr];
            let i = read(&b);
            assert_eq!(i.effects.written, CF | PF | ZF);
            assert_eq!(i.effects.cleared, OF | SF | AF);
            assert_eq!(i.effects.reads, 3);
            assert_eq!(flags(&i, None).definitely_overwritten, STATUS);
            assert_eq!(
                x87_stack(&i),
                Some(if op == 0xdb { Unchanged } else { Pop })
            );
        }
    }
    assert_eq!(x87_stack(&read(&[0x90])), None);
    let mut cross = read(&[0xd9, 0xeb]);
    cross.mnemonic = "";
    assert_eq!(x87_stack(&cross), Some(Push));
    for target in [Target::Wasm, Target::Arm, Target::Mips, Target::Power] {
        cross.profile.target = target;
        assert_eq!(x87_stack(&cross), None);
    }
}
#[test]
fn saved_state_sizes_legacy_overrides_and_wait() {
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode);
        for (op, short, long) in [(0xd9, 14, 28), (0xdd, 94, 108)] {
            for mr in [0x20, 0x30] {
                for os in [true, false] {
                    let raw = [0x66, op, mr];
                    let raw = if os { &raw[..] } else { &raw[1..] };
                    let (i, _) = decode_fields(p, raw, 0, true).unwrap();
                    let expected = if (mode == 16) ^ os { short } else { long };
                    assert_eq!(width(&i), expected * 8);
                    assert!(matches!(i.operands(),[Operand::Mem(m)] if m.width==expected*8));
                    #[cfg(feature = "encode")]
                    assert_eq!(bytes(&i, 0), raw);
                }
                if mode == 64 {
                    let raw = [0x66, 0x4e, op, mr];
                    let i = read(&raw);
                    assert_eq!(width(&i), long * 8);
                    assert_eq!(i.bytes, raw);
                    #[cfg(feature = "encode")]
                    assert_eq!(bytes(&i, 0), [op, mr]);
                }
            }
        }
    }
    let bytes = [0x9b, 0xdb, 0xe3];
    let wait = read(&bytes);
    assert_eq!(wait.bytes, &[0x9b]);
    assert_eq!(read(&bytes[wait.advance as usize..]).mnemonic, "fninit");
    for raw in [
        &[0xd9, 0xd1][..],
        &[0xda, 0xe8],
        &[0xde, 0xd8],
        &[0xdf, 0xff],
        &[0xdb, 0x20],
        &[0xdd, 0x28],
    ] {
        assert_eq!(decode_fields(DEFAULT, raw, 0, true), Err(Error::Invalid));
    }
}

#[test]
fn opt_out_profiles() {
    assert_eq!(ALL_FEATURES & 0x1fff, 0x3ff);
    assert_eq!(DEFAULT.options, ALL_FEATURES);
    for &(raw, mask) in &[
        (&[0x9b][..], NO_X87),
        (&[0xd9, 0xeb], NO_X87),
        (&[0xdf, 8], NO_X87 | NO_SSE3),
        (&[0xdb, 8], NO_X87 | NO_SSE3),
        (&[0xdd, 8], NO_X87 | NO_SSE3),
        (&[0x0f, 0x45, 0xc1], NO_CMOV),
        (&[0x0f, 0x95, 0xc1], 0),
        (&[0xda, 0xc3], NO_X87 | NO_CMOV),
        (&[0xdb, 0xc3], NO_X87 | NO_CMOV),
        (&[0xdb, 0xea], NO_X87 | NO_CMOV),
        (&[0xdf, 0xf2], NO_X87 | NO_CMOV),
        (&[0xdd, 0xe3], NO_X87),
        (&[0x48, 1, 0xd8], 0),
    ] {
        for opts in [0, NO_X87, NO_SSE3, NO_CMOV, NO_SSE3 | NO_CMOV, ALL_OPTIONS] {
            let p = DEFAULT.with_options(opts);
            let (i, _) = decode_fields(p, raw, 0, true).unwrap();
            assert_eq!(i.available, opts & mask == 0, "{raw:x?}");
            #[cfg(feature = "encode")]
            if opts & mask != 0 {
                assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
                // A stale or forged availability bit must not bypass the profile.
                let mut stale = i;
                stale.available = true;
                assert_eq!(encode(&stale, 0, &mut []), Err(Error::Profile));
            }
        }
    }
}

#[cfg(feature = "encode")]
#[test]
fn typed_selection_relocation_and_invalid_edits() {
    use X87Op::*;
    let st = |n| Register::st(n).unwrap().operand();
    for (n, op) in [
        Fadd, Fmul, Fsub, Fsubr, Fsubp, Fdivrp, Faddp, Fcom, Fucomi, Fcomip, Fxch, Fucomp, Fld,
        Fstp, Fisttp, Fild, Fnstsw, Fninit, Fldpi, Fnsave, Frstor, Fldenv, Fnstenv, Fcmovnu,
        Fcmovbe, Fld, Fild, Fistp, Fisttp, Fist, Fbld, Fbstp, Fcompp, Fucompp, Ffree, Fpatan,
        Fscale, Fyl2xp1, Fsincos, Fnstcw, Fdecstp, Fincstp, Wait,
    ]
    .into_iter()
    .enumerate()
    {
        let original = read(LLVM[n].0);
        let i = x87(DEFAULT, op, original.operands()).unwrap();
        assert_eq!(i.code, original.code, "{op:?}");
        assert_eq!(i.effects, original.effects);
        assert_eq!(bytes(&i, original.ip), original.bytes);
    }
    assert_eq!(
        bytes(&x87(DEFAULT, Fxch, &[st(5)]).unwrap(), 0),
        [0xd9, 0xcd]
    );
    assert_eq!(
        bytes(&x87(DEFAULT, Fsubp, &[st(1)]).unwrap(), 0),
        [0xde, 0xe9]
    );
    assert_eq!(
        bytes(&x87(DEFAULT, Fsub, &[st(4)]).unwrap(), 0),
        [0xd8, 0xe4]
    );
    let original = read(LLVM[14].0);
    let mut shifted = [0; 6];
    assert_eq!(encode(&original, 0x1002, &mut shifted), Ok(6));
    assert_eq!(shifted, [0xdd, 0x0d, 2, 0, 0, 0]);
    assert_eq!(
        encode(&original, 0x1000_0000_0000, &mut []),
        Err(Error::Range)
    );
    let mut edited = read(&[0xd8, 0xc1]);
    edited.operands[1] = st(7);
    assert_eq!(bytes(&edited, 0), [0xd8, 0xc7]);
    edited.operands[0] = st(1);
    let mut out = [0xaa; 15];
    assert_eq!(encode(&edited, 0, &mut out), Err(Error::Operand));
    edited = read(&[0xd8, 1]);
    edited.operands[0] = Register::EAX.into();
    assert_eq!(encode(&edited, 0, &mut out), Err(Error::Operand));
    edited = read(&[0xd9, 0xeb]);
    edited.code |= 1 << 31;
    assert_eq!(encode(&edited, 0, &mut out), Err(Error::Operand));
    assert_eq!(out, [0xaa; 15]);
    assert!(x87(DEFAULT, Fadd, &[st(1), st(2)]).is_err());
    assert!(x87(DEFAULT, Fld, &[Register::AX.into()]).is_err());
    assert!(x87(DEFAULT, Fst, &[Operand::Mem(Register::RAX.memory(0, 80))]).is_err());
    assert!(x87(DEFAULT, Fild, &[Operand::Mem(Register::RAX.memory(0, 80))]).is_err());
    assert!(x87(DEFAULT, Fistp, &[Operand::Mem(Register::ST0.memory(0, 32))]).is_err());
    assert!(x87(DEFAULT, Fsin, &[st(0)]).is_err());
    assert!(x87(DEFAULT, Fnstsw, &[Register::EAX.into()]).is_err());
    assert_eq!(
        x87(DEFAULT.with_options(NO_X87), Fldpi, &[]),
        Err(Error::Profile)
    );
}

#[cfg(feature = "format")]
#[test]
fn gas_and_nasm() {
    for (n, text) in [
        (0, "fadds 8(%r10)"),
        (1, "fmull 4(%rip)"),
        (2, "fsub %st(4), %st"),
        (3, "fsub %st, %st(3)"),
        (4, "fsubrp %st, %st(1)"),
        (5, "fdivp %st, %st(2)"),
        (10, "fxch %st(5)"),
        (12, "fldt -0x10(%r10)"),
        (14, "fisttpll 4(%rip)"),
        (15, "filds (%rbx)"),
        (16, "fnstsw %ax"),
        (25, "fldl (%r24)"),
        (26, "fildll (%rbp)"),
        (27, "fistpll 8(%rbp)"),
        (30, "fbld (%r10)"),
    ] {
        assert_eq!(render(&read(LLVM[n].0), Syntax::Gas), text);
    }
    assert_eq!(
        render(&read(&[0x66, 0xdd, 0x30]), Syntax::Intel),
        "data16 fnsave [rax]"
    );
    assert_eq!(render(&read(&[0xd8, 0xc2]), Syntax::Nasm), "fadd st0, st2");
    assert_eq!(
        render(&read(&[0xdb, 0x28]), Syntax::Nasm),
        "fld tword [rax]"
    );
}
