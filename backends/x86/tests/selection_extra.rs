//! Scalar mnemonic selection, including x87. Static operands only.
#![cfg(feature = "asm")]
mod llvm;
use varcha_core::{
    Error, Instruction,
    Operand::{self, Imm, Mem, Signed, Target},
    Profile,
};
use varcha_x86::{Modifiers as M, Register as R, *};

fn mode(mode: u32) -> Profile {
    Profile { mode, ..DEFAULT }
}
fn build(
    p: Profile,
    name: &str,
    args: &[Operand<'_>],
    flags: M,
) -> Result<Instruction<'static>, Error> {
    select(p, Mnemonic::named(name)?, args, flags)
}

fn wire(p: Profile, name: &str, args: &[Operand<'_>], flags: M) -> Vec<u8> {
    let i = build(p, name, args, flags).unwrap_or_else(|e| panic!("{name} {args:?}: {e:?}"));
    let mut data = [0; 15];
    let n = encode(&i, 0, &mut data).unwrap();
    let j = decode_fields(p, &data[..n], 0, true).unwrap().0;
    assert_eq!(j.bytes, &data[..n]);
    assert_eq!(
        (j.code, j.modifiers, j.effects, j.flow),
        (i.code, i.modifiers, i.effects, i.flow)
    );
    assert_eq!(j.operands(), i.operands());
    assert_eq!(x87_stack(&j), x87_stack(&i));
    data[..n].to_vec()
}

#[test]
fn x87_stack_order_defaults_and_distinct_memory_widths() {
    let st = |k| R::st(k).unwrap().operand();
    for (name, args, expected) in [
        ("FWAIT", &[][..], &[0x9b][..]),
        ("faddp", &[], &[0xde, 0xc1]),
        ("fsubp", &[], &[0xde, 0xe9]),
        ("fnstsw", &[], &[0xdf, 0xe0]),
        ("fucomp", &[], &[0xdd, 0xe9]),
        ("fxch", &[], &[0xd9, 0xc9]),
        ("fsub", &[st(3)], &[0xd8, 0xe3]),
        ("fsub", &[st(3), st(0)], &[0xdc, 0xeb]),
        ("fsubr", &[st(3), st(0)], &[0xdc, 0xe3]),
        ("fsubp", &[st(3)], &[0xde, 0xeb]),
        ("fstp", &[st(3)], &[0xdd, 0xdb]),
        ("fld", &[Mem(R::RAX.memory(0, 32))], &[0xd9, 0]),
        ("fld", &[Mem(R::RAX.memory(0, 64))], &[0xdd, 0]),
        ("fld", &[Mem(R::RAX.memory(0, 80))], &[0xdb, 0x28]),
        ("fldenv", &[Mem(R::RAX.memory(0, 112))], &[0x66, 0xd9, 0x20]),
        ("fldenv", &[Mem(R::RAX.memory(0, 224))], &[0xd9, 0x20]),
        ("frstor", &[Mem(R::RAX.memory(0, 752))], &[0x66, 0xdd, 0x20]),
        ("frstor", &[Mem(R::RAX.memory(0, 864))], &[0xdd, 0x20]),
    ] {
        assert_eq!(wire(DEFAULT, name, args, M::NONE), expected, "{name}");
    }
    for (name, args) in [
        ("fadd", &[][..]),
        ("fsub", &[st(2), st(1)]),
        ("faddp", &[st(0), st(3)]),
        ("fnstsw", &[R::EAX.operand()]),
        ("fld", &[R::mm(0).unwrap().operand()]),
        ("fld", &[Mem(R::RAX.memory(0, 0))]),
        ("fld", &[Mem(R::RAX.memory(0, 16))]),
        ("fst", &[Mem(R::RAX.memory(0, 80))]),
        ("fist", &[Mem(R::RAX.memory(0, 64))]),
        ("fninit", &[st(0)]),
        ("fldenv", &[Mem(R::RAX.memory(0, 80))]),
    ] {
        assert!(
            build(DEFAULT, name, args, M::NONE).is_err(),
            "{name} {args:?}"
        );
    }
    for name in ["finit", "fclex", "fsave", "fstsw", "fstenv", "fstcw"] {
        // Waiting macros expand to two instructions.
        assert_eq!(Mnemonic::named(name), Err(Error::Unsupported));
    }
}

#[test]
fn branch_attribute_is_independent_of_hint_displacement_and_count_register() {
    let p = mode(16);
    let dst = [Target(16)];
    assert_eq!(
        wire(p, "je", &dst, M::HINT_TAKEN | M::BRANCH32),
        [0x3e, 0x66, 0x74, 12]
    );
    assert_eq!(
        wire(p, "jne", &dst, M::HINT_NOT_TAKEN | M::BRANCH32 | M::NEAR),
        [0x2e, 0x66, 0x0f, 0x85, 8, 0, 0, 0]
    );
    assert_eq!(
        wire(p, "call", &[Target(0x10006)], M::BRANCH32),
        [0x66, 0xe8, 0, 0, 1, 0]
    );
    assert_eq!(
        wire(p, "jmp", &[Target(0x10006)], M::BRANCH32 | M::NEAR),
        [0x66, 0xe9, 0, 0, 1, 0]
    );
    assert_eq!(
        wire(p, "xbegin", &[Target(0x10007)], M::BRANCH32),
        [0x66, 0xc7, 0xf8, 0, 0, 1, 0]
    );
    for (name, op) in [("loop", 0xe2), ("loope", 0xe1), ("loopne", 0xe0)] {
        for (profile, flag) in [(p, M::BRANCH32), (mode(32), M::BRANCH16)] {
            assert_eq!(
                wire(profile, name, &dst, flag | M::ADDRESS_OVERRIDE),
                [0x66, 0x67, op, 12]
            );
            assert_eq!(wire(profile, name, &dst, flag), [0x66, op, 13]);
        }
        assert_eq!(
            wire(DEFAULT, name, &dst, M::BRANCH64 | M::ADDRESS_OVERRIDE),
            [0x67, op, 13]
        );
    }
    assert_eq!(
        wire(DEFAULT, "call", &[R::RAX.operand()], M::NOTRACK),
        [0x3e, 0xff, 0xd0]
    );
    assert_eq!(
        wire(DEFAULT, "jmp", &[Mem(R::RCX.memory(0, 64))], M::NOTRACK),
        [0x3e, 0xff, 0x21]
    );
    let amd = DEFAULT.with_options(DEFAULT.options | AMD_BRANCHES);
    assert_eq!(
        wire(amd, "je", &dst, M::BRANCH16 | M::HINT_TAKEN),
        [0x3e, 0x66, 0x74, 12]
    );
    assert_eq!(
        wire(amd, "ret", &[], M::REP | M::BRANCH16),
        [0x66, 0xf3, 0xc3]
    );
    assert!(build(amd, "call", &[R::AX.operand()], M::BRANCH64).is_err());
    assert!(build(DEFAULT, "jmp", &dst, M::BRANCH32).is_err());
    assert!(build(p, "jne", &dst, M::BRANCH64).is_err());
    assert!(build(p, "call", &[R::AX.operand()], M::BRANCH32).is_err());
    for flags in [
        M::BRANCH16 | M::BRANCH32,
        M::BRANCH32 | M::BRANCH64,
        M::HINT_NOT_TAKEN | M::HINT_TAKEN,
        M::HINT_TAKEN | M::DS,
        M::NOTRACK | M::FS,
    ] {
        assert_eq!(M::from_bits(flags.bits()), Err(Error::Operand));
        assert!(build(p, "jne", &dst, flags).is_err());
    }
    for (name, flags) in [
        ("jmp", M::HINT_TAKEN),
        ("call", M::NOTRACK),
        ("loop", M::BND),
        ("je", M::NOTRACK),
        ("jmp", M::ADDRESS_OVERRIDE),
    ] {
        assert!(build(DEFAULT, name, &dst, flags).is_err(), "{name}");
    }
}

#[test]
fn far_operands_and_return_widths() {
    let pointer = FarPointer::new32(0xbc9a, 0x78563412);
    for (name, op) in [("lcall", 0x9a), ("ljmp", 0xea)] {
        assert_eq!(
            wire(mode(16), name, &[pointer.operand()], M::BRANCH32),
            [0x66, op, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]
        );
        assert!(build(mode(16), name, &[pointer.operand()], M::BRANCH16).is_err());
        assert!(build(DEFAULT, name, &[pointer.operand()], M::BRANCH64).is_err());
    }
    for (bits, flag) in [(16, M::BRANCH16), (32, M::BRANCH32), (64, M::BRANCH64)] {
        for p in [mode(16), mode(32), DEFAULT] {
            if bits == 64 && p.mode != 64 {
                assert!(build(p, "retf", &[], flag).is_err());
                continue;
            }
            for args in [&[][..], &[Imm(42)]] {
                let i = build(p, "retf", args, flag).unwrap();
                assert_eq!(i, retf(p, bits, (!args.is_empty()).then_some(42)).unwrap());
                assert_eq!(width(&i), bits.into());
                wire(p, "retf", args, flag);
            }
        }
    }
}

#[test]
fn string_sources_descriptors_and_monitors() {
    for (name, op) in [
        ("xlatb", 0xd7),
        ("movsb", 0xa4),
        ("cmpsb", 0xa6),
        ("lodsb", 0xac),
        ("outsb", 0x6e),
    ] {
        assert_eq!(
            wire(DEFAULT, name, &[], M::GS | M::ADDRESS_OVERRIDE),
            [0x65, 0x67, op]
        );
    }
    for name in ["stosb", "insb", "scasb"] {
        assert!(build(DEFAULT, name, &[], M::GS).is_err());
    }
    for (name, key) in [("monitor", 0xc8), ("monitorx", 0xfa), ("clzero", 0xfc)] {
        assert_eq!(
            wire(DEFAULT, name, &[], M::ADDRESS_OVERRIDE | M::FS),
            [0x64, 0x67, 0x0f, 1, key]
        );
    }
    assert_eq!(
        wire(DEFAULT, "umonitor", &[R::EAX.operand()], M::FS),
        [0x64, 0x67, 0xf3, 0x0f, 0xae, 0xf0]
    );
    assert!(build(DEFAULT, "mwait", &[], M::ADDRESS_OVERRIDE).is_err());
    for (name, mr) in [("sgdt", 0), ("sidt", 8), ("lgdt", 16), ("lidt", 24)] {
        let args = [Mem(R::EAX.memory(0, 48))];
        assert_eq!(
            wire(mode(32), name, &args, M::OPERAND_OVERRIDE),
            [0x66, 0x0f, 1, mr]
        );
        assert_eq!(
            wire(mode(16), name, &args, M::OPERAND_OVERRIDE),
            [0x67, 0x66, 0x0f, 1, mr]
        );
        assert!(
            build(
                DEFAULT,
                name,
                &[Mem(R::RAX.memory(0, 80))],
                M::OPERAND_OVERRIDE
            )
            .is_err()
        );
    }
    assert!(build(mode(32), "sldt", &[R::EAX.operand()], M::OPERAND_OVERRIDE).is_err());
    assert!(build(DEFAULT, "nop", &[], M::OPERAND_OVERRIDE).is_err());
}

#[test]
fn scalar_boundaries_and_profiles() {
    let p = mode(32);
    let st = R::st(1).unwrap().operand();
    let r16 = R::gpr(6, 16).unwrap().operand();
    let r32 = R::gpr(6, 32).unwrap().operand();
    assert_eq!(
        wire(p, "arpl", &[r16, R::gpr(1, 16).unwrap().operand()], M::NONE),
        [0x63, 0xce]
    );
    assert_eq!(
        wire(p, "arpl", &[r32, R::ECX.operand()], M::NONE),
        [0x63, 0xce]
    );
    assert_eq!(wire(DEFAULT, "int", &[Imm(3)], M::NONE), [0xcd, 3]);
    assert_eq!(wire(DEFAULT, "int3", &[], M::NONE), [0xcc]);
    for name in ["aam", "aad", "int", "hreset"] {
        let code = wire(p, name, &[Signed(255)], M::NONE);
        assert_eq!(code.last(), Some(&255));
        assert_eq!(code, wire(p, name, &[Imm(255)], M::NONE));
        for arg in [Signed(-1), Imm(256), Signed(256), Imm(u64::MAX)] {
            assert_eq!(build(p, name, &[arg], M::NONE), Err(Error::Range));
        }
    }
    for (name, args) in [
        ("arpl", &[r16, R::ECX.operand()][..]),
        ("arpl", &[Mem(R::EAX.memory(0, 32)), R::ECX.operand()]),
        ("les", &[R::AX.operand(), Mem(R::EAX.memory(0, 48))]),
        ("lds", &[R::EAX.operand(), Mem(R::EAX.memory(0, 32))]),
        ("lds", &[R::EAX.operand(), R::EBX.operand()]),
        ("movnti", &[Mem(R::EAX.memory(0, 16)), R::AX.operand()]),
        ("movnti", &[R::EAX.operand(), R::EBX.operand()]),
        ("hreset", &[]),
        ("int", &[]),
        ("int3", &[Imm(3)]),
        ("mfence", &[Imm(1)]),
    ] {
        assert!(build(p, name, args, M::NONE).is_err(), "{name}");
    }
    for name in ["les", "lds", "arpl", "aam", "aad"] {
        let args: &[_] = match name {
            "arpl" => &[r16, r16],
            "les" | "lds" => &[R::EAX.operand(), Mem(R::RAX.memory(0, 48))],
            _ => &[],
        };
        assert!(build(DEFAULT, name, args, M::NONE).is_err(), "{name}");
    }
    for (unsupported, name, args) in [
        (
            DEFAULT.with_options(DEFAULT.options | NO_CMOV),
            "fcmovbe",
            &[st][..],
        ),
        (DEFAULT.with_options(DEFAULT.options | NO_X87), "fld1", &[]),
        (DEFAULT.with_options(DEFAULT.options | NO_X87), "wait", &[]),
        (
            DEFAULT.with_options(DEFAULT.options | NO_SSE3),
            "fisttp",
            &[Mem(R::RAX.memory(0, 16))],
        ),
        (
            DEFAULT.with_options(DEFAULT.options & !HRESET),
            "hreset",
            &[Imm(0)],
        ),
        (p, "frstpm", &[]),
        (p, "fnstdw", &[]),
        (p, "fnstsg", &[]),
    ] {
        assert_eq!(
            build(unsupported, name, args, M::NONE),
            Err(Error::Profile),
            "{name}"
        );
    }
    for (bit, second) in [(LOADALL286, 0x05), (LOADALL386, 0x07)] {
        assert_eq!(
            wire(p.with_extensions_hi(bit), "loadall", &[], M::NONE),
            [15, second]
        );
    }
    assert_eq!(build(p, "loadall", &[], M::NONE), Err(Error::Profile));
    assert_eq!(
        build(
            p.with_extensions_hi(LOADALL286 | LOADALL386),
            "loadall",
            &[],
            M::NONE
        ),
        Err(Error::Context)
    );
    for name in ["frstpm", "fnstdw", "fnstsg"] {
        assert!(build(DEFAULT.with_extensions_hi(OLD_FPU), name, &[], M::NONE).is_err());
    }
}

#[test]
fn explicit_segments_never_turn_into_branch_prefixes() {
    let source = Mem(R::RAX.memory(0, 64));
    let gpr = R::RCX.operand();
    let all = [
        (M::ES, 0x26),
        (M::CS, 0x2e),
        (M::SS, 0x36),
        (M::DS, 0x3e),
        (M::FS, 0x64),
        (M::GS, 0x65),
    ];
    for (flag, prefix) in all {
        assert_eq!(M::from_bits(flag.bits()), Ok(flag));
        assert_eq!(wire(DEFAULT, "fld", &[source], flag), [prefix, 0xdd, 0]);
        assert_eq!(
            wire(DEFAULT, "mov", &[gpr, source], flag),
            [prefix, 0x48, 0x8b, 8]
        );
        for (other, _) in all {
            if flag != other {
                assert!(M::from_bits((flag | other).bits()).is_err());
                assert!(build(DEFAULT, "fld", &[source], flag | other).is_err());
            }
        }
        for (name, args) in [
            ("je", &[Target(2)][..]),
            ("jmp", &[gpr]),
            ("fld1", &[]),
            ("lea", &[gpr, source]),
            ("fsub", &[R::ST0.operand()]),
            ("stosb", &[]),
        ] {
            assert!(build(DEFAULT, name, args, flag).is_err(), "{name}");
        }
    }
    for name in ["call", "jmp"] {
        assert!(build(DEFAULT, name, &[source], M::DS).is_err());
        assert_eq!(wire(DEFAULT, name, &[source], M::FS)[0], 0x64);
    }
    let defaults = M::default_flags(CF | ZF | SF | OF).unwrap();
    assert_eq!(
        wire(
            DEFAULT,
            "ccmpe",
            &[R::RAX.operand(), source],
            defaults | M::FS
        ),
        [0x64, 0x62, 0xf4, 0xfc, 4, 0x3b, 0]
    );
    assert_eq!(
        wire(
            mode(32),
            "lds",
            &[R::EBX.operand(), Mem(R::EAX.memory(0, 48))],
            M::ES
        ),
        [0x26, 0xc5, 0x18]
    );
}

#[test]
#[ignore = "Requires LLVM MC on PATH"]
fn llvm_extra_selector_inputs() {
    let mut lines = Vec::new();
    let mut output = Vec::new();
    for m in [16, 32, 64] {
        let mut emit = |text: &str, ops: &[Operand<'_>], flags| {
            let name = text.split_ascii_whitespace().next().unwrap();
            lines.push(format!(".code{m}\n{text}"));
            output.push(wire(mode(m), name, ops, flags));
        };
        for text in [
            "cpuid", "rdtsc", "cli", "sti", "hlt", "int3", "lfence", "mfence", "sfence", "fwait",
            "fcom", "fcomp", "fucom", "fucomp", "fnstsw", "fxch", "faddp", "fmulp", "fsubp",
            "fsubrp", "fdivp", "fdivrp",
        ] {
            emit(text, &[], M::NONE);
        }
        emit("hreset 1", &[Imm(1)], M::NONE);
        emit("int 128", &[Imm(128)], M::NONE);
        emit(
            "movnti dword ptr [ebx],ecx",
            &[Mem(R::EBX.memory(0, 32)), R::ECX.operand()],
            M::NONE,
        );
        if m != 64 {
            for text in ["aad", "aam"] {
                emit(text, &[], M::NONE);
            }
            emit("aad 12", &[Imm(12)], M::NONE);
            emit("aam 255", &[Imm(255)], M::NONE);
            emit(
                "arpl si,cx",
                &[
                    R::gpr(6, 16).unwrap().operand(),
                    R::gpr(1, 16).unwrap().operand(),
                ],
                M::NONE,
            );
            if m == 16 {
                let ptr = Mem(R::gpr(3, 16).unwrap().memory(0, 32));
                emit("lds ax,[bx]", &[R::AX.operand(), ptr], M::NONE);
                emit("les ax,[bx]", &[R::AX.operand(), ptr], M::NONE);
            } else {
                let ptr = Mem(R::EBX.memory(0, 48));
                emit("lds eax,[ebx]", &[R::EAX.operand(), ptr], M::NONE);
                emit("les eax,[ebx]", &[R::EAX.operand(), ptr], M::NONE);
            }
        } else {
            emit(
                "fld tbyte ptr fs:[rax]",
                &[Mem(R::RAX.memory(0, 80))],
                M::FS,
            );
            emit(
                "movnti qword ptr gs:[rax],rbx",
                &[Mem(R::RAX.memory(0, 64)), R::RBX.operand()],
                M::GS,
            );
        }
    }
    assert_eq!(lines.len(), 91);
    for ((line, got), expected) in lines
        .iter()
        .zip(output)
        .zip(llvm::assemble(&lines, varcha_core::Syntax::Intel))
    {
        assert_eq!(got, expected, "{line}");
    }
}
