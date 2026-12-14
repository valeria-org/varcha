#![cfg(feature = "asm")]
mod llvm;
use std::collections::BTreeSet;
use varcha_core::{Error, Instruction, Operand, Profile, Target};
use varcha_x86::{Mnemonic::*, Register as R, *};

fn bytes(i: &Instruction<'_>) -> Vec<u8> {
    let mut b = [0; 15];
    let len = encode(i, 0, &mut b).unwrap();
    let (fresh, _) = decode_fields(i.profile, &b[..len], 0, true).unwrap();
    assert_eq!(fresh.code, i.code, "{:x?} {i:?}", &b[..len]);
    assert_eq!(fresh.mnemonic, i.mnemonic);
    assert_eq!(fresh.modifiers, i.modifiers);
    assert_eq!(fresh.flow, i.flow);
    assert_eq!(analyze(&fresh, None), i.effects);
    let mut b2 = [0; 15];
    assert_eq!(encode(&fresh, 0, &mut b2), Ok(len));
    assert_eq!(b, b2);
    b[..len].to_vec()
}

#[test]
fn discovery_reaches_each_name_and_preserves_form() {
    use Operand::{Imm, Mem, Target as To};
    use StateOp::*;
    use X87Op::*;
    let (a, b) = (R::RAX.operand(), R::RCX.operand());
    let mut names = BTreeSet::new();
    for (name, op) in mnemonics() {
        assert!(names.insert(name));
        assert_eq!(Mnemonic::named(&name.to_ascii_uppercase()), Ok(op));
        let p = if let Historical(kind) = op {
            Profile::new(Target::X86, 32).with_extensions_1(kind.extensions_1())
        } else if let ReservedNop(_) = op {
            DEFAULT.with_extensions_1(DEFAULT.extensions_1 | FORCE_RESERVED_NOP)
        } else if let Cyrix(k) = op {
            Profile::new(Target::X86, 32)
                .with_options(ALL_FEATURES)
                .with_extensions_1(k.extensions_1())
        } else if matches!(op, X87(Frstpm | Fnstdw | Fnstsg)) {
            Profile::new(Target::X86, 32).with_extensions_1(OLD_FPU)
        } else if matches!(op, Mpx(_)) {
            DEFAULT.with_extensions_1(DEFAULT.extensions_1 | MPX)
        } else if matches!(
            op,
            D3Now(D3NowOp::Pfrcpv | D3NowOp::Pfrsqrtv) | PadLock(PadLockOp::Montmul)
        ) {
            Profile::new(Target::X86, 32)
                .with_options(ALL_FEATURES)
                .with_extensions(ALL_EXTENSIONS)
        } else if matches!(
            op,
            Jcxz | Salc
                | Alu82(_)
                | Aaa
                | Aas
                | Aad
                | Aam
                | Daa
                | Das
                | Pusha
                | Pushad
                | Popa
                | Popad
                | Bound
                | Into
                | Arpl
                | Les
                | Lds
        ) {
            Profile::new(Target::X86, 32)
        } else {
            DEFAULT
        };
        let args: &[Operand<'_>] = match op {
            Aad | Aam | Hlt | Int3 | Lfence | Mfence | Sfence | Cpuid | Cli | Sti | Rdtsc => &[],
            Hreset | Int => &[Imm(1)],
            Alu82(_) => &[R::AL.operand(), Imm(1)],
            TestR1 | SalR6 => &[a, Imm(1)],
            Les | Lds => &[R::EAX.operand(), Mem(R::EBX.memory(8, 48))],
            Arpl => &[R::AX.operand(), R::gpr(1, 16).unwrap().operand()],
            Movnti => &[Mem(R::RBX.memory(8, 64)), a],
            X87(Fldenv | Fnstenv) => &[Mem(R::RBX.memory(8, 224))],
            X87(Frstor | Fnsave) => &[Mem(R::RBX.memory(8, 864))],
            X87(Fbld | Fbstp) => &[Mem(R::RBX.memory(8, 80))],
            X87(
                Fldcw | Fnstcw | Fiadd | Fimul | Ficom | Ficomp | Fisub | Fisubr | Fidiv | Fidivr
                | Fild | Fist | Fistp | Fisttp,
            ) => &[Mem(R::RBX.memory(8, 16))],
            X87(
                Fadd | Fmul | Fsub | Fsubr | Fdiv | Fdivr | Fld | Fst | Fstp | Fstpnce | Fcmovb
                | Fcmove | Fcmovbe | Fcmovu | Fcmovnb | Fcmovne | Fcmovnbe | Fcmovnu | Ffree
                | Ffreep | Fcomi | Fcomip | Fucomi | Fucomip,
            ) => &[R::st(3).unwrap().operand()],
            X87(_) => &[],
            Historical(
                HistoricalOp::Umov
                | HistoricalOp::Xbts
                | HistoricalOp::Ibts
                | HistoricalOp::Cmpxchg486,
            ) => &[R::EAX.operand(), R::EBX.operand()],
            Historical(HistoricalOp::Jmpe) => &[Imm(0x1000)],
            Historical(_) => &[],
            Cyrix(CyrixOp::Rdshr | CyrixOp::Wrshr) => &[R::EAX.operand()],
            Cyrix(CyrixOp::Svdc) => &[Mem(R::EBX.memory(8, 80)), R::CS.operand()],
            Cyrix(CyrixOp::Rsdc) => &[R::CS.operand(), Mem(R::EBX.memory(8, 80))],
            Cyrix(CyrixOp::Svldt | CyrixOp::Rsldt | CyrixOp::Svts | CyrixOp::Rsts) => {
                &[Mem(R::EBX.memory(8, 80))]
            }
            Cyrix(k) if k.extensions_1() == CYRIX_EMMI => {
                &[R::mm(1).unwrap().operand(), Mem(R::EBX.memory(8, 64))]
            }
            Cyrix(_) => &[],
            Mpx(MpxOp::Bndmov) => &[R::bnd(1).unwrap().operand(), R::bnd(2).unwrap().operand()],
            Mpx(MpxOp::Bndldx) => &[R::bnd(1).unwrap().operand(), Mem(R::RBX.memory(8, 0))],
            Mpx(MpxOp::Bndstx) => &[Mem(R::RBX.memory(8, 0)), R::bnd(1).unwrap().operand()],
            Mpx(_) => &[R::bnd(1).unwrap().operand(), Mem(R::RBX.memory(8, 64))],
            System(
                SystemOp::Lar
                | SystemOp::Lsl
                | SystemOp::Vmread
                | SystemOp::Vmwrite
                | SystemOp::Ud0
                | SystemOp::Ud1,
            ) => &[a, b],
            System(SystemOp::Lfs | SystemOp::Lss | SystemOp::Lgs) => {
                &[a, Mem(R::RBX.memory(8, 80))]
            }
            System(_) => &[],
            Descriptor(
                DescriptorOp::Lgdt | DescriptorOp::Lidt | DescriptorOp::Sgdt | DescriptorOp::Sidt,
            ) => &[Mem(R::RBX.memory(8, 80))],
            Descriptor(DescriptorOp::Rstorssp) => &[Mem(R::RBX.memory(8, 64))],
            Descriptor(DescriptorOp::Invlpg) => &[Mem(R::RBX.memory(8, 0))],
            Descriptor(_) => &[a],
            Amx(AmxOp::Tilerelease) => &[],
            Amx(AmxOp::Ldtilecfg | AmxOp::Sttilecfg) => &[Mem(R::RBX.memory(8, 512))],
            Amx(AmxOp::Tilezero) => &[R::tmm(0).unwrap().operand()],
            Amx(AmxOp::Tilestored) => &[Mem(R::RBX.memory(8, 0)), R::tmm(0).unwrap().operand()],
            Amx(AmxOp::Tconjtfp16 | AmxOp::Ttransposed) => {
                &[R::tmm(0).unwrap().operand(), R::tmm(1).unwrap().operand()]
            }
            Amx(_) if name.starts_with("tileload") || name.starts_with("t2rp") => {
                &[R::tmm(0).unwrap().operand(), Mem(R::RBX.memory(8, 0))]
            }
            Amx(_) => &[
                R::tmm(0).unwrap().operand(),
                R::tmm(1).unwrap().operand(),
                R::tmm(2).unwrap().operand(),
            ],
            D3Now(_) => &[R::mm(0).unwrap().operand(), R::mm(1).unwrap().operand()],
            PadLock(_) | Femms => &[],
            StateForm(Fxsave | Fxsave64 | Fxrstor | Fxrstor64) => &[Mem(R::RBX.memory(0, 4096))],
            StateForm(
                Xsave | Xsave64 | Xrstor | Xrstor64 | Xsaveopt | Xsaveopt64 | Xsavec | Xsavec64
                | Xsaves | Xsaves64 | Xrstors | Xrstors64,
            ) => &[Mem(R::RBX.memory(0, 0))],
            StateForm(Clwb | Clflush | Clflushopt) => &[Mem(R::RBX.memory(0, 8))],
            StateForm(Vmclear | Vmptrld | Vmptrst | Vmxon | Clrssbsy) => {
                &[Mem(R::RBX.memory(0, 64))]
            }
            StateForm(Incsspd) => &[R::EAX.operand()],
            StateForm(_) => &[a],
            Fixed(_) => &[],
            KeyLocker(KeyLockerOp::Loadiwkey) => {
                &[R::xmm(1).unwrap().operand(), R::xmm(2).unwrap().operand()]
            }
            KeyLocker(KeyLockerOp::Encodekey128 | KeyLockerOp::Encodekey256) => &[
                R::gpr(1, 32).unwrap().operand(),
                R::gpr(2, 32).unwrap().operand(),
            ],
            KeyLocker(KeyLockerOp::Aesenc128kl | KeyLockerOp::Aesdec128kl) => {
                &[R::xmm(1).unwrap().operand(), Mem(R::RBX.memory(8, 384))]
            }
            KeyLocker(KeyLockerOp::Aesenc256kl | KeyLockerOp::Aesdec256kl) => {
                &[R::xmm(1).unwrap().operand(), Mem(R::RBX.memory(8, 512))]
            }
            KeyLocker(KeyLockerOp::Aesencwide128kl | KeyLockerOp::Aesdecwide128kl) => {
                &[Mem(R::RBX.memory(8, 384))]
            }
            KeyLocker(_) => &[Mem(R::RBX.memory(8, 512))],
            Enter => &[Imm(16), Imm(0)],
            Xbegin => &[To(16)],
            Xabort => &[Imm(0x5a)],
            Xtest | Xend => &[],
            Daa | Das | Aaa | Aas | Pusha | Pushad | Popa | Popad | Into | Int1 | Iret | Iretd
            | Iretq | Retf | Xlatb | StringForm(..) => &[],
            Bound => &[R::EAX.operand(), Mem(R::EBX.memory(0, 64))],
            In => &[R::AL.operand(), R::DX.operand()],
            Out => &[Imm(42), R::EAX.operand()],
            Movsx | Movzx => &[a, R::CL.operand()],
            Movsxd => &[a, R::ECX.operand()],
            Lea => &[a, Mem(R::RBX.memory(8, 64))],
            Bswap | Inc | Dec | Not | Neg | Mul | Div | Idiv | Push | Pop | Pushp | Popp => &[b],
            Rol | Ror | Rcl | Rcr | Shl | Shr | Sar => &[a, Imm(1)],
            Jmp | Call | Jcc(_) | Loop | Loope | Loopne | Jcxz | Jecxz | Jrcxz => &[To(16)],
            JmpFar | CallFar => &[Mem(R::RBX.memory(8, 80))],
            Prefetch | Prefetchw | Prefetchwt1 | Prefetchnta | Prefetcht0 | Prefetcht1
            | Prefetcht2 | Prefetchrst2 | Prefetchit0 | Prefetchit1 | Cldemote => {
                &[Mem(R::RBX.memory(8, 8))]
            }
            Rdsspd => &[R::EAX.operand()],
            Rdsspq => &[a],
            Cmpxchg8b => &[Mem(R::RBX.memory(8, 64))],
            Cmpxchg16b => &[Mem(R::RBX.memory(16, 128))],
            Salc | Udb | Ibhf => &[],
            Nop | Pause | Endbr32 | Endbr64 | Ret | Leave | Clc | Stc | Cmc | Cld | Std | Lahf
            | Sahf | Pushf | Popf | Cbw | Cwde | Cdqe | Cwd | Cdq | Cqo => &[],
            Setcc(_) | Setzucc(_) => &[R::AL.operand()],
            Jmpabs => &[To(16)],
            Imulzu => &[R::AX.operand(), Imm(3)],
            Andn | Bextr | Bzhi | Pdep | Pext | Mulx | Sarx | Shlx | Shrx => {
                &[a, b, R::RDX.operand()]
            }
            Rorx => &[a, b, Imm(1)],
            XopForm(Xop::LLWPCB | Xop::SLWPCB) => &[a],
            XopForm(Xop::LWPINS | Xop::LWPVAL) => &[a, R::ECX.operand(), Imm(4)],
            Kmovb
            | Kmovw
            | Kmovd
            | Kmovq
            | Mask(MaskOp::Not | MaskOp::Test | MaskOp::OrTest, _) => &[
                R::opmask(0).unwrap().operand(),
                R::opmask(1).unwrap().operand(),
            ],
            Mask(..) => &[
                R::opmask(0).unwrap().operand(),
                R::opmask(1).unwrap().operand(),
                R::opmask(2).unwrap().operand(),
            ],
            Cmpccxadd(_) => &[Mem(R::RBX.memory(8, 64)), a, b],
            Shld | Shrd => &[a, b, Imm(2)],
            Movrs => &[a, Mem(R::RBX.memory(8, 64))],
            Aadd | Aand | Aor | Axor | Movdiri | Wrssq | Wrussq => &[Mem(R::RBX.memory(8, 64)), a],
            Wrssd | Wrussd => &[Mem(R::RBX.memory(8, 32)), R::EAX.operand()],
            Invept | Invvpid | Invpcid => &[a, Mem(R::RBX.memory(8, 128))],
            Movdir64b | Enqcmd | Enqcmds => &[a, Mem(R::RBX.memory(8, 512))],
            _ => &[a, b],
        };
        let i = select(p, op, args, Modifiers::NONE).unwrap_or_else(|e| panic!("{op:?}: {e}"));
        assert!(i.bytes.is_empty());
        assert_eq!(
            i.mnemonic,
            match op {
                ReservedNop(_) => "reservednop",
                Alu82(_) => name.strip_suffix("_82").unwrap(),
                TestR1 => "test",
                SalR6 => "sal",
                Cyrix(k) => k.mnemonic(),
                CallFar => "call",
                JmpFar => "jmp",
                Historical(HistoricalOp::Cmpxchg486) => "cmpxchg",
                Historical(HistoricalOp::Loadall286 | HistoricalOp::Loadall386) => "loadall",
                _ => name,
            }
        );
        assert!(!bytes(&i).is_empty());
    }
    assert_eq!(
        names.len(),
        490 + StateOp::ALL.len() + DescriptorOp::ALL.len() + Fixed01::ALL.len() - 1
            + MpxOp::ALL.len()
            + HistoricalOp::ALL.len()
            + 30
            + 17
            + X87Op::ALL.len()
            + 9 // opcode-qualified reserved NOPs
            + 8 // opcode-qualified Cyrix forms
            + 10 // alternate Group 1, 2 and 3 encodings
    );
    assert_eq!(Mnemonic::named("jz"), Ok(Jcc(Condition::E)));
    assert_eq!(Mnemonic::named("jnz"), Ok(Jcc(Condition::Ne)));
    assert_eq!(Mnemonic::named("sal"), Ok(Shl));
    assert_eq!(Mnemonic::named("fwait"), Ok(X87(Wait)));
    assert_eq!(Mnemonic::named(""), Err(Error::Unsupported));
}

#[test]
#[ignore = "Requires llvm-mc with x86 APX support on PATH"]
fn llvm_scalar_selection() {
    use Operand::{Imm, Signed};
    use varcha_core::Syntax;

    // Choose source text and registers independently of the formatter, decoder
    // and name tables. LLVM selects the opcode, immediate size and prefixes.
    let mut lines = Vec::new();
    let mut selected = Vec::new();
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode).with_options(ALL_FEATURES);
        let mut emit = |text: String, op, args: &[Operand<'_>], flags| {
            let i = select(p, op, args, flags).unwrap_or_else(|e| panic!("code{mode} {text}: {e}"));
            selected.push(bytes(&i));
            lines.push(format!(".code{mode}\n{text}"));
        };
        for (index, names) in [
            (0, ["al", "ax", "eax", "rax"]),
            (1, ["cl", "cx", "ecx", "rcx"]),
            (8, ["r8b", "r8w", "r8d", "r8"]),
            (17, ["r17b", "r17w", "r17d", "r17"]),
        ] {
            for (width, name) in [8, 16, 32, 64].into_iter().zip(names) {
                if mode != 64 && (width == 64 || index > 7) {
                    continue;
                }
                let dst = R::gpr(index, width).unwrap().operand();
                for (op, text) in [
                    (Add, "add"),
                    (Adc, "adc"),
                    (Sub, "sub"),
                    (Sbb, "sbb"),
                    (Or, "or"),
                    (And, "and"),
                    (Xor, "xor"),
                    (Cmp, "cmp"),
                    (Test, "test"),
                    (Mov, "mov"),
                ] {
                    for n in [
                        -2147483648,
                        -32768,
                        -129,
                        -128,
                        -1,
                        0,
                        1,
                        127,
                        128,
                        255,
                        256,
                        32767,
                        65535,
                        2147483647,
                    ] {
                        if width != 64 && (n < -(1i64 << (width - 1)) || n >= 1i64 << width) {
                            continue;
                        }
                        emit(
                            format!("{text} {name}, {n}"),
                            op,
                            &[dst, Signed(n)],
                            Modifiers::NONE,
                        );
                    }
                }
                for (op, text) in [
                    (Rol, "rol"),
                    (Ror, "ror"),
                    (Rcl, "rcl"),
                    (Rcr, "rcr"),
                    (Shl, "shl"),
                    (Shr, "shr"),
                    (Sar, "sar"),
                ] {
                    for n in [0, 1, 2, 63, 255] {
                        emit(
                            format!("{text} {name}, {n}"),
                            op,
                            &[dst, Imm(n)],
                            Modifiers::NONE,
                        );
                    }
                    emit(
                        format!("{text} {name}, cl"),
                        op,
                        &[dst, R::CL.into()],
                        Modifiers::NONE,
                    );
                }
                if width != 8 {
                    for n in [-129, -128, 0, 127, 128] {
                        emit(
                            format!("imul {name}, {name}, {n}"),
                            Imul,
                            &[dst, dst, Signed(n)],
                            Modifiers::NONE,
                        );
                    }
                }
                if mode == 64 {
                    let suffix = match width {
                        8 => "b",
                        16 => "w",
                        32 => "d",
                        _ => "",
                    };
                    let d = R::gpr(18, width).unwrap().operand();
                    let src = R::gpr(30, width).unwrap().operand();
                    for (op, text) in [
                        (Add, "add"),
                        (Sub, "sub"),
                        (And, "and"),
                        (Or, "or"),
                        (Xor, "xor"),
                    ] {
                        emit(
                            format!("{{nf}} {text} r18{suffix}, {name}, r30{suffix}"),
                            op,
                            &[d, dst, src],
                            Modifiers::NF,
                        );
                        for n in [-1, 127, 128] {
                            emit(
                                format!("{{nf}} {text} r18{suffix}, {name}, {n}"),
                                op,
                                &[d, dst, Signed(n)],
                                Modifiers::NF,
                            );
                        }
                    }
                }
            }
        }
    }
    assert_eq!(lines.len(), 4796);
    let expected = llvm::assemble(&lines, Syntax::Intel);
    for ((line, ours), reference) in lines.iter().zip(selected).zip(expected) {
        assert_eq!(ours, reference, "{line}");
    }
    println!("LLVM matched {} scalar choices", lines.len());
}

#[test]
fn immediate_boundaries_and_preference_never_change_meaning() {
    use Operand::{Imm, Signed};
    let (rax, eax) = (R::RAX.operand(), R::EAX.operand());
    for (op, args, flags, expected) in [
        (
            Add,
            &[rax, Signed(-128)][..],
            Modifiers::NONE,
            &[0x48, 0x83, 0xc0, 0x80][..],
        ),
        (
            Add,
            &[rax, Signed(-129)],
            Modifiers::NONE,
            &[0x48, 0x05, 0x7f, 0xff, 0xff, 0xff],
        ),
        (
            Add,
            &[eax, Imm(127)],
            Modifiers::FULL_IMMEDIATE,
            &[5, 127, 0, 0, 0],
        ),
        (
            Sub,
            &[eax, Imm(0xffff_ffff)],
            Modifiers::NONE,
            &[0x83, 0xe8, 0xff],
        ),
        (
            Mov,
            &[rax, Imm(0xffff_ffff)],
            Modifiers::NONE,
            &[0x48, 0xb8, 255, 255, 255, 255, 0, 0, 0, 0],
        ),
        (
            Mov,
            &[rax, Imm(u64::MAX)],
            Modifiers::NONE,
            &[0x48, 0xc7, 0xc0, 255, 255, 255, 255],
        ),
        (
            Mov,
            &[rax, Signed(-1)],
            Modifiers::FULL_IMMEDIATE,
            &[0x48, 0xb8, 255, 255, 255, 255, 255, 255, 255, 255],
        ),
        (
            Imul,
            &[rax, Signed(-3)],
            Modifiers::NONE,
            &[0x48, 0x6b, 0xc0, 0xfd],
        ),
        (
            Imul,
            &[rax, R::RCX.operand(), Signed(-3)],
            Modifiers::FULL_IMMEDIATE,
            &[0x48, 0x69, 0xc1, 0xfd, 255, 255, 255],
        ),
        (Push, &[Signed(-1)], Modifiers::NONE, &[0x6a, 255]),
        (
            Test,
            &[R::AL.operand(), Imm(255)],
            Modifiers::NONE,
            &[0xa8, 255],
        ),
        (
            Jmp,
            &[Operand::Target(16)],
            Modifiers::NEAR,
            &[0xe9, 11, 0, 0, 0],
        ),
    ] {
        let i = select(DEFAULT, op, args, flags).unwrap();
        assert_eq!(bytes(&i), expected);
    }
    for (op, a, b) in [
        (Add, rax, Imm(u32::MAX.into())),
        (Add, eax, Imm(1 << 32)),
        (Mov, R::AL.operand(), Signed(-129)),
        (Shr, rax, Signed(-1)),
        (Test, rax, Imm(0x80000000)),
    ] {
        assert_eq!(
            select(DEFAULT, op, &[a, b], Modifiers::NONE),
            Err(Error::Range)
        );
    }
}

#[test]
fn profile_operand_and_modifier_rejections() {
    let (a, b, c) = (R::RAX.operand(), R::RCX.operand(), R::RDX.operand());
    for (op, args, m) in [
        (Mov, &[a, b][..], Modifiers::NF),
        (Cmp, &[a, b, c], Modifiers::NONE),
        (Adc, &[a, b], Modifiers::NF),
        (Add, &[a, b], Modifiers::LOCK),
        (Jmp, &[a], Modifiers::NEAR),
        (Shl, &[a, R::AL.operand()], Modifiers::NONE),
        (Movzx, &[a, b], Modifiers::NONE),
        (Lea, &[a, b], Modifiers::NONE),
        (
            Mov,
            &[R::AH.operand(), R::gpr(8, 8).unwrap().operand()],
            Modifiers::NONE,
        ),
        (Mov, &[a, R::opmask(0).unwrap().operand()], Modifiers::NONE),
        (Sub, &[a, b], Modifiers::FULL_IMMEDIATE),
        (Xor, &[a, b], Modifiers::default_flags(ZF).unwrap()),
        (Ret, &[Operand::Signed(-1)], Modifiers::NONE),
    ] {
        assert!(select(DEFAULT, op, args, m).is_err(), "{op:?}");
    }
    assert_eq!(Modifiers::from_bits(1 << 31), Ok(Modifiers::EVEX));
    assert!(Modifiers::from_bits((Modifiers::GS | Modifiers::FS).bits()).is_err());
    // EVEX requests the promoted form of every APX operation.
    let promoted = select(DEFAULT, Add, &[a, b], Modifiers::EVEX).unwrap();
    assert_eq!(promoted.modifiers & EVEX, EVEX);
    assert_eq!(
        select(DEFAULT, Mov, &[a, b], Modifiers::EVEX),
        Err(Error::Operand)
    );
    assert!(Modifiers::default_flags(PF).is_err());
    assert_eq!(
        select(DEFAULT.with_options(0), Add, &[a, b, c], Modifiers::NF),
        Err(Error::Profile)
    );
    let mem = Operand::Mem(R::RBX.memory(0, 64));
    let i = select(DEFAULT, Add, &[mem, a], Modifiers::LOCK).unwrap();
    assert_eq!(bytes(&i), [0xf0, 0x48, 1, 3]);
    let ccmp = select(
        DEFAULT,
        Ccmp(SourceCondition::E),
        &[a, b],
        Modifiers::default_flags(ZF | OF).unwrap(),
    )
    .unwrap();
    assert_eq!(
        conditional_compare(&ccmp),
        Some((SourceCondition::E, ZF | OF))
    );
    let _ = bytes(&ccmp);
}

#[test]
fn widths_and_immediate_values_roundtrip_as_bits() {
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode);
        for bits in [8, 16, 32, 64] {
            if bits == 64 && mode != 64 {
                continue;
            }
            let dst = R::gpr(1, bits).unwrap().operand();
            let mask = u64::MAX >> (64 - bits);
            for v in [
                0,
                1,
                127,
                128,
                255,
                256,
                32767,
                32768,
                65535,
                65536,
                0x7fff_ffff,
                0x8000_0000,
                0xffff_ffff,
                u64::MAX,
            ] {
                for op in [Add, Sub, And, Cmp, Mov, Test] {
                    let result = select(p, op, &[dst, Operand::Imm(v)], Modifiers::NONE);
                    if v > mask || (bits == 64 && op != Mov && i32::try_from(v as i64).is_err()) {
                        assert_eq!(result, Err(Error::Range));
                        continue;
                    }
                    let data = bytes(&result.unwrap());
                    let (i, _) = decode_fields(p, &data, 0, true).unwrap();
                    let actual = match i.operands[1] {
                        Operand::Imm(n) => n,
                        Operand::Signed(n) => n as u64 & mask,
                        _ => panic!(),
                    };
                    assert_eq!(actual, v);
                }
            }
        }
    }
}
