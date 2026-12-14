//! `Modifiers::EVEX` requests the APX promoted encoding, like the `{evex}`
//! pseudo prefix. The literal bytes come from LLVM MC 21.1.0 with
//! `-triple=x86_64 -x86-asm-syntax=intel`. The ignored test repeats the
//! assembly with llvm-mc on PATH.
#![cfg(feature = "asm")]
use varcha_core::{Error, Memory, Operand, Operand::*, Profile, Syntax};
use varcha_x86::{DEFAULT, Mnemonic, Mnemonic::*, Modifiers, Register, *};

fn r(index: u8, bits: u16) -> Operand<'static> {
    Register::gpr(index, bits).unwrap().operand()
}
fn m(base: u8, disp: i64, width: u16) -> Operand<'static> {
    Mem(Memory {
        displacement: disp,
        ..Register::gpr(base, 64).unwrap().memory(0, width)
    })
}

// rax 0, rcx 1, rdx 2, rbx 3, rsi 6.
fn cases() -> Vec<(&'static str, Mnemonic, Vec<Operand<'static>>, &'static [u8])> {
    vec![
        (
            "add eax, ebx",
            Add,
            vec![r(0, 32), r(3, 32)],
            &[0x62, 0xf4, 0x7c, 0x08, 0x01, 0xd8],
        ),
        (
            "add eax, 0x12345",
            Add,
            vec![r(0, 32), Imm(0x12345)],
            &[0x62, 0xf4, 0x7c, 0x08, 0x81, 0xc0, 0x45, 0x23, 0x01, 0x00],
        ),
        (
            "add rax, 1",
            Add,
            vec![r(0, 64), Imm(1)],
            &[0x62, 0xf4, 0xfc, 0x08, 0x83, 0xc0, 0x01],
        ),
        (
            "add byte ptr [rax], 1",
            Add,
            vec![m(0, 0, 8), Imm(1)],
            &[0x62, 0xf4, 0x7c, 0x08, 0x80, 0x00, 0x01],
        ),
        (
            "sub qword ptr [rbx + 8], rcx",
            Sub,
            vec![m(3, 8, 64), r(1, 64)],
            &[0x62, 0xf4, 0xfc, 0x08, 0x29, 0x4b, 0x08],
        ),
        (
            "adc dx, word ptr [rsi]",
            Adc,
            vec![r(2, 16), m(6, 0, 16)],
            &[0x62, 0xf4, 0x7d, 0x08, 0x13, 0x16],
        ),
        (
            "xor r16d, r17d",
            Xor,
            vec![r(16, 32), r(17, 32)],
            &[0x62, 0xec, 0x7c, 0x08, 0x31, 0xc8],
        ),
        (
            "imul eax, ebx",
            Imul,
            vec![r(0, 32), r(3, 32)],
            &[0x62, 0xf4, 0x7c, 0x08, 0xaf, 0xc3],
        ),
        (
            "imul eax, ebx, 3",
            Imul,
            vec![r(0, 32), r(3, 32), Imm(3)],
            &[0x62, 0xf4, 0x7c, 0x08, 0x6b, 0xc3, 0x03],
        ),
        (
            "imul rcx, qword ptr [rdx], 0x1234",
            Imul,
            vec![r(1, 64), m(2, 0, 64), Imm(0x1234)],
            &[0x62, 0xf4, 0xfc, 0x08, 0x69, 0x0a, 0x34, 0x12, 0x00, 0x00],
        ),
        (
            "popcnt eax, ebx",
            Popcnt,
            vec![r(0, 32), r(3, 32)],
            &[0x62, 0xf4, 0x7c, 0x08, 0x88, 0xc3],
        ),
        (
            "tzcnt rax, rbx",
            Tzcnt,
            vec![r(0, 64), r(3, 64)],
            &[0x62, 0xf4, 0xfc, 0x08, 0xf4, 0xc3],
        ),
        (
            "lzcnt cx, dx",
            Lzcnt,
            vec![r(1, 16), r(2, 16)],
            &[0x62, 0xf4, 0x7d, 0x08, 0xf5, 0xca],
        ),
        (
            "shld eax, ebx, 3",
            Shld,
            vec![r(0, 32), r(3, 32), Imm(3)],
            &[0x62, 0xf4, 0x7c, 0x08, 0x24, 0xd8, 0x03],
        ),
        (
            "shrd rax, rbx, cl",
            Shrd,
            vec![r(0, 64), r(3, 64), r(1, 8)],
            &[0x62, 0xf4, 0xfc, 0x08, 0xad, 0xd8],
        ),
        (
            "sete al",
            Setcc(Condition::E),
            vec![r(0, 8)],
            &[0x62, 0xf4, 0x7f, 0x08, 0x44, 0xc0],
        ),
        (
            "setne byte ptr [rax]",
            Setcc(Condition::Ne),
            vec![m(0, 0, 8)],
            &[0x62, 0xf4, 0x7f, 0x08, 0x45, 0x00],
        ),
        (
            "inc ecx",
            Inc,
            vec![r(1, 32)],
            &[0x62, 0xf4, 0x7c, 0x08, 0xff, 0xc1],
        ),
        (
            "neg qword ptr [rax]",
            Neg,
            vec![m(0, 0, 64)],
            &[0x62, 0xf4, 0xfc, 0x08, 0xf7, 0x18],
        ),
        (
            "not edx",
            Not,
            vec![r(2, 32)],
            &[0x62, 0xf4, 0x7c, 0x08, 0xf7, 0xd2],
        ),
        (
            "mul rbx",
            Mul,
            vec![r(3, 64)],
            &[0x62, 0xf4, 0xfc, 0x08, 0xf7, 0xe3],
        ),
        (
            "idiv ecx",
            Idiv,
            vec![r(1, 32)],
            &[0x62, 0xf4, 0x7c, 0x08, 0xf7, 0xf9],
        ),
        (
            "andn eax, ebx, ecx",
            Andn,
            vec![r(0, 32), r(3, 32), r(1, 32)],
            &[0x62, 0xf2, 0x64, 0x08, 0xf2, 0xc1],
        ),
        (
            "shlx rax, rbx, rcx",
            Shlx,
            vec![r(0, 64), r(3, 64), r(1, 64)],
            &[0x62, 0xf2, 0xf5, 0x08, 0xf7, 0xc3],
        ),
        (
            "crc32 eax, byte ptr [rcx]",
            Crc32,
            vec![r(0, 32), m(1, 0, 8)],
            &[0x62, 0xf4, 0x7c, 0x08, 0xf0, 0x01],
        ),
        (
            "movbe eax, dword ptr [rbx]",
            Movbe,
            vec![r(0, 32), m(3, 0, 32)],
            &[0x62, 0xf4, 0x7c, 0x08, 0x60, 0x03],
        ),
        (
            "adcx eax, ebx",
            Adcx,
            vec![r(0, 32), r(3, 32)],
            &[0x62, 0xf4, 0x7d, 0x08, 0x66, 0xc3],
        ),
        (
            "rorx ecx, edx, 3",
            Rorx,
            vec![r(1, 32), r(2, 32), Imm(3)],
            &[0x62, 0xf3, 0x7f, 0x08, 0xf0, 0xca, 0x03],
        ),
        (
            "shl eax, 1",
            Shl,
            vec![r(0, 32), Imm(1)],
            &[0x62, 0xf4, 0x7c, 0x08, 0xd1, 0xe0],
        ),
        (
            "rol rdx, 5",
            Rol,
            vec![r(2, 64), Imm(5)],
            &[0x62, 0xf4, 0xfc, 0x08, 0xc1, 0xc2, 0x05],
        ),
    ]
}

fn emit(
    p: Profile,
    op: Mnemonic,
    args: &[Operand<'_>],
    flags: Modifiers,
) -> Result<Vec<u8>, Error> {
    let i = select(p, op, args, flags)?;
    let mut out = [0; 15];
    let n = encode(&i, 0, &mut out)?;
    Ok(out[..n].to_vec())
}

#[test]
fn evex_requests_select_the_promoted_form() {
    for (text, op, args, bytes) in cases() {
        let got =
            emit(DEFAULT, op, &args, Modifiers::EVEX).unwrap_or_else(|e| panic!("{text}: {e:?}"));
        assert_eq!(got, bytes, "{text}");
        let (i, _) = decode_fields(DEFAULT, &got, 0, true).unwrap();
        assert_ne!(i.modifiers & EVEX, 0, "{text}");
        // The request changes the prefix only: the plain selection
        // decodes to the same mnemonic and operands.
        let plain = emit(DEFAULT, op, &args, Modifiers::NONE).unwrap();
        let (j, _) = decode_fields(DEFAULT, &plain, 0, true).unwrap();
        assert_eq!(
            (i.mnemonic, i.operands()),
            (j.mnemonic, j.operands()),
            "{text}"
        );
        // An explicit NF or extra destination already implies EVEX.
        if let Ok(nf) = select(DEFAULT, op, &args, Modifiers::NF) {
            let both = select(DEFAULT, op, &args, Modifiers::NF | Modifiers::EVEX).unwrap();
            assert_eq!(both, nf, "{text}");
        }
    }
}

#[test]
fn evex_requests_fail_without_a_promoted_form() {
    let p = DEFAULT;
    let eax = r(0, 32);
    // No promoted TEST, MOV or PUSH. The map 4 TEST and CMP opcodes are
    // CTEST and CCMP. The request never drops EVEX or changes the operation.
    for (op, args) in [
        (Test, vec![eax, r(3, 32)]),
        (Test, vec![eax, Imm(0x1234)]),
        (Cmp, vec![eax, r(3, 32)]),
        (Cmp, vec![m(0, 0, 32), Imm(7)]),
        (Mov, vec![eax, r(3, 32)]),
        (Push, vec![r(3, 64)]),
        (Nop, vec![]),
        (Bsf, vec![eax, r(3, 32)]),
    ] {
        assert_eq!(
            select(p, op, &args, Modifiers::EVEX),
            Err(Error::Operand),
            "{op:?}"
        );
    }
    // APX is a long-mode feature, and a profile without it refuses EVEX.
    let legacy = Profile {
        mode: 32,
        ..DEFAULT
    };
    assert!(select(legacy, Add, &[eax, r(3, 32)], Modifiers::EVEX).is_err());
    let no_apx = DEFAULT.with_options(DEFAULT.options & !APX);
    assert_eq!(
        select(no_apx, Add, &[eax, r(3, 32)], Modifiers::EVEX),
        Err(Error::Profile)
    );
    // LOCK with EVEX has no encoding. The ordinary locked form stays.
    assert!(
        select(
            p,
            Add,
            &[m(0, 0, 32), eax],
            Modifiers::LOCK | Modifiers::EVEX
        )
        .is_err()
    );
    assert!(select(p, Add, &[m(0, 0, 32), eax], Modifiers::LOCK).is_ok());
}

#[cfg(feature = "format")]
mod llvm;

#[cfg(feature = "format")]
#[test]
#[ignore = "Requires llvm-mc on PATH"]
fn llvm_evex_pseudo_prefix() {
    let source: Vec<String> = cases()
        .iter()
        .map(|(text, ..)| format!("{{evex}} {text}"))
        .collect();
    let expected = llvm::assemble(&source, Syntax::Intel);
    for ((text, op, args, bytes), llvm) in cases().into_iter().zip(expected) {
        assert_eq!(bytes, llvm.as_slice(), "{text}");
        assert_eq!(
            emit(DEFAULT, op, &args, Modifiers::EVEX).unwrap(),
            llvm,
            "{text}"
        );
    }
}
