//! GAS listings must preserve widths even when no operand register names them.
//! See FORMAT.md and tools/check_x86_assembly.py for the external comparisons.
#![cfg(feature = "format")]

use varcha_core::{
    Profile, Syntax,
    printing::{Options, Printer, Role},
};
use varcha_x86::{DEFAULT, decode_fields, format, render};

fn gas(mode: u32, bytes: &[u8]) -> String {
    let (i, _) = decode_fields(Profile { mode, ..DEFAULT }, bytes, 0, true).unwrap();
    assert_eq!(i.bytes, bytes);
    let mut text = String::new();
    format(&i, Syntax::Gas, &mut text).unwrap();
    text
}

#[test]
fn memory_operation_width_is_independent_of_the_encoded_immediate_and_transfer_size() {
    // All four forms have an imm8. The base register describes the address.
    assert_eq!(gas(16, &[0x0f, 0xba, 0x20, 0x5a]), "btw $0x5a, (%bx,%si,1)");
    assert_eq!(
        gas(16, &[0x66, 0x0f, 0xba, 0x30, 0xa5]),
        "btrl $0xa5, (%bx,%si,1)"
    );
    assert_eq!(gas(32, &[0x0f, 0xba, 0x28, 0x5a]), "btsl $0x5a, (%eax)");
    assert_eq!(
        gas(64, &[0xf2, 0xf0, 0x48, 0x0f, 0xba, 0x38, 0xa5]),
        "xacquire lock btcq $0xa5, (%rax)"
    );
    // The register forms still name the data width directly.
    assert_eq!(gas(64, &[0x48, 0x0f, 0xba, 0xeb, 0x5a]), "bts $0x5a, %rbx");
    assert_eq!(gas(64, &[0x0f, 0xa3, 0x08]), "bt %ecx, (%rax)");

    // Six-byte legacy table registers, with two distinct operand sizes.
    assert_eq!(gas(16, &[0x0f, 1, 0x10]), "lgdtw (%bx,%si,1)");
    assert_eq!(gas(16, &[0x66, 0x0f, 1, 0x18]), "lidtl (%bx,%si,1)");
    assert_eq!(gas(32, &[0x0f, 1, 0]), "sgdtl (%eax)");
    assert_eq!(gas(32, &[0x66, 0x0f, 1, 8]), "sidtw (%eax)");
    assert_eq!(gas(64, &[0x0f, 1, 0]), "sgdt (%rax)");
}

#[test]
fn explicit_address_size_for_displacement_or_vector_index_alone() {
    assert_eq!(
        gas(16, &[0x67, 1, 0x35, 0x34, 0x12, 0x5a, 0xa5]),
        "addr32 addw %si, 0xa55a1234"
    );
    assert_eq!(
        gas(32, &[0x67, 0xff, 0x26, 0x34, 0x12]),
        "addr16 jmp *0x1234"
    );
    assert_eq!(
        gas(64, &[0x67, 0xff, 0x14, 0x25, 0x34, 0x12, 0x5a, 0xa5]),
        "addr32 call *0xa55a1234"
    );
    let vsib = [0x67, 0xc4, 0xe2, 0x71, 0x90, 0x14, 0x9d, 0x34, 0x12, 0, 0];
    for mode in [16, 64] {
        assert_eq!(
            gas(mode, &vsib),
            "addr32 vpgatherdd %xmm1, 0x1234(,%xmm3,4), %xmm2"
        );
    }
    assert_eq!(
        gas(64, &vsib[1..]),
        "vpgatherdd %xmm1, 0x1234(,%xmm3,4), %xmm2"
    );
    // Never double the prefix when the assembler sees a scalar address register.
    assert_eq!(gas(64, &[0x67, 0xff, 0x20]), "jmp *(%eax)");
    assert_eq!(
        gas(64, &[0x67, 0x48, 0x8b, 5, 1, 0, 0, 0]),
        "movq 1(%eip), %rax"
    );
    assert_eq!(
        gas(64, &[0x67, 0x48, 0x8b, 4, 0x45, 0x34, 0x12, 0, 0]),
        "movq 0x1234(,%eax,2), %rax"
    );
}

#[test]
fn moffs_operand_slots_survive_reordering_and_width_selection() {
    let bytes = [0xa1, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
    assert_eq!(gas(64, &bytes), "movabsl 0xf0debc9a78563412, %eax");
    assert_eq!(
        gas(
            64,
            &[
                0x64, 0x48, 0xa3, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0
            ]
        ),
        "movabsq %rax, %fs:0xf0debc9a78563412"
    );
    let short = [0x67, 0xa1, 0x12, 0x34, 0x56, 0x78];
    assert_eq!(gas(16, &short), "addr32 movw 0x78563412, %ax");
    assert_eq!(gas(32, &short[..4]), "addr16 movl 0x3412, %eax");
    for (raw, mnemonic) in [(&bytes[..], "movabsl"), (&short[..], "movl")] {
        let i = decode_fields(DEFAULT, raw, 0, true).unwrap().0;
        let mut text = String::new();
        let mut tokens = Vec::new();
        let opts = Options {
            syntax: Syntax::Gas,
            ..Options::default()
        };
        render(
            &i,
            &mut Printer::new(&mut text, opts, None, Some(&mut |t| tokens.push(t))),
        )
        .unwrap();
        assert_eq!(text, gas(64, raw));
        let parts: Vec<_> = tokens
            .iter()
            .filter(|t| t.role != Role::Operator)
            .map(|t| (t.role, t.operand, &text[t.offset..t.offset + t.len]))
            .collect();
        assert!(parts.contains(&(Role::Mnemonic, None, mnemonic)));
        assert!(parts.contains(&(Role::Register, Some(0), "%eax")));
        assert!(
            parts
                .iter()
                .any(|&(role, slot, _)| role == Role::Displacement && slot == Some(1))
        );
        assert_eq!(
            parts.contains(&(Role::Prefix, None, "addr32")),
            raw == short
        );
    }
}
