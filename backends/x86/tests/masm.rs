//! Independent, static X86_64 fixtures from LLVM 21.1 and ML64 14.51.36260.
//! No object code is linked or run.
#![cfg(feature = "format")]

use varcha_core::{
    Instruction, Operand,
    Syntax::{self, *},
    printing::{Options, Printer, Radix, Role, Symbol},
};
use varcha_x86::{DEFAULT, Register, decode_fields, format, render};

fn decoded(bytes: &[u8]) -> Instruction<'_> {
    let i = decode_fields(DEFAULT, bytes, 0x1000, true).unwrap().0;
    assert_eq!(i.bytes, bytes);
    assert!(i.available);
    i
}

fn text(i: &Instruction<'_>, s: Syntax) -> String {
    let mut out = String::new();
    format(i, s, &mut out).unwrap();
    out
}

fn directive(i: &Instruction<'_>) -> String {
    let s = text(i, Masm);
    let (directive, comment) = s.split_once(" ; ").unwrap_or_else(|| panic!("{s}"));
    let bytes = directive
        .strip_prefix("db ")
        .unwrap()
        .split(", ")
        .map(|b| u8::from_str_radix(b.strip_suffix('h').unwrap(), 16).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(bytes, i.bytes);
    assert!(comment.starts_with(i.mnemonic));
    for syntax in [Default, Intel, Gas, Nasm, Fast] {
        assert!(!text(i, syntax).contains(';'));
    }
    comment.to_owned()
}

#[test]
fn observed_ml64_changes_are_never_silent() {
    // Verified from the original LLVM Intel and AT&T expressions. Bare
    // ML64 changes MAP5 to MAP1 for W=1, and multiplies disp8 by two.
    for (raw, expected) in [
        (
            &[0x62, 0xf5, 0xce, 8, 0x7b, 0xd3][..],
            "vcvtusi2sh xmm2, xmm6, rbx",
        ),
        (
            &[0x62, 0xf5, 0xce, 8, 0x7b, 0x50, 1],
            "vcvtusi2sh xmm2, xmm6, qword ptr [rax + 8]",
        ),
        (
            &[0x62, 0xf5, 0x7d, 8, 0x1d, 0x50, 1],
            "vcvtps2phx xmm2, xmmword ptr [rax + 10h]",
        ),
        (
            &[0x62, 0xf5, 0x7d, 0x28, 0x1d, 0x50, 1],
            "vcvtps2phx xmm2, ymmword ptr [rax + 20h]",
        ),
        (
            &[0x62, 0xf5, 0x7d, 0x48, 0x1d, 0x50, 1],
            "vcvtps2phx ymm2, zmmword ptr [rax + 40h]",
        ),
    ] {
        assert_eq!(directive(&decoded(raw)), expected);
    }
    // A changed rounding mode is still a W=1 source.
    assert_eq!(
        directive(&decoded(&[0x62, 0xf5, 0xce, 0x18, 0x7b, 0xd3])),
        "vcvtusi2sh xmm2, xmm6, rbx{rn-sae}"
    );
    for raw in [
        &[0x62, 0xf5, 0x4e, 8, 0x7b, 0xd3][..],   // W0
        &[0x62, 0xf5, 0x4e, 8, 0x7b, 0x50, 1],    // m32
        &[0x62, 0xf5, 0x7d, 8, 0x1d, 0xd3],       // register
        &[0x62, 0xf5, 0x7d, 8, 0x1d, 0x10],       // zero displacement
        &[0x62, 0xf5, 0x7d, 0xdb, 0x1d, 0x50, 1], // unambiguous broadcast
        &[0x62, 0xf1, 0xce, 8, 0x7b, 0xd3],       // VCVTUSI2SS
    ] {
        assert!(text(&decoded(raw), Masm).starts_with("vcvt"));
    }
}

#[test]
fn displacement_guard_applies_to_long_and_short_input_forms() {
    for (ll, scale) in [(0x08, 8_i32), (0x28, 16), (0x48, 32)] {
        // Exercise every possible compressed input. The assembler may
        // also shorten an originally uncompressed displacement.
        for disp in -128i8..=127 {
            let b = [0x62, 0xf5, 0x7d, ll, 0x1d, 0x50, disp as u8];
            let i = decoded(&b);
            assert_eq!(
                text(&i, Masm).starts_with("db "),
                (-64..=63).contains(&disp) && disp != 0
            );
        }
        for d in [
            -129 * scale,
            -128 * scale,
            -scale,
            -1,
            0,
            1,
            scale,
            127 * scale,
            128 * scale,
        ] {
            let mut b = [0x62, 0xf5, 0x7d, ll | 0x83, 0x1d, 0x90, 0, 0, 0, 0];
            b[6..].copy_from_slice(&d.to_le_bytes());
            let i = decoded(&b);
            if [-128 * scale, -scale, scale, 127 * scale].contains(&d) {
                assert!(directive(&i).contains("{k3}{z}"));
            } else {
                assert!(text(&i, Masm).starts_with("vcvtps2phx"));
            }
        }
    }
}

#[test]
fn stale_edits_and_relative_symbols_are_never_frozen() {
    let original = decoded(&[0x62, 0xf5, 0xce, 8, 0x7b, 0xd3]);
    let mut edited = original;
    edited.operands[2] = Operand::Reg(Register::RAX.id());
    assert_eq!(
        text(&edited, Masm),
        "{unsupported} vcvtusi2sh xmm2, xmm6, rax"
    );
    for mut detached in [original, edited] {
        detached.bytes = &[];
        assert!(text(&detached, Masm).starts_with("{unsupported} "));
    }
    let mut bad = original;
    bad.bytes = &[0x62, 0xf5, 0xce, 8, 0x7b, 0xd3, 0x90];
    assert!(text(&bad, Masm).starts_with("{unsupported} "));
    bad = original;
    bad.available = false;
    assert!(text(&bad, Masm).starts_with("{unsupported} "));

    let relative = decoded(&[0x62, 0xf5, 0xce, 8, 0x7b, 0x15, 0x10, 0, 0, 0]);
    let mut s = String::new();
    let mut tokens = Vec::new();
    render(
        &relative,
        &mut Printer::new(
            &mut s,
            Options {
                syntax: Masm,
                ..Options::default()
            },
            Some(&mut |r| {
                assert_eq!(r.operand, 2);
                assert_eq!(r.address, 0x101a);
                Some(Symbol {
                    name: "πSlot",
                    addend: 0,
                })
            }),
            Some(&mut |t| tokens.push(t)),
        ),
    )
    .unwrap();
    assert_eq!(s, "{unsupported} vcvtusi2sh xmm2, xmm6, qword ptr [πSlot]");
    assert_eq!(tokens[0].role, Role::Decorator);
    let label = tokens.iter().find(|t| t.role == Role::Symbol).unwrap();
    assert_eq!(label.operand, Some(2));
    assert_eq!(&s[label.offset..label.offset + label.len], "πSlot");
}

#[test]
fn semantic_tokens_describe_the_instruction_inside_the_comment() {
    let i = decoded(&[0x62, 0xf5, 0x7d, 8, 0x1d, 0x50, 1]);
    let opts = Options {
        syntax: Masm,
        radix: Radix::Decimal,
        uppercase_registers: true,
        uppercase_mnemonics: true,
        no_aliases: true,
    };
    let mut s = String::new();
    let mut parts = Vec::new();
    render(
        &i,
        &mut Printer::new(&mut s, opts, None, Some(&mut |t| parts.push(t))),
    )
    .unwrap();
    assert_eq!(
        s,
        "DB 062h, 0f5h, 07dh, 008h, 01dh, 050h, 001h ; VCVTPS2PHX XMM2, xmmword ptr [RAX + 16]"
    );
    let mut cursor = 0;
    let mut semantic = Vec::new();
    for token in &parts {
        assert_eq!(token.offset, cursor);
        let start = cursor;
        cursor += token.len;
        if token.role == Role::Bytes {
            assert!(token.operand.is_none())
        }
        if matches!(
            token.role,
            Role::Mnemonic | Role::Register | Role::Displacement
        ) {
            semantic.push((&s[start..cursor], token.operand));
        }
    }
    assert_eq!(cursor, s.len());
    assert_eq!(parts[0].role, Role::Keyword);
    assert_eq!(
        semantic,
        [
            ("VCVTPS2PHX", None),
            ("XMM2", Some(0)),
            ("RAX", Some(1)),
            ("16", Some(1))
        ]
    );
}
