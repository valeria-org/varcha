#![cfg(feature = "format")]
use varcha_core::{
    Profile,
    Syntax::{self, *},
    printing::{Options, Printer, Radix, Role, Symbol},
};
use varcha_x86::{DEFAULT, decode_fields, format, render};

fn spelling(b: &[u8], s: Syntax) -> String {
    let i = decode_fields(DEFAULT, b, 0x1000, true).unwrap().0;
    let mut out = String::new();
    format(&i, s, &mut out).unwrap();
    out
}

#[test]
fn distinguish_broadcast_widths_and_place_rounding() {
    let bytes = [0x62, 0xf1, 0xfd, 0xbb, 0x5a, 0x50, 1];
    let mut other = bytes;
    other[3] = 0x9b;
    for s in [Intel, Nasm, Masm, Gas, Fast] {
        assert!(spelling(&bytes, s).contains("{1to4}"));
        assert!(spelling(&other, s).contains("{1to2}"));
    }
    let cvt = [0x62, 0xf1, 0xfd, 0x28, 0x5a, 0x50, 1];
    assert_eq!(spelling(&cvt, Gas), "vcvtpd2psy 0x20(%rax), %xmm2");
    assert_eq!(spelling(&cvt, Nasm), "vcvtpd2ps xmm2, yword [rax + 0x20]");
    assert_eq!(spelling(&cvt, Fast), "vcvtpd2ps xmm2,ymmword ptr [rax+20h]");
    let b = [0x62, 0xf1, 0x4c, 0xdb, 0x58, 0xd3];
    assert_eq!(
        spelling(&b, Gas),
        "vaddps {ru-sae}, %zmm3, %zmm6, %zmm2{%k3}{z}"
    );
    assert_eq!(spelling(&b, Masm), "vaddps zmm2{k3}{z}, zmm6, zmm3{ru-sae}");
    let b = [0x62, 0xf3, 0x7d, 0x9b, 0x26, 0xd3, 0xa5];
    assert_eq!(
        spelling(&b, Masm),
        "vgetmantps zmm2{k3}{z}, zmm3, 0a5h{sae}"
    );
    assert_eq!(spelling(&b, Fast), "vgetmantps zmm2{k3}{z},zmm3{sae},0A5h");
}

#[test]
fn compact_numeric_and_address_rules_do_not_change_operand_indices() {
    let b = [0x48, 0x83, 0xc0, 0xff];
    assert_eq!(spelling(&b, Fast), "add rax,0FFFFFFFFFFFFFFFFh");
    let i = decode_fields(DEFAULT, &b, 0, true).unwrap().0;
    let mut out = String::new();
    let mut parts = Vec::new();
    let opts = Options {
        syntax: Fast,
        radix: Radix::Decimal,
        ..Options::default()
    };
    render(
        &i,
        &mut Printer::new(&mut out, opts, None, Some(&mut |t| parts.push(t))),
    )
    .unwrap();
    assert_eq!(out, "add rax,-1");
    assert!(
        parts
            .iter()
            .any(|t| t.role == Role::Immediate && t.operand == Some(1))
    );
    let b = [0x48, 0x8b, 5, 0xa0, 0, 0, 0];
    let i = decode_fields(DEFAULT, &b, 0x1000, true).unwrap().0;
    assert_eq!(spelling(&b, Fast), "mov rax,[10A7h]");
    let mut out = String::new();
    let opts = Options {
        syntax: Fast,
        ..Options::default()
    };
    render(
        &i,
        &mut Printer::new(
            &mut out,
            opts,
            Some(&mut |r| {
                assert_eq!((r.operand, r.address), (1, 0x10a7));
                Some(Symbol::new("table"))
            }),
            None,
        ),
    )
    .unwrap();
    assert_eq!(out, "mov rax,[table]");
}

#[test]
fn branch_hints_and_segment_prefixes() {
    assert_eq!(
        spelling(&[0x3e, 0xff, 0x10], Intel),
        "notrack call qword ptr [rax]"
    );
    assert!(spelling(&[0x2e, 0x75, 0x01], Intel).starts_with("cs jne "));
    assert!(spelling(&[0x3e, 0x75, 0x01], Masm).starts_with("ht jne "));
    assert_eq!(
        spelling(&[0x64, 0x48, 0x8b, 0x10], Nasm),
        "mov rdx, qword [fs:rax]"
    );
    assert_eq!(spelling(&[0x9c], Gas), "pushfq");
    assert_eq!(spelling(&[0x66, 0x9d], Gas), "popfw");
}

#[test]
fn nasm_names_iret_and_64_bit_system_returns() {
    // NASM's bare IRET takes the mode's width, IRETQ in 64-bit code, and
    // NASM has no SYSRETQ or SYSEXITQ. Spellings as in iced's NASM fixtures.
    let at = |mode, b: &[u8], s| {
        let i = decode_fields(Profile { mode, ..DEFAULT }, b, 0x1000, true)
            .unwrap()
            .0;
        let mut out = String::new();
        format(&i, s, &mut out).unwrap();
        out
    };
    assert_eq!(at(16, &[0xcf], Nasm), "iret");
    assert_eq!(at(16, &[0x66, 0xcf], Nasm), "iretd");
    assert_eq!(at(32, &[0x66, 0xcf], Nasm), "iretw");
    assert_eq!(at(32, &[0xcf], Nasm), "iretd");
    assert_eq!(at(64, &[0x66, 0xcf], Nasm), "iretw");
    assert_eq!(at(64, &[0xcf], Nasm), "iretd");
    assert_eq!(at(64, &[0x48, 0xcf], Nasm), "iretq");
    assert_eq!(at(64, &[0x66, 0xcf], Intel), "iret");
    assert_eq!(at(64, &[0x0f, 0x07], Nasm), "sysret");
    assert_eq!(at(64, &[0x48, 0x0f, 0x07], Nasm), "o64 sysret");
    assert_eq!(at(64, &[0x48, 0x0f, 0x35], Nasm), "o64 sysexit");
    assert_eq!(at(64, &[0x48, 0x0f, 0x07], Intel), "sysretq");
    assert_eq!(at(64, &[0x48, 0x0f, 0x35], Gas), "sysexitq");
}
