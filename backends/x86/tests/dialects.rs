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

#[test]
fn nasm_marks_encoding_spaces_and_places_rounding_as_nasm_reassembles() {
    // NASM 3.01 would pick REX2 or VEX without the prefix. Its listings
    // carry `{evex}` and `{vex}` wherever the Intel and GAS listings do.
    let apx = [0x62, 0xac, 0x78, 0x08, 0x00, 0x0c, 0x38];
    assert_eq!(
        spelling(&apx, Intel),
        "{evex} add byte ptr [r16 + r31], r17b"
    );
    assert_eq!(spelling(&apx, Nasm), "{evex} add byte [r16 + r31], r17b");
    let vnni = [0xc4, 0xe2, 0x71, 0x50, 0xc2];
    assert_eq!(spelling(&vnni, Intel), "{vex} vpdpbusd xmm0, xmm1, xmm2");
    assert_eq!(spelling(&vnni, Nasm), "{vex} vpdpbusd xmm0, xmm1, xmm2");
    assert_eq!(spelling(&vnni, Masm), "vpdpbusd xmm0, xmm1, xmm2");
    // NASM 3.01 also defaults to the AVX10.2 EVEX form of the AVX-VNNI-INT8
    // and AVX-VNNI-INT16 dot products, which LLVM MC and GNU as keep VEX.
    let int8 = [0xc4, 0x62, 0x48, 0x50, 0xd3];
    assert_eq!(spelling(&int8, Nasm), "{vex} vpdpbuud xmm10, xmm6, xmm3");
    assert_eq!(spelling(&int8, Intel), "vpdpbuud xmm10, xmm6, xmm3");
    assert_eq!(spelling(&int8, Gas), "vpdpbuud %xmm3, %xmm6, %xmm10");
    let int16 = [0xc4, 0xe2, 0x49, 0xd2, 0xd3];
    assert_eq!(spelling(&int16, Nasm), "{vex} vpdpwusd xmm2, xmm6, xmm3");
    assert_eq!(spelling(&int16, Fast), "vpdpwusd xmm2,xmm6,xmm3");
    let evex = [0x62, 0xf2, 0x4c, 0x08, 0x50, 0xd3];
    assert_eq!(spelling(&evex, Nasm), "{evex} vpdpbuud xmm2, xmm6, xmm3");
    // NASM reads the rounding of VCVTSI2SS, SD and SH after the GPR
    // source, and that of VCVTUSI2SS and SD before it.
    let cvt = [0x62, 0x61, 0xf7, 0x10, 0x2a, 0xc0];
    assert_eq!(
        spelling(&cvt, Nasm),
        "vcvtsi2sd xmm24, xmm17, rax, {rn-sae}"
    );
    assert_eq!(
        spelling(&cvt, Intel),
        "vcvtsi2sd xmm24, xmm17, {rn-sae}, rax"
    );
    assert_eq!(
        spelling(&cvt, Gas),
        "vcvtsi2sd %rax, {rn-sae}, %xmm17, %xmm24"
    );
    let half = [0x62, 0x75, 0x4e, 0x30, 0x2a, 0xd3];
    assert_eq!(
        spelling(&half, Nasm),
        "vcvtsi2sh xmm10, xmm22, ebx, {rd-sae}"
    );
    let unsigned = [0x62, 0x71, 0x4e, 0x30, 0x7b, 0xd3];
    assert_eq!(
        spelling(&unsigned, Nasm),
        "vcvtusi2ss xmm10, xmm22, {rd-sae}, ebx"
    );
}

#[test]
fn nasm_keeps_rex_w_and_the_exchange_direction() {
    // NASM drops a REX.W that these operations ignore unless the listing
    // says `o64`.
    assert_eq!(spelling(&[0x48, 0x8c, 0xc5], Nasm), "o64 mov rbp, es");
    assert_eq!(spelling(&[0x48, 0x8c, 0xc5], Intel), "mov rbp, es");
    assert_eq!(spelling(&[0x8c, 0xc5], Nasm), "mov ebp, es");
    assert_eq!(spelling(&[0x48, 0x8e, 0xc5], Nasm), "o64 mov es, rbp");
    assert_eq!(spelling(&[0x48, 0x0f, 0x00, 0xc1], Nasm), "o64 sldt rcx");
    assert_eq!(
        spelling(&[0x48, 0x0f, 0x02, 0xce], Nasm),
        "o64 lar rcx, rsi"
    );
    assert_eq!(
        spelling(&[0x48, 0x0f, 0x03, 0x18], Nasm),
        "o64 lsl rbx, word [rax]"
    );
    let crc = [0xf2, 0x48, 0x0f, 0x38, 0xf0, 0xce];
    assert_eq!(spelling(&crc, Nasm), "o64 crc32 rcx, sil");
    assert_eq!(spelling(&crc, Gas), "crc32b %sil, %rcx");
    // NASM puts the first register of XCHG in ModRM.reg.
    let xchg = [0x87, 0xce];
    assert_eq!(spelling(&xchg, Intel), "xchg esi, ecx");
    assert_eq!(spelling(&xchg, Nasm), "xchg ecx, esi");
    assert_eq!(spelling(&[0x49, 0x87, 0xd6], Nasm), "xchg rdx, r14");
    assert_eq!(spelling(&[0x87, 0x08], Nasm), "xchg dword [rax], ecx");
    // The tokens keep the instruction's operand slots.
    let i = decode_fields(DEFAULT, &xchg, 0x1000, true).unwrap().0;
    let mut out = String::new();
    let mut parts = Vec::new();
    let opts = Options {
        syntax: Nasm,
        ..Options::default()
    };
    render(
        &i,
        &mut Printer::new(&mut out, opts, None, Some(&mut |t| parts.push(t))),
    )
    .unwrap();
    assert_eq!(out, "xchg ecx, esi");
    let slots: Vec<_> = parts
        .iter()
        .filter(|t| t.role == Role::Register)
        .map(|t| t.operand)
        .collect();
    assert_eq!(slots, [Some(1), Some(0)]);
}
