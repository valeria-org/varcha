#![cfg(feature = "format")]
//! Inputs are static iced and GNU assembler fixtures. No assembler is required.
use varcha_core::{
    Profile,
    Syntax::{self, *},
    printing::{Options, Part, Printer, Role},
};
use varcha_x86::{DEFAULT, FORCE_RESERVED_NOP, KNIGHTS_CORNER, decode_fields, render};

fn listing(p: Profile, bytes: &[u8], syntax: Syntax, no_aliases: bool) -> (String, Vec<Part>) {
    let i = decode_fields(p, bytes, 0x1000, true).unwrap().0;
    assert_eq!(i.bytes, bytes);
    let mut text = String::new();
    let mut parts = vec![];
    let options = Options {
        syntax,
        no_aliases,
        ..Options::default()
    };
    render(
        &i,
        &mut Printer::new(&mut text, options, None, Some(&mut |t| parts.push(t))),
    )
    .unwrap();
    let mut pos = 0;
    for part in &parts {
        assert_eq!(part.offset, pos);
        pos += part.len;
        assert!(
            part.operand
                .is_none_or(|n| usize::from(n) < i.operands().len())
        );
    }
    assert_eq!(text.len(), pos);
    assert_eq!(parts.iter().filter(|p| p.role == Role::Mnemonic).count(), 1);
    (text, parts)
}

fn fast(p: Profile, bytes: &[u8]) -> String {
    listing(p, bytes, Fast, false).0
}

#[test]
fn knc_predicates_preserve_operand_indices_and_reserved_values() {
    let raw = [0x62, 0xf3, 0x49, 0x4b, 0x1f, 0x50, 1, 4];
    let (text, parts) = listing(KNIGHTS_CORNER, &raw, Fast, false);
    assert_eq!(text, "vpcmpneqd k2{k3},zmm6,[rax+10h]{uint8}");
    assert!(parts.iter().all(|p| p.operand != Some(3)));
    assert!(
        parts
            .iter()
            .any(|p| p.role == Role::Decorator && p.operand == Some(2))
    );
    let (plain, parts) = listing(KNIGHTS_CORNER, &raw, Fast, true);
    assert_eq!(plain, "vpcmpd k2{k3},zmm6,[rax+10h]{uint8},4h");
    assert!(
        parts
            .iter()
            .any(|p| p.role == Role::Immediate && p.operand == Some(3))
    );
    let fp = [0x62, 0xf1, 0x48, 8, 0xc2, 0x50, 1, 0];
    assert_eq!(fast(KNIGHTS_CORNER, &fp), "vcmpeqps k2,zmm6,[rax+40h]");
    let reserved = [0x62, 0xf3, 0x49, 0x38, 0x1e, 0xd3, 3];
    assert_eq!(
        fast(KNIGHTS_CORNER, &reserved),
        "vpcmpud k2,zmm6,zmm3{dacb},3h"
    );
    let excess = [0x62, 0xd1, 0xc9, 0xc8, 0xc2, 0xd3, 0xfd];
    let (text, parts) = listing(KNIGHTS_CORNER, &excess, Fast, false);
    assert_eq!(text, "vcmppd k2,zmm6,zmm11,0FDh{sae}");
    assert!(
        parts
            .iter()
            .any(|p| p.role == Role::Decorator && p.operand.is_none())
    );
}

#[test]
fn knc_down_conversion_marks_the_source_and_keeps_eviction_on_memory() {
    // Intel 327364, pp.423 and 598. Df32(zmm1) is the source.
    let bytes = [0x62, 0x62, 0x79, 0x3b, 0xa2, 0x54, 0xa1, 1];
    let (text, parts) = listing(KNIGHTS_CORNER, &bytes, Fast, false);
    assert_eq!(text, "vscatterdps [rcx+zmm4*4+2h]{k3},zmm26{float16}");
    assert!(
        parts
            .iter()
            .any(|p| p.role == Role::Decorator && p.operand == Some(1))
    );
    let raw = [0x62, 0xf2, 0x79, 0xb8, 0x48, 0x50, 1];
    assert_eq!(fast(KNIGHTS_CORNER, &raw), "undoc zmm2,[rax+20h]{eh}");
    // The full listing retains the structural SSS value.
    assert!(
        listing(KNIGHTS_CORNER, &raw, Intel, false)
            .0
            .contains("{float16}")
    );
    let branch = [0x2e, 0xc4, 0xe0, 0x50, 0x74, 0xa5];
    assert!(fast(KNIGHTS_CORNER, &branch).starts_with("cs jkzd k5,"));
}

#[test]
fn explicitly_selected_dialects_and_effective_addresses() {
    let p = DEFAULT.with_extensions_hi(DEFAULT.extensions_hi | FORCE_RESERVED_NOP);
    let bytes = [0x0f, 0x0d, 0x18];
    assert_eq!(fast(p, &bytes), "nop [rax],ebx");
    assert_eq!(listing(p, &bytes, Fast, true).0, "reservednop [rax],ebx");
    let p = Profile {
        mode: 32,
        ..DEFAULT
    };
    let monitor = [0x64, 0x67, 0xf3, 0x0f, 0xae, 0xf5];
    for syntax in [Default, Intel, Gas, Nasm, Masm, Fast] {
        let (text, parts) = listing(p, &monitor, syntax, false);
        assert!(text.starts_with("fs umonitor "), "{text}");
        assert!(
            parts
                .iter()
                .any(|t| t.role == Role::Prefix && t.operand.is_none())
        );
    }
    // A different counter width changes the meaning of LOOP.
    assert!(fast(DEFAULT, &[0x67, 0xe2, 0x5a]).starts_with("addr32 loop "));
    assert_eq!(fast(DEFAULT, &[0x0f, 0, 0xd3]), "lldt ebx");
    assert_eq!(
        listing(DEFAULT, &[0x0f, 0, 0xd3], Intel, false).0,
        "lldt bx"
    );
    let early = p.with_extensions_hi(p.extensions_hi | varcha_x86::CMPXCHG486A);
    assert_eq!(fast(early, &[0x0f, 0xa6, 0xce]), "cmpxchg486 dh,cl");
}

#[test]
fn x87_types_keep_the_environment_size_visible() {
    let p = Profile {
        mode: 16,
        ..DEFAULT
    };
    assert_eq!(fast(p, &[0xd9, 0x20]), "fldenv fpuenv14 ptr [bx+si]");
    assert_eq!(fast(p, &[0x66, 0xd9, 0x20]), "fldenv fpuenv28 ptr [bx+si]");
    assert_eq!(fast(p, &[0xdd, 0x20]), "frstor fpustate94 ptr [bx+si]");
    assert_eq!(
        fast(p, &[0x66, 0xdd, 0x20]),
        "frstor fpustate108 ptr [bx+si]"
    );
    assert_eq!(fast(p, &[0xd9, 0x28]), "fldcw [bx+si]");
}

#[test]
fn compact_spelling_keeps_avx10_single_source_widths() {
    // GNU x86-64-avx10_2-256-bf16, avx10_3-cvt-bf16 and avx10_3-int4-fp4.
    for syntax in [Fast, Masm] {
        for (raw, count) in [
            (&[0x62, 0xd3, 0x7f, 0x18, 0x66, 0x29, 0x7b][..], "{1to8}"),
            (&[0x62, 0xd3, 0x7f, 0x38, 0x66, 0x29, 0x7b], "{1to16}"),
            (&[0x62, 0x42, 0xfe, 0x18, 0x74, 0x31], "{1to8}"),
            (&[0x62, 0x42, 0xfe, 0x38, 0x74, 0x31], "{1to16}"),
            (&[0x62, 0x45, 0x7e, 0x18, 0x77, 0x31], "{1to8}"),
            (&[0x62, 0x45, 0x7e, 0x38, 0x77, 0x31], "{1to16}"),
            (&[0x62, 0x45, 0x7e, 0x58, 0x77, 0x31], "{1to32}"),
        ] {
            let text = listing(DEFAULT, raw, syntax, false).0;
            assert!(text.contains(count), "{text}");
        }
    }
    let full = [0x62, 0x65, 0x7e, 0x28, 0x77, 0x71, 0x7f];
    assert!(fast(DEFAULT, &full).contains("ymmword ptr"));
    let ordinary = [0x62, 0xf1, 0xfd, 0x48, 0x5a, 0x50, 1];
    assert_eq!(fast(DEFAULT, &ordinary), "vcvtpd2ps ymm2,[rax+40h]");
}
