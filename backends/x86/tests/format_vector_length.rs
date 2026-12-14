//! AT&T listings of narrowing conversions with a memory source. The
//! destination register does not name the source length, so the mnemonic
//! carries an `x`, `y` or `z` suffix, as LLVM MC spells the AVX10.2 forms.
//! The first cases are the differential fuzzer's reproducers, where every
//! length printed the same rejected text.
#![cfg(feature = "format")]
use varcha_core::{Profile, State, Syntax};
use varcha_x86::*;

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2)
        .map(|k| u8::from_str_radix(&hex[2 * k..2 * k + 2], 16).unwrap())
        .collect()
}

fn att(mode: u32, raw: &[u8]) -> Option<String> {
    let p = Profile { mode, ..DEFAULT };
    let (i, _) = decode(p, raw, 0x1000, State::default(), true).ok()?;
    let mut s = String::new();
    format(&i, Syntax::Gas, &mut s).unwrap();
    Some(s)
}

#[test]
fn fuzzer_reproducers() {
    for (mode, hex, text) in [
        (16, "62c27e0e741c", "vcvtph2bf8x (%si), %xmm3{%k6}"),
        (
            32,
            "62c27e0e741c358cd0a7b3",
            "vcvtph2bf8x -0x4c582f74(,%esi,1), %xmm3{%k6}",
        ),
        (
            32,
            "363662f57e097429",
            "vcvtph2bf8sx %ss:(%ecx), %xmm5{%k1}",
        ),
        (
            64,
            "626a7e2874bc24ef6f9cf0",
            "vcvtph2bf8y -0xf639011(%r20), %xmm31",
        ),
        (
            64,
            "2e62c57eaf74b4de51bff5e0",
            "vcvtph2bf8sy %cs:-0x1f0a40af(%r14,%rbx,8), %xmm22{%k7}{z}",
        ),
        (64, "62f27e287400", "vcvtph2bf8y (%rax), %xmm0"),
        (64, "62f27e087400", "vcvtph2bf8x (%rax), %xmm0"),
        (64, "62f27e487400", "vcvtph2bf8 (%rax), %ymm0"),
        (64, "62f27e187400", "vcvtph2bf8 (%rax){1to8}, %xmm0"),
    ] {
        assert_eq!(att(mode, &bytes(hex)).as_deref(), Some(text), "{hex}");
    }
}

/// Map, P1 byte, opcode and immediate of each form, and whether a 512-bit
/// source still has an XMM destination.
const FORMS: [(&str, u8, u8, u8, &str, bool); 23] = [
    ("vcvtph2bf8", 0xf2, 0x7e, 0x74, "", false),
    ("vcvtph2bf8s", 0xf5, 0x7e, 0x74, "", false),
    ("vcvtph2hf8", 0xf5, 0x7e, 0x18, "", false),
    ("vcvtph2hf8s", 0xf5, 0x7e, 0x1b, "", false),
    ("vcvtbf162bf8", 0xf2, 0xfe, 0x74, "", false),
    ("vcvtbf162bf8s", 0xf5, 0xfe, 0x74, "", false),
    ("vcvtbf162hf8", 0xf5, 0xfe, 0x18, "", false),
    ("vcvtbf162hf8s", 0xf5, 0xfe, 0x1b, "", false),
    ("vcvtbf162uf8", 0xf5, 0xfe, 0x16, "", false),
    ("vcvtbf162uf8s", 0xf5, 0xfe, 0x17, "", false),
    ("vcvtps2bf8", 0xf5, 0x7e, 0x39, "", true),
    ("vcvtps2bf8s", 0xf5, 0x7e, 0x3b, "", true),
    ("vcvtps2hf8", 0xf5, 0x7e, 0x38, "", true),
    ("vcvtps2hf8s", 0xf5, 0x7e, 0x3a, "", true),
    ("vcvtrops2hf8", 0xf5, 0x7d, 0x38, "", true),
    ("vcvtrops2hf8s", 0xf5, 0x7d, 0x3a, "", true),
    ("vcvtph2bf4s", 0xf5, 0x7e, 0x76, "", true),
    ("vcvtph2sns", 0xf5, 0x7e, 0x77, "", true),
    ("vcvtph2uns", 0xf5, 0x7e, 0x75, "", true),
    ("vcvtbf162bf4s", 0xf5, 0xfe, 0x76, "", true),
    ("vcvtbf162sns", 0xf5, 0xfe, 0x77, "", true),
    ("vcvtbf162uns", 0xf5, 0xfe, 0x75, "", true),
    ("vfpclassbf16", 0xf3, 0x7f, 0x66, "7b", true),
];

#[test]
fn every_length_is_named() {
    for (name, map, p1, opcode, imm, quarter) in FORMS {
        for mode in [16, 32, 64] {
            let mut seen = Vec::new();
            for (ll, suffix) in [(0x08, "x"), (0x28, "y"), (0x48, "z")] {
                // ModRM 07: (%bx), (%edi) or (%rdi).
                let mut raw = vec![0x62, map, p1, ll, opcode, 0x07];
                raw.extend(bytes(imm));
                let text = att(mode, &raw).unwrap_or_else(|| panic!("{name} {mode} {ll:x}"));
                let mnemonic = text.split(' ').next().unwrap_or("");
                let want = if ll == 0x48 && !quarter {
                    name.to_string()
                } else {
                    format!("{name}{suffix}")
                };
                assert_eq!(mnemonic, want, "{mode}: {text}");
                assert!(!seen.contains(&text), "{mode}: {text} is ambiguous");
                seen.push(text);
            }
        }
    }
}

#[test]
fn other_styles_unchanged() {
    // The other styles already spell the memory width.
    let raw = bytes("62f27e287400");
    let (i, _) = decode(DEFAULT, &raw, 0x1000, State::default(), true).unwrap();
    for (syntax, text) in [
        (Syntax::Intel, "vcvtph2bf8 xmm0, ymmword ptr [rax]"),
        (Syntax::Nasm, "vcvtph2bf8 xmm0, yword [rax]"),
        (Syntax::Masm, "vcvtph2bf8 xmm0, ymmword ptr [rax]"),
        (Syntax::Fast, "vcvtph2bf8 xmm0,ymmword ptr [rax]"),
    ] {
        let mut s = String::new();
        format(&i, syntax, &mut s).unwrap();
        assert_eq!(s, text);
    }
}
