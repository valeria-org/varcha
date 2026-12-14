//! Rebuild decoded scalar instructions by name with `Mnemonic::of` and
//! `Modifiers::of`. The bytes come from LLVM MC 21.1.0 (AT&T and Intel
//! input, `-triple` i386 code16, i386 and x86_64). They cover the gaps the
//! LLVM inventory found: CCMP and CTEST default flags, far transfers,
//! 16-bit strings with 67h, PUSH imm32 with 66h and promoted EVEX forms.
#![cfg(feature = "asm")]
use varcha_core::{Profile, State};
use varcha_x86::*;

const CASES: [(u32, &str, &[u8]); 25] = [
    (
        16,
        "lcallw $0x1234, $0x5678",
        &[0x9a, 0x78, 0x56, 0x34, 0x12],
    ),
    (
        16,
        "ljmpw $0x1234, $0x5678",
        &[0xea, 0x78, 0x56, 0x34, 0x12],
    ),
    (16, "lcallw *(%bx)", &[0xff, 0x1f]),
    (16, "ljmpl *(%bx,%si)", &[0x66, 0xff, 0x28]),
    (
        16,
        "pushl $0x12345678",
        &[0x66, 0x68, 0x78, 0x56, 0x34, 0x12],
    ),
    (16, "movsb (%esi), %es:(%edi)", &[0x67, 0xa4]),
    (16, "lodsl (%esi), %eax", &[0x67, 0x66, 0xad]),
    (16, "stosw %ax, %es:(%edi)", &[0x67, 0xab]),
    (
        32,
        "lcalll $0x1234, $0x12345678",
        &[0x9a, 0x78, 0x56, 0x34, 0x12, 0x34, 0x12],
    ),
    (
        32,
        "ljmpw $0x1234, $0x5678",
        &[0x66, 0xea, 0x78, 0x56, 0x34, 0x12],
    ),
    (32, "lcallw *(%eax)", &[0x66, 0xff, 0x18]),
    (32, "lcalll *(%eax)", &[0xff, 0x18]),
    (64, "lcallq *(%rax)", &[0x48, 0xff, 0x18]),
    (64, "ljmpl *(%rbx)", &[0xff, 0x2b]),
    (64, "lcallw *(%rcx)", &[0x66, 0xff, 0x19]),
    (
        64,
        "ccmpe {dfv=cf} eax, ebx",
        &[0x62, 0xf4, 0x0c, 0x04, 0x39, 0xd8],
    ),
    (
        64,
        "ctestne {dfv=zf,sf} rax, 5",
        &[0x62, 0xf4, 0xb4, 0x05, 0xf7, 0xc0, 0x05, 0x00, 0x00, 0x00],
    ),
    (
        64,
        "ccmpl {dfv=of} qword ptr [rcx], 7",
        &[0x62, 0xf4, 0xc4, 0x0c, 0x83, 0x39, 0x07],
    ),
    (
        64,
        "{evex} add eax, ebx",
        &[0x62, 0xf4, 0x7c, 0x08, 0x01, 0xd8],
    ),
    (
        64,
        "{evex} imul eax, ebx, 3",
        &[0x62, 0xf4, 0x7c, 0x08, 0x6b, 0xc3, 0x03],
    ),
    (64, "{evex} sete al", &[0x62, 0xf4, 0x7f, 0x08, 0x44, 0xc0]),
    (
        64,
        "{evex} rorx ecx, edx, 3",
        &[0x62, 0xf3, 0x7f, 0x08, 0xf0, 0xca, 0x03],
    ),
    (
        64,
        "{evex} shrd rax, rbx, cl",
        &[0x62, 0xf4, 0xfc, 0x08, 0xad, 0xd8],
    ),
    (
        64,
        "{nf} add eax, ebx",
        &[0x62, 0xf4, 0x7c, 0x0c, 0x01, 0xd8],
    ),
    (
        64,
        "{evex} adcx eax, ebx",
        &[0x62, 0xf4, 0x7d, 0x08, 0x66, 0xc3],
    ),
];

#[test]
fn llvm_encodings_rebuild_by_name() {
    for (mode, text, bytes) in CASES {
        let p = Profile { mode, ..DEFAULT };
        let (i, _) = decode(p, bytes, 0x100, State::default(), true).unwrap();
        assert_eq!(i.bytes.len(), bytes.len(), "{text}");
        let op = Mnemonic::of(&i).unwrap_or_else(|| panic!("{text}: no selector"));
        let flags = Modifiers::of(&i, op);
        let built = select(p, op, i.operands(), flags).unwrap_or_else(|e| panic!("{text}: {e:?}"));
        assert_eq!(
            (built.code, built.modifiers),
            (i.code, i.modifiers),
            "{text}"
        );
        let mut out = [0; 15];
        let n = encode(&built, 0x100, &mut out).unwrap();
        // The encoder writes 66h before 67h. LLVM puts 67h first.
        let mut a = out[..n].to_vec();
        let mut b = bytes.to_vec();
        if a != b {
            a[..2].sort_unstable();
            b[..2].sort_unstable();
            assert!(
                bytes[..2].iter().all(|x| matches!(x, 0x66 | 0x67)),
                "{text}"
            );
        }
        assert_eq!(a, b, "{text}");
    }
}

#[test]
fn qualified_selectors_follow_the_encoding() {
    let p = Profile {
        mode: 32,
        ..DEFAULT
    };
    for (bytes, op) in [
        (&[0x82, 0xc1, 0x05][..], Mnemonic::Alu82(Alu::Add)),
        (&[0xc1, 0xf0, 0x05], Mnemonic::SalR6),
        (&[0xf7, 0xc9, 0x05, 0, 0, 0], Mnemonic::TestR1),
        (&[0xc1, 0xe0, 0x05], Mnemonic::Shl),
    ] {
        let (i, _) = decode(p, bytes, 0, State::default(), true).unwrap();
        assert_eq!(Mnemonic::of(&i), Some(op), "{bytes:02x?}");
        let built = select(p, op, i.operands(), Modifiers::of(&i, op)).unwrap();
        assert_eq!(built.code, i.code, "{bytes:02x?}");
    }
    // Vector forms use VectorOptions::of instead.
    let (v, _) = decode(
        DEFAULT,
        &[0xc5, 0xf8, 0x58, 0xc1],
        0,
        State::default(),
        true,
    )
    .unwrap();
    assert_eq!(Mnemonic::of(&v), None);
    assert!(VectorOptions::of(&v).is_some());
}
