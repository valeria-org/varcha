use varcha_core::*;
use varcha_x86::*;

// LLVM 21.1 llvm-mc -triple=x86_64 -show-encoding --output-asm-variant=1.
// Text follows the toolkit's hexadecimal and index*scale conventions.
const VECTORS: &[(&[u8], &str)] = &[
    (
        &[0x62, 0xf4, 0xfc, 0x02, 0x39, 0xd8],
        "ccmpb {dfv=of,sf,zf,cf} rax, rbx",
    ),
    (
        &[0x62, 0xf4, 0x94, 0x04, 0x39, 0xd8],
        "ccmpe {dfv=zf} rax, rbx",
    ),
    (
        &[0x62, 0x6c, 0x84, 0x0b, 0x39, 0xc1],
        "ccmpf {dfv=} r17, r24",
    ),
    (
        &[0x62, 0x6c, 0x84, 0x0a, 0x39, 0xc1],
        "ccmpt {dfv=} r17, r24",
    ),
    (
        &[0x62, 0xec, 0x0d, 0x05, 0x85, 0xf5],
        "ctestne {dfv=cf} r21w, r22w",
    ),
    (
        &[0x62, 0x4c, 0x24, 0x04, 0x85, 0x38],
        "cteste {dfv=sf} dword ptr [r24], r31d",
    ),
    (
        &[0x62, 0xfc, 0xc0, 0x0f, 0x83, 0x7c, 0x6c, 0x0a, 0xff],
        "ccmpg {dfv=of} qword ptr [r20 + r21*2 + 0xa], -1",
    ),
    (
        &[0x62, 0xfc, 0x1c, 0x0e, 0xf6, 0x04, 0x24, 0x7b],
        "ctestle {dfv=zf,cf} byte ptr [r20], 0x7b",
    ),
    (
        &[0x62, 0xfc, 0x44, 0x0d, 0x38, 0xd8],
        "ccmpge {dfv=of} r16b, bl",
    ),
    (
        &[0x62, 0xcc, 0x64, 0x03, 0x3a, 0x0b],
        "ccmpae {dfv=of,sf} r17b, byte ptr [r27]",
    ),
    (
        &[0x62, 0xcc, 0x10, 0x07, 0x3b, 0x5c, 0xa2, 0x20],
        "ccmpa {dfv=zf} r19d, dword ptr [r26 + r20*4 + 0x20]",
    ),
    (
        &[0x62, 0xdc, 0x0c, 0x01, 0x80, 0xff, 0x2d],
        "ccmpno {dfv=cf} r31b, 0x2d",
    ),
    (
        &[0x62, 0xf4, 0x3d, 0x08, 0x81, 0xf8, 0x34, 0x12],
        "ccmps {dfv=sf,zf,cf} ax, 0x1234",
    ),
    (
        &[0x62, 0xfc, 0x84, 0x0a, 0xf7, 0xc7, 0x78, 0x56, 0x34, 0x12],
        "ctestt {dfv=} r23, 0x12345678",
    ),
    (
        &[
            0x62, 0xf4, 0x8c, 0x0b, 0xf7, 0x05, 0x04, 0x00, 0x00, 0x00, 0xdf, 0xff, 0xff, 0xff,
        ],
        "ctestf {dfv=cf} qword ptr [rip + 4], -0x21",
    ),
    (
        &[0x62, 0x64, 0x0c, 0x09, 0x84, 0xce],
        "ctestns {dfv=cf} sil, r25b",
    ),
    (
        &[0x62, 0xfc, 0xa4, 0x00, 0x85, 0x1c, 0x24],
        "ctesto {dfv=sf} qword ptr [r20], rbx",
    ),
    (
        &[0x62, 0x7c, 0x84, 0x06, 0x39, 0xc1],
        "ccmpbe {dfv=} r17, r8",
    ),
    (
        &[0x62, 0xd4, 0x44, 0x0c, 0x84, 0xd5],
        "ctestl {dfv=of} r13b, dl",
    ),
];
fn read(b: &[u8]) -> Instruction<'_> {
    decode_fields(DEFAULT, b, 0x1000, true).unwrap().0
}

#[test]
fn conditional_llvm_fixtures() {
    for &(b, text) in VECTORS {
        let i = read(b);
        assert_eq!(i.mnemonic, text.split_once(' ').unwrap().0);
        assert_eq!(i.bytes, b);
        assert_eq!(i.flow, Flow::Next);
        let (_cc, _dfv) = conditional_compare(&i).unwrap();
        assert_eq!(i.modifiers & (NDD | NF | EVEX | REX2), EVEX);
        assert_eq!(i.effects.writes, 0);
        assert_eq!(i.effects.read, _cc.reads());
        assert_eq!(flags(&i, None).definitely_overwritten, STATUS);
        for n in 0..b.len() {
            assert!(matches!(
                decode_fields(DEFAULT, &b[..n], 0, false),
                Err(Error::NeedMore(_))
            ));
            assert_eq!(
                decode_fields(DEFAULT, &b[..n], 0, true),
                Err(Error::Truncated)
            );
        }
        let (disabled, _) = decode_fields(DEFAULT.with_options(0), b, i.ip, true).unwrap();
        assert!(!disabled.available);
        assert_eq!(disabled.code, i.code);
        #[cfg(feature = "format")]
        {
            let mut out = String::new();
            format(&i, Syntax::Intel, &mut out).unwrap();
            assert_eq!(out, text);
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 15];
            let build = if text.starts_with("ccmp") {
                ccmp
            } else {
                ctest
            };
            let typed = build(DEFAULT, _cc, _dfv, i.operands[0], i.operands[1]).unwrap();
            assert_eq!(typed.code, i.code);
            assert_eq!(typed.effects, i.effects);
            assert_eq!(encode(&disabled, i.ip, &mut []), Err(Error::Profile));
            for j in [
                i,
                typed,
                exact(&i, i.operands()).unwrap(),
                from_code(DEFAULT, i.code, i.modifiers, i.operands()).unwrap(),
            ] {
                assert_eq!(encode(&j, i.ip, &mut []), Err(Error::Capacity(b.len())));
                assert_eq!(encode(&j, i.ip, &mut out), Ok(b.len()));
                assert_eq!(&out[..b.len()], b);
            }
        }
    }
}

#[test]
fn scc_truth_table_and_false_flag_assignment() {
    for cc in SourceCondition::ALL {
        let expected_reads = [
            OF,
            OF,
            CF,
            CF,
            ZF,
            ZF,
            CF | ZF,
            CF | ZF,
            SF,
            SF,
            0,
            0,
            SF | OF,
            SF | OF,
            SF | OF | ZF,
            SF | OF | ZF,
        ];
        assert_eq!(cc.reads(), expected_reads[cc as usize]);
        for rflags in [0, PF, CF, ZF | PF, OF | ZF, SF | OF, STATUS] {
            let expected = match cc {
                SourceCondition::True => true,
                SourceCondition::False => false,
                _ => Condition::ALL[cc as usize].test(rflags),
            };
            assert_eq!(cc.test(rflags), expected);
            assert_ne!(cc.inverse().test(rflags), expected);
        }
        for nibble in 0..16u8 {
            let b = [0x62, 0xf4, 0x84 | (nibble << 3), cc as u8, 0x39, 0xd8];
            let i = read(&b);
            let dfv = (u32::from(nibble & 1) * CF)
                | (u32::from(nibble >> 1 & 1) * ZF)
                | (u32::from(nibble >> 2 & 1) * SF)
                | (u32::from(nibble >> 3 & 1) * OF);
            assert_eq!(conditional_compare(&i), Some((cc, dfv)));
            assert_eq!(i.code >> 23, cc as u32);
            assert_eq!(i.effects.read, cc.reads());
            assert_eq!(
                i.effects.reads,
                if cc == SourceCondition::False { 0 } else { 3 }
            );
            for old in [0, CF, OF | ZF, SF | PF, STATUS] {
                let e = conditional_effects(&i, old).unwrap();
                if cc.test(old) {
                    assert_eq!(e.written, STATUS);
                    assert_eq!(e.set | e.cleared | e.undefined, 0);
                    assert_eq!(e.reads, 3);
                } else {
                    assert_eq!(e.set, dfv | if dfv & CF != 0 { PF } else { 0 });
                    assert_eq!(e.cleared, STATUS & !e.set);
                    assert_eq!(e.written | e.undefined, 0);
                    assert_eq!(e.reads, 0);
                }
            }
            #[cfg(feature = "encode")]
            {
                let built =
                    ccmp(DEFAULT, cc, dfv, Register::RAX.into(), Register::RBX.into()).unwrap();
                let mut out = [0; 6];
                assert_eq!(encode(&built, 0, &mut out), Ok(6));
                assert_eq!(out, b);
            }
        }
    }
    let test = read(VECTORS[4].0);
    assert_eq!(test.effects.cleared, OF);
    assert_eq!(test.effects.undefined, AF);
    let taken = conditional_effects(&test, 0).unwrap();
    assert_eq!(taken.cleared, CF | OF);
    assert_eq!(taken.undefined, AF);
    assert_eq!(taken.written, ZF | SF | PF);
    let fallback = conditional_effects(&test, ZF).unwrap();
    assert_eq!(fallback.set, CF | PF);
    assert_eq!(fallback.cleared, OF | ZF | SF | AF);
    assert_eq!(fallback.undefined, 0);
    let memory = read(VECTORS[14].0);
    assert_eq!(memory.effects.reads, 1);
    let memory_second = read(VECTORS[9].0);
    assert_eq!(conditional_effects(&memory_second, CF).unwrap().reads, 2);
    assert_eq!(conditional_compare(&read(&[0x39, 0xd8])), None);
}

#[test]
fn reserved_fields_and_alternate_test_groups() {
    for b in [
        [0x62, 0xf4, 0x04, 0x10, 0x39, 0xd8], // ND
        [0x62, 0xf4, 0x04, 0x20, 0x39, 0xd8], // L
        [0x62, 0xf4, 0x00, 0x0a, 0x39, 0xd8], // register with U=0
        [0x62, 0xf4, 0x05, 0x0a, 0x38, 0xd8], // 66 on byte
        [0x62, 0xf4, 0x06, 0x0a, 0x85, 0xd8], // F3
    ] {
        assert_eq!(decode_fields(DEFAULT, &b, 0, true), Err(Error::Invalid));
    }
    // Intel rev. 7 §8.3 and XED both list F6/F7 /1 alongside /0.
    for b in [
        &[0x62, 0xf4, 0x04, 0x0a, 0xf6, 0xc8, 3][..],
        &[0x62, 0xf4, 0x05, 0x0a, 0xf7, 0xc8, 3, 0],
    ] {
        let i = read(b);
        assert_eq!(i.mnemonic, "ctestt");
        let mut other = b.to_vec();
        other[5] ^= 8;
        let primary = read(&other);
        assert_eq!(i.operands(), primary.operands());
        assert_ne!(i.code, primary.code);
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 15];
            assert_eq!(encode(&i, 0, &mut out), Ok(b.len()));
            assert_eq!(&out[..b.len()], b);
        }
    }
}

#[cfg(feature = "format")]
#[test]
fn conditional_gas() {
    for (n, text) in [
        (0, "ccmpbq {dfv=of,sf,zf,cf} %rbx, %rax"),
        (3, "ccmptq {dfv=} %r24, %r17"),
        (4, "ctestnew {dfv=cf} %r22w, %r21w"),
        (6, "ccmpgq {dfv=of} $-1, 0xa(%r20,%r21,2)"),
        (11, "ccmpnob {dfv=cf} $0x2d, %r31b"),
    ] {
        let mut out = String::new();
        format(&read(VECTORS[n].0), Syntax::Gas, &mut out).unwrap();
        assert_eq!(out, text);
    }
}

#[cfg(feature = "encode")]
#[test]
fn conditional_relocation_edits_and_canonicalization() {
    let i = read(VECTORS[14].0);
    let mut out = [0u8; 15];
    let (n, f) = encode_fields(&i, i.ip + 2, &mut out).unwrap();
    assert_eq!(f.immediate, Some(Span { offset: 10, len: 4 }));
    assert_eq!(f.displacement, Some(Span { offset: 6, len: 4 }));
    assert_eq!(out[6], 2);
    let shifted = decode_fields(DEFAULT, &out[..n], i.ip + 2, true).unwrap().0;
    let (Operand::Mem(a), Operand::Mem(b)) = (i.operands[0], shifted.operands[0]) else {
        panic!()
    };
    assert_eq!(a.target, Some(0x1012));
    assert_eq!(b.target, a.target);
    let mut edited = read(VECTORS[1].0);
    edited.modifiers = (edited.modifiers & !DFV) | (1 << 32);
    assert_eq!(conditional_compare(&edited), Some((SourceCondition::E, CF)));
    assert_eq!(encode(&edited, 0, &mut out), Ok(6));
    assert_eq!(out[2], 0x8c);
    let sentinel = out;
    edited.modifiers ^= 1 << 28;
    assert_eq!(encode(&edited, 0, &mut out), Err(Error::Operand));
    assert_eq!(sentinel, out);
    assert_eq!(
        ccmp(
            DEFAULT,
            SourceCondition::True,
            AF,
            Register::AL.into(),
            Register::CL.into()
        ),
        Err(Error::Operand)
    );
    assert!(
        ctest(
            DEFAULT,
            SourceCondition::True,
            0,
            Register::AH.into(),
            Register::CL.into()
        )
        .is_err()
    );
    let mut wrong = read(&[0x39, 0xd8]);
    wrong.modifiers = DFV;
    assert_eq!(encode(&wrong, 0, &mut out), Err(Error::Operand));
    for (p1, opcode, normalized, width_bits) in [(0x84, 0x38, 0x04, 8), (0x85, 0x39, 0x84, 64)] {
        let b = [0x62, 0xf4, p1, 0x0a, opcode, 0xd8];
        let i = read(&b);
        assert_eq!(width(&i), width_bits);
        assert_eq!(i.bytes, b);
        assert_eq!(encode(&i, 0, &mut out), Ok(6));
        assert_eq!(out[2], normalized);
        assert_eq!(read(&out[..6]).code, i.code);
    }
}
