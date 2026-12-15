use varcha_core::*;
use varcha_x86::*;

fn read(bytes: &[u8]) -> Instruction<'_> {
    decode(DEFAULT, bytes, 0x1000, State::default(), true)
        .unwrap()
        .0
}
#[cfg(feature = "encode")]
fn bytes(i: &Instruction<'_>, ip: u64) -> Vec<u8> {
    let mut dst = [0; 15];
    let len = encode(i, ip, &mut dst).unwrap();
    dst[..len].to_vec()
}
#[cfg(feature = "format")]
fn render(i: &Instruction<'_>, s: Syntax) -> String {
    let mut out = String::new();
    format(i, s, &mut out).unwrap();
    out
}

// Independent inputs assembled with LLVM 21.1 llvm-mc -triple=x86_64 -show-encoding.
const VECTORS: &[(&[u8], &str)] = &[
    (&[0x48, 1, 0xd8], "add rax, rbx"),
    (&[0xd5, 0x58, 1, 0xc8], "add r16, r17"),
    (&[0x62, 0xf4, 0xec, 0x10, 1, 0xd8], "add r18, rax, rbx"),
    (&[0x62, 0xf4, 0xfc, 0x0c, 1, 0xd8], "{nf} add rax, rbx"),
    (&[0x62, 0xf4, 0xec, 0x14, 1, 0xd8], "{nf} add r18, rax, rbx"),
    (
        &[0x62, 0x4c, 0x84, 0x14, 0x29, 0xf1],
        "{nf} sub r31, r25, r30",
    ),
    (
        &[0x62, 0xfc, 0x74, 0x14, 0x83, 0xc3, 1],
        "{nf} add r17d, r19d, 1",
    ),
    (
        &[0x62, 0x6c, 0x80, 0x14, 3, 0x44, 0x6c, 10],
        "{nf} add r31, r24, qword ptr [r20 + r21*2 + 0xa]",
    ),
    (
        &[0x62, 0x0c, 0x80, 0x14, 3, 0x44, 0x6c, 10],
        "{nf} add r31, r24, qword ptr [r28 + r29*2 + 0xa]",
    ),
    (
        &[0x62, 0x7c, 0x7d, 0x14, 1, 0xcc],
        "{nf} add r16w, r20w, r9w",
    ),
    (
        &[0x62, 0xec, 0x6c, 0x14, 0, 0xe3],
        "{nf} add r18b, r19b, r20b",
    ),
    (&[0x62, 0xf4, 0xfc, 0x18, 0x11, 0xcb], "adc rax, rbx, rcx"),
    (
        &[0xd5, 0x7c, 3, 0x64, 0x6c, 10],
        "add r28, qword ptr [r20 + r21*2 + 0xa]",
    ),
    (
        &[0xd5, 0x7f, 0x8b, 0xa4, 0x48, 0, 1, 0, 0],
        "mov r28, qword ptr [r24 + r25*2 + 0x100]",
    ),
    (&[0xd5, 0xd4, 0xb6, 0xf5], "movzx r30d, r21b"),
    (&[0xd5, 0x14, 0x88, 0xc8], "mov r16b, r9b"),
    (
        &[0x48, 0x8d, 5, 0x34, 0x12, 0, 0],
        "lea rax, [rip + 0x1234]",
    ),
    (
        &[0x4b, 0x8b, 0x44, 0xe5, 0xe0],
        "mov rax, qword ptr [r13 + r12*8 - 0x20]",
    ),
    (&[0x4c, 0x63, 0xcc], "movsxd r9, esp"),
    (&[0x4d, 0x6b, 0xff, 4], "imul r15, r15, 4"),
    (&[0xc6, 5, 4, 0, 0, 0, 0xff], "mov byte ptr [rip + 4], 0xff"),
    (&[0xf0, 0x83, 0, 1], "lock add dword ptr [rax], 1"),
    (
        &[0x64, 0x48, 0x89, 0x0c, 0x25, 0x30, 0, 0, 0],
        "mov qword ptr fs:[0x30], rcx",
    ),
];

#[test]
fn vectors_and_truncations() {
    let state = State { a: 17, b: 61 };
    for &(b, text) in VECTORS {
        let (i, after) = decode(DEFAULT, b, 0x1000, state, true).unwrap();
        assert_eq!(i.advance as usize, b.len(), "{text}");
        assert_eq!(after, state);
        for n in 0..b.len() {
            assert!(
                matches!(
                    decode(DEFAULT, &b[..n], i.ip, state, false),
                    Err(Error::NeedMore(_))
                ),
                "{text}, {n}"
            );
            assert_eq!(
                decode(DEFAULT, &b[..n], i.ip, state, true),
                Err(Error::Truncated),
                "{text}, {n}"
            );
        }
        #[cfg(feature = "format")]
        assert_eq!(render(&i, Syntax::Intel), text);
        #[cfg(feature = "encode")]
        assert_eq!(bytes(&i, i.ip), b, "{text}");
    }
}
#[test]
fn apx_roles_mode_and_availability() {
    let forms: Vec<_> = VECTORS[..5].iter().map(|(b, _)| read(b)).collect();
    for (n, i) in forms.iter().enumerate() {
        assert!(!forms[..n].iter().any(|a| a.code == i.code));
        assert_eq!(i.effects.written, if n >= 3 { 0 } else { STATUS });
        assert_eq!(i.effects.reads, if matches!(n, 2 | 4) { 6 } else { 3 });
        assert_eq!(i.effects.writes, 1);
        assert!(i.available);
    }
    let b = VECTORS[1].0;
    let (legacy, _) = decode_fields(Profile::new(Target::X86, 32), b, 0, true).unwrap();
    assert_eq!(legacy.bytes, &b[..2]);
    assert_eq!(legacy.mnemonic, "aad");
    let (disabled, _) = decode_fields(Profile::new(Target::X86, 64), b, 0, true).unwrap();
    assert!(!disabled.available);
    assert_eq!(disabled.bytes, b);
    assert_eq!(read(VECTORS[11].0).effects.read, CF);
}
#[test]
fn flags_specialize_operands_and_count() {
    let same = read(&[0x31, 0xc0]);
    let other = read(&[0x31, 0xd8]);
    assert_eq!(same.code, other.code);
    assert_eq!(
        (
            same.effects.cleared,
            same.effects.set,
            same.effects.undefined
        ),
        (CF | OF | SF, ZF | PF, AF)
    );
    assert_eq!(other.effects.written, ZF | SF | PF);
    assert_eq!(read(&[0xc1, 0xe5, 32]).effects.undefined, 0);
    assert_eq!(read(&[0xd1, 0xe5]).effects.undefined, AF);
    let cl = read(&[0xd3, 0xe5]);
    assert_eq!(flags(&cl, None).may_preserve, STATUS);
    assert_eq!(flags(&cl, Some(32)).definitely_overwritten, 0);
    assert_eq!(flags(&cl, Some(1)).effects.undefined, AF);
    assert_eq!(flags(&cl, Some(2)).effects.undefined, AF | OF);
    assert_eq!(read(&[0x7e, 0]).effects.read, SF | OF | ZF);
}
#[test]
fn legality_and_bounds() {
    for b in [
        &[0x48, 0xd5, 0x58, 1, 0xc8][..],
        &[0x66, 0x62, 0xf4, 0xec, 0x14, 1, 0xd8],
        &[0x62, 0xf4, 0xec, 0x04, 1, 0xd8],
        &[0x62, 0xf4, 0xfc, 0x0c, 0x11, 0xc0],
        &[0x8d, 0xc1],
        &[0x66; 15],
    ] {
        assert_eq!(
            decode_fields(DEFAULT, b, 0, true),
            Err(Error::Invalid),
            "{b:x?}"
        );
    }
    let mut b = [0x66; 15];
    b[14] = 0x90;
    assert_eq!(read(&b).advance, 15);
    // At 14 bytes a mandatory imm16 cannot fit, even on a non-final input.
    b[13] = 0xb8;
    for last in [true, false] {
        assert_eq!(
            decode_fields(DEFAULT, &b[..14], 0, last),
            Err(Error::Invalid)
        );
    }
    assert_eq!(read(&[0x88, 0xe0]).operands[1], Register::AH.operand());
    assert_eq!(
        read(&[0x40, 0x88, 0xe0]).operands[1],
        Register::gpr(4, 8).unwrap().operand()
    );
    assert_eq!(
        decode_fields(Profile::new(Target::X86, 8), &b, 0, true),
        Err(Error::Profile)
    );
}
#[cfg(feature = "encode")]
#[test]
fn build_edit_and_fail_atomically() {
    let g = |n| Register::gpr(n, 64).unwrap();
    let mut i = alu(
        DEFAULT,
        Alu::Add,
        Some(g(18)),
        Register::RAX.into(),
        Register::RBX.into(),
        true,
    )
    .unwrap();
    assert!(i.bytes.is_empty());
    assert_eq!(bytes(&i, 0), VECTORS[4].0);
    assert_eq!(bytes(&add(DEFAULT, g(16), g(17)).unwrap(), 0), VECTORS[1].0);
    assert!(add(DEFAULT, Register::AH, Register::gpr(8, 8).unwrap()).is_err());
    i.operands[2] = g(2).into();
    assert_eq!(bytes(&i, 0)[5], 0xd0);
    let mut out = [0xaa; 5];
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Capacity(6)));
    i.modifiers = u64::MAX;
    assert!(encode(&i, 0, &mut out).is_err());
    assert_eq!(out, [0xaa; 5]);
}
#[cfg(feature = "encode")]
#[test]
fn branch_promotion_and_wrap() {
    let mut i = jcc(DEFAULT, Condition::Ne, 0x1081).unwrap();
    assert_eq!(bytes(&i, 0x1000), [0x75, 0x7f]);
    assert_eq!(encode(&i, 0xfff, &mut []), Err(Error::Range));
    assert!(promote(&mut i));
    assert!(!promote(&mut i));
    assert_eq!(bytes(&i, 0xfff), [15, 0x85, 0x7c, 0, 0, 0]);
    let p = Profile::new(Target::X86, 16);
    let mut short = jump(p, 1).unwrap();
    assert_eq!(bytes(&short, 0xfffe), [0xeb, 1]);
    assert!(promote(&mut short));
    assert_eq!(bytes(&short, 0xfffe), [0xe9, 0, 0]);
    assert_eq!(
        bytes(&call(DEFAULT, 0).unwrap(), 0x20),
        [0xe8, 0xdb, 0xff, 0xff, 0xff]
    );
}
#[cfg(feature = "encode")]
#[test]
fn relocation_accounts_for_trailing_immediates() {
    let (i, fields) = decode_fields(DEFAULT, &[0xc6, 5, 4, 0, 0, 0, 0xff], 0x1000, true).unwrap();
    assert_eq!(fields.displacement, Some(Span { offset: 2, len: 4 }));
    assert_eq!(fields.immediate, Some(Span { offset: 6, len: 1 }));
    let Operand::Mem(m) = i.operands[0] else {
        panic!()
    };
    assert_eq!(m.target, Some(0x100b));
    assert_eq!(bytes(&i, 0x1005), [0xc6, 5, 255, 255, 255, 255, 0xff]);
    assert_eq!(encode(&i, 1 << 40, &mut []), Err(Error::Range));
}
#[cfg(feature = "encode")]
#[test]
fn memory_forms() {
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode);
        for b in 0..=255u8 {
            let buf = [0x8b, b, 0x6c, 0x40, 0, 0, 0];
            let (i, _) = decode_fields(p, &buf, 0, true).unwrap();
            let out = bytes(&i, 0);
            let (j, _) = decode_fields(p, &out, 0, true).unwrap();
            assert_eq!(i.operands, j.operands, "{mode} {b:x}");
            assert_eq!(i.code, j.code);
        }
    }
}
#[cfg(feature = "format")]
#[test]
fn gas_and_nasm() {
    assert_eq!(
        render(&read(VECTORS[17].0), Syntax::Gas),
        "movq -0x20(%r13,%r12,8), %rax"
    );
    assert_eq!(
        render(&read(&[0x48, 0x8d, 5, 1, 0, 0, 0]), Syntax::Nasm),
        "lea rax, [rel 0x1008]"
    );
}

#[test]
fn explicit_cpu_evidence_never_overrides_defined_flags() {
    let cl = read(&[0xd3, 0xe5]);
    let intel = flags_for(&cl, CpuModel::Intel13900P, None);
    let amd = flags_for(&cl, CpuModel::Ryzen7700X, Some(1));
    let observation = intel.observation.unwrap();
    assert_eq!(observation.guard, Guard::NonzeroCl { mask: 31 });
    assert_eq!(observation.cleared, AF);
    assert_eq!(amd.observation.unwrap().set, AF);
    assert_eq!(amd.architectural.effects.undefined, AF);
    assert!(
        flags_for(&cl, CpuModel::Ryzen7700X, Some(32))
            .observation
            .is_none()
    );
    assert!(
        flags_for(&read(&[0x66, 0xd3, 0x20]), CpuModel::Ryzen7700X, Some(1))
            .observation
            .is_none()
    );
    assert!(
        flags_for(&read(VECTORS[4].0), CpuModel::Intel13900P, None)
            .observation
            .is_none()
    );
    assert!(
        flags_for(&cl, CpuModel::Architectural, Some(1))
            .observation
            .is_none()
    );
}

#[test]
fn feature_dependent_aliases() {
    let p = Profile::new(Target::X86, 64);
    for &(b, on, off) in &[
        (&[0xf3, 15, 0xbc, 0xc2][..], "tzcnt", "bsf"),
        (&[0xf3, 0x4d, 15, 0xbd, 0xe0], "lzcnt", "bsr"),
    ] {
        let enabled = read(b);
        let disabled = decode_fields(p, b, 0, true).unwrap().0;
        assert_eq!(enabled.mnemonic, on);
        assert_eq!(disabled.mnemonic, off);
        assert!(enabled.available && disabled.available);
        assert_eq!(enabled.effects.written, CF | ZF);
        assert_eq!(disabled.effects.written, ZF);
        #[cfg(feature = "encode")]
        assert_eq!(bytes(&enabled, 0), b);
    }
    let b = &[0x66, 0xf3, 0x44, 15, 0xb8, 2];
    let popcnt = read(b);
    assert_eq!(popcnt.mnemonic, "popcnt");
    assert_eq!(popcnt.effects.cleared, STATUS & !ZF);
    assert!(!decode_fields(p, b, 0, true).unwrap().0.available);
    #[cfg(feature = "encode")]
    assert_eq!(bytes(&popcnt, 0), b);
    for (b, name) in [
        (&[0xf3, 15, 0x1e, 0xfa][..], "endbr64"),
        (&[0xf3, 15, 0x1e, 0xfb], "endbr32"),
        (&[0x48, 0x98], "cdqe"),
        (&[0x48, 0x99], "cqo"),
    ] {
        assert_eq!(read(b).mnemonic, name);
        #[cfg(feature = "encode")]
        assert_eq!(bytes(&read(b), 0), b);
    }
}
#[cfg(feature = "encode")]
#[test]
fn every_condition_branch_and_selection() {
    for cc in Condition::ALL {
        let c = cc as u8;
        let mut branch = jcc(DEFAULT, cc, 0xff0).unwrap();
        assert_eq!(bytes(&branch, 0x1000), [0x70 + c, 0xee]);
        assert!(promote(&mut branch));
        assert_eq!(bytes(&branch, 0x1000), [15, 0x80 + c, 0xea, 255, 255, 255]);
        let select = cmov(DEFAULT, cc, Register::RAX, Register::RBX.into()).unwrap();
        let byte = setcc(DEFAULT, cc, Register::AL.into()).unwrap();
        assert_eq!(bytes(&select, 0), [0x48, 15, 0x40 + c, 0xc3]);
        assert_eq!(bytes(&byte, 0), [15, 0x90 + c, 0xc0]);
        for i in [branch, select, byte] {
            let b = bytes(&i, 0x1000);
            let d = read(&b);
            assert_eq!(condition(&d), Some(cc));
            assert_eq!(d.effects.read, condition_reads(c));
        }
        for f in 0..4096 {
            assert_ne!(cc.test(f), cc.inverse().test(f));
            assert_eq!(cc.test(f), cc.test(f & condition_reads(c)));
        }
    }
    assert!(Condition::Le.test(ZF));
    assert!(Condition::G.test(SF | OF));
    assert!(!Condition::A.test(CF));
    assert_eq!(bytes(&push(DEFAULT, Register::RBP).unwrap(), 0), [0x55]);
    assert_eq!(bytes(&pop(DEFAULT, Register::RBP).unwrap(), 0), [0x5d]);
}

#[test]
fn simd_llvm_vectors() {
    let cases: &[(&[u8], &str)] = &[
        (&[0x66, 15, 0xef, 0xc0], "pxor xmm0, xmm0"),
        (&[15, 0x58, 0xc1], "addps xmm0, xmm1"),
        (
            &[0x66, 0x45, 15, 0x58, 0x47, 8],
            "addpd xmm8, xmmword ptr [r15 + 8]",
        ),
        (&[0xf3, 15, 0x6f, 1], "movdqu xmm0, xmmword ptr [rcx]"),
        (
            &[0xc4, 0x41, 0x7d, 0x7f, 0x4d, 0],
            "vmovdqa ymmword ptr [r13], ymm9",
        ),
        (&[0xc5, 0x9c, 0x58, 0xd7], "vaddps ymm2, ymm12, ymm7"),
        (&[0xc4, 0x41, 0x3d, 0xef, 0xc0], "vpxor ymm8, ymm8, ymm8"),
        (&[0xc5, 0xf1, 0xfe, 0xc2], "vpaddd xmm0, xmm1, xmm2"),
        (
            &[0xc5, 0xfc, 0x10, 0x14, 0xc8],
            "vmovups ymm2, ymmword ptr [rax + rcx*8]",
        ),
        (&[0xc5, 0xf8, 0x77], "vzeroupper"),
        (&[0xc5, 0xfc, 0x77], "vzeroall"),
        (
            &[0xc5, 0x69, 0x58, 0x15, 4, 0, 0, 0],
            "vaddpd xmm10, xmm2, xmmword ptr [rip + 4]",
        ),
        (&[0xc4, 0x41, 0x7c, 0x51, 0xee], "vsqrtps ymm13, ymm14"),
        (&[0xc4, 0xc1, 5, 0x5c, 0xda], "vsubpd ymm3, ymm15, ymm10"),
        (
            &[0xc4, 1, 0x7c, 0x11, 0x5c, 0x65, 0],
            "vmovups ymmword ptr [r13 + r12*2], ymm11",
        ),
        (&[0xc5, 0xbd, 0x60, 0xdd], "vpunpcklbw ymm3, ymm8, ymm5"),
        (&[0xc5, 0xed, 0xd5, 0xcb], "vpmullw ymm1, ymm2, ymm3"),
        (&[0x0f, 0x5b, 0xc3], "cvtdq2ps xmm0, xmm3"),
        (&[0x66, 0x0f, 0x5b, 0xca], "cvtps2dq xmm1, xmm2"),
        (
            &[0xc5, 0xfe, 0x5b, 0x0a],
            "vcvttps2dq ymm1, ymmword ptr [rdx]",
        ),
        (&[0x0f, 0x5a, 0x01], "cvtps2pd xmm0, qword ptr [rcx]"),
        (&[0xc5, 0xfe, 0xe6, 0xd3], "vcvtdq2pd ymm2, xmm3"),
        (&[0xc5, 0xfd, 0xe6, 0xca], "vcvttpd2dq xmm1, ymm2"),
        (&[0xf3, 0x0f, 0x58, 0x08], "addss xmm1, dword ptr [rax]"),
        (&[0xf2, 0x0f, 0x5c, 0xd8], "subsd xmm3, xmm0"),
        (
            &[0x66, 0x41, 0x0f, 0x2e, 0x02],
            "ucomisd xmm0, qword ptr [r10]",
        ),
        (&[0xc5, 0xf8, 0x2f, 0xca], "vcomiss xmm1, xmm2"),
        (
            &[0xc4, 0x41, 0x23, 0x5e, 0x68, 0x10],
            "vdivsd xmm13, xmm11, qword ptr [r8 + 0x10]",
        ),
        (&[0xc5, 0xea, 0x51, 0xe3], "vsqrtss xmm4, xmm2, xmm3"),
        (&[0xf3, 0x0f, 0x52, 0xca], "rsqrtss xmm1, xmm2"),
        (&[0xc5, 0xfc, 0x53, 0xd4], "vrcpps ymm2, ymm4"),
        (&[0xc5, 0xed, 0x15, 0xcb], "vunpckhpd ymm1, ymm2, ymm3"),
        (&[0xc5, 0x5d, 0xdc, 0xd6], "vpaddusb ymm10, ymm4, ymm6"),
        (&[0xf2, 0x0f, 0x70, 0xcf, 0x4e], "pshuflw xmm1, xmm7, 0x4e"),
        (
            &[0xc5, 0xfd, 0x70, 0x0d, 4, 0, 0, 0, 0x1b],
            "vpshufd ymm1, ymmword ptr [rip + 4], 0x1b",
        ),
        (&[0xc5, 0xed, 0xd1, 0xcb], "vpsrlw ymm1, ymm2, xmm3"),
        (
            &[0xc5, 0xed, 0xf2, 0x0a],
            "vpslld ymm1, ymm2, xmmword ptr [rdx]",
        ),
        (
            &[0xc4, 0x41, 0x3d, 0xf5, 0x09],
            "vpmaddwd ymm9, ymm8, ymmword ptr [r9]",
        ),
    ];
    for &(b, text) in cases {
        let i = read(b);
        assert_eq!(i.advance as usize, b.len(), "{text}");
        for n in 0..b.len() {
            assert_eq!(
                decode_fields(DEFAULT, &b[..n], 0, true),
                Err(Error::Truncated),
                "{text}"
            );
        }
        #[cfg(feature = "format")]
        assert_eq!(render(&i, Syntax::Intel), text);
        #[cfg(feature = "encode")]
        assert_eq!(bytes(&i, 0x1000), b, "{text}");
    }
    let avx_only = DEFAULT.with_options(AVX);
    assert!(
        !decode_fields(avx_only, cases[6].0, 0, true)
            .unwrap()
            .0
            .available
    );
    assert!(
        decode_fields(avx_only, cases[7].0, 0, true)
            .unwrap()
            .0
            .available
    );
    assert_eq!(read(cases[5].0).effects.reads, 6);
    assert_eq!(read(cases[0].0).effects.reads, 0); // PXOR xmm0,xmm0
    assert_eq!(read(cases[6].0).effects.reads, 0); // VPXOR ymm8,ymm8,ymm8
    assert_eq!(
        decode_fields(DEFAULT, &[0xc5, 0x80, 0x77], 0, true),
        Err(Error::Invalid)
    );
    #[cfg(feature = "encode")]
    {
        let x = |n| Register::xmm(n).unwrap();
        let v = packed(DEFAULT, Packed::Paddd, x(0), Some(x(1)), x(2).into()).unwrap();
        assert_eq!(bytes(&v, 0), cases[7].0);
    }
}

#[cfg(feature = "encode")]
#[test]
fn stream_samples_preserve_decoded_forms() {
    // Exercise mixed prefixes, address widths, opcode maps and length boundaries.
    // These are consistency checks only. The LLVM vectors check independent encodings.
    let mut random = 0xf315_a9c2_857d_701du64;
    let mut accepted = 0;
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode)
            .with_options(ALL_FEATURES)
            // Historical map selectors can be incompatible with each
            // other and with the execution mode.
            .with_extensions_1(SYSTEM_EXTENSIONS | MOV_TR | MPX | OLD_FPU)
            .with_extensions(ALL_EXTENSIONS);
        for k in 0..10000 {
            let mut input = [0; 15];
            for v in &mut input {
                random ^= random << 13;
                random ^= random >> 7;
                random ^= random << 17;
                *v = random as u8;
            }
            if k % 2 == 1 {
                input[0] =
                    [0x66, 0x67, 0x0f, 0x40, 0x48, 0xd5, 0xc5, 0xc4, 0x62, 0xf3][(k / 2) % 10]
            }
            let ip = if mode == 16 { 0x7fff } else { 0x7fff_fff0 };
            let Ok((i, _)) = decode_fields(p, &input, ip, true) else {
                continue;
            };
            accepted += 1;
            let mut out = [0; 15];
            let encoded = encode(&i, ip, &mut out);
            if !i.available {
                let d = diagnostics(&i, None).unwrap();
                assert!(
                    d.lock == LockUse::Forbidden
                        || d.invalid_operand
                        || d.invalid_mode
                        || historical_op(&i)
                            .is_some_and(|k| p.extensions_1 & k.extensions_1() == 0)
                        || i.mnemonic == "movbe"
                            && i.modifiers & HINT_F3 != 0
                            && d.fault == Some(Exception::InvalidOpcode)
                        || padlock_info(&i).is_some_and(|info| {
                            info.op != PadLockOp::Xstore
                                && info.repeat != Repeat::Rep
                                && info.access.is_none()
                                && d.fault == Some(Exception::InvalidOpcode)
                        })
                        || matches!(i.mnemonic, "xend" | "xtest")
                            && i.modifiers & (HINT_66 | HINT_F2 | HINT_F3) != 0
                            && d.fault == Some(Exception::InvalidOpcode),
                    "{i:x?}"
                );
                assert_eq!(encoded, Err(Error::Profile));
                assert_eq!(out, [0; 15]);
                continue;
            }
            if encoded == Err(Error::Range) {
                // Removing ignored prefixes can move a forward rel8 target out
                // of reach. In that case the checked encoder must not truncate.
                let Operand::Target(t) = i.operands[0] else {
                    panic!("{i:x?}")
                };
                assert_eq!(width(&i), 8);
                assert!(i.opcode_offset > 0 && t.wrapping_sub(ip + 2) > 127);
                assert_eq!(out, [0; 15]);
                continue;
            }
            let n = encoded.unwrap_or_else(|e| panic!("{e:?} {i:x?}"));
            let (j, _) = decode_fields(p, &out[..n], ip, true)
                .unwrap_or_else(|e| panic!("{e:?} {i:x?} {out:x?}"));
            assert_eq!(i.code, j.code, "{i:x?} {j:x?}");
            assert_eq!(i.mnemonic, j.mnemonic);
            assert_eq!(i.effects, j.effects);
            let mut expected = i.operands;
            for x in &mut expected {
                if let Operand::Mem(m) = x
                    && m.target.is_some()
                {
                    m.displacement += i.advance as i64 - j.advance as i64;
                }
            }
            assert_eq!(expected, j.operands, "{i:x?} {j:x?}");
        }
    }
    assert!(accepted > 6000)
}

#[cfg(feature = "encode")]
#[test]
fn edit_then_refresh_fields() {
    let i = read(&[0x48, 0xa1, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0xff]);
    let Operand::Mem(m) = i.operands[1] else {
        panic!()
    };
    assert_eq!(m.displacement as u64, 0xff22_3344_5566_7788);
    assert_eq!(bytes(&i, 0), i.bytes);
    let mut dst = [0; 15];
    let j = read(&[0x48, 0x8b, 0x85, 0, 1, 0, 0]);
    let mut edit = from_code(
        DEFAULT,
        j.code,
        j.modifiers,
        &[
            Register::RAX.into(),
            Operand::Mem(Register::RBP.memory(1, 64)),
        ],
    )
    .unwrap();
    edit.mnemonic = "";
    let (n, f) = encode_fields(&edit, 0, &mut dst).unwrap();
    assert_eq!(f.displacement, Some(Span { offset: 3, len: 1 }));
    assert_eq!(&dst[..n], &[0x48, 0x8b, 0x45, 1]);
    let bad = Profile::new(Target::X86, 64);
    assert_eq!(
        add(bad, Register::gpr(16, 64).unwrap(), Register::RAX),
        Err(Error::Profile)
    );
}

#[test]
fn legacy_short_branches_respect_operand_size_and_count_register() {
    for (mode, ip, target) in [(16, 0xfff0, 0x1004d), (32, 0x7fff_fff0, 0x4d)] {
        let p = Profile::new(Target::X86, mode);
        for op in [0x74, 0xeb, 0xe0, 0xe1, 0xe2, 0xe3] {
            let code = [0x66, op, 0x5a];
            let (i, _) = decode_fields(p, &code, ip, true).unwrap();
            assert_eq!(i.operands(), &[Operand::Target(target)]);
            #[cfg(feature = "encode")]
            assert_eq!(bytes(&i, ip), code);
        }
        let (cx, _) = decode_fields(p, &[0x66, 0x67, 0xe3, 0x59], ip, true).unwrap();
        assert_eq!(cx.mnemonic, if mode == 16 { "jecxz" } else { "jcxz" });
        assert_eq!(cx.operands(), &[Operand::Target(target)]);
        #[cfg(feature = "encode")]
        {
            let (mut j, _) = decode_fields(p, &[0x66, 0x74, 0x5a], ip, true).unwrap();
            assert!(promote(&mut j));
            let wider = bytes(&j, ip);
            let expected: &[u8] = if mode == 16 {
                &[0x66, 0x0f, 0x84, 0x56, 0, 0, 0]
            } else {
                &[0x66, 0x0f, 0x84, 0x58, 0]
            };
            assert_eq!(wider, expected);
            assert_eq!(
                decode_fields(p, &wider, ip, true).unwrap().0.operands(),
                j.operands()
            );
        }
    }
}

#[test]
fn legacy_opcode_collisions_and_stack_prefix_precedence() {
    let p = Profile::new(Target::X86, 32);
    for (op, name) in [(0xc4, "les"), (0xc5, "lds")] {
        let code = [0x66, op, 0x18];
        assert_eq!(
            decode_fields(p, &code[..2], 0, false),
            Err(Error::NeedMore(1))
        );
        let (i, _) = decode_fields(p, &code, 0, true).unwrap();
        assert_eq!(i.mnemonic, name);
        assert!(matches!(i.operands[1], Operand::Mem(m) if m.width==32));
        #[cfg(feature = "encode")]
        assert_eq!(bytes(&i, 0), code);
    }
    let code = [0x63, 0xf2];
    let (a, _) = decode_fields(p, &code, 0, true).unwrap();
    assert_eq!(a.mnemonic, "arpl");
    assert_eq!(a.effects.written, ZF);
    assert_eq!(read(&code).mnemonic, "movsxd");
    #[cfg(feature = "encode")]
    assert_eq!(bytes(&a, 0), code);
    let push = read(&[0x66, 0x4f, 0x68, 0x5a, 0xa5, 0x12, 0x34, 0x90]);
    assert_eq!(push.bytes.len(), 7);
    #[cfg(feature = "encode")]
    assert_eq!(bytes(&push, 0), [0x68, 0x5a, 0xa5, 0x12, 0x34]);
}

#[test]
fn scalar_and_mixed_width_operands() {
    for b in [
        &[0xc5, 0xf8, 0x2f, 0xca][..],
        &[0x66, 0x41, 0x0f, 0x2e, 0x02],
    ] {
        let e = read(b).effects;
        assert_eq!(
            (e.reads, e.writes, e.cleared, e.written),
            (3, 0, OF | AF | SF, CF | PF | ZF)
        );
    }
    assert_eq!(read(&[0xf3, 0x0f, 0x52, 0xca]).effects.reads, 3);
    assert_eq!(read(&[0xc5, 0xfc, 0x53, 0xd4]).effects.reads, 2);
    let scalar = read(&[0xc5, 0xee, 0x51, 0xe3]);
    assert_eq!(scalar.operands[0], Register::xmm(4).unwrap().operand());
    assert_eq!(scalar.effects.reads, 6);
    assert_eq!(
        decode_fields(DEFAULT, &[0xc5, 0xed, 0x70, 0xcb, 0], 0, true),
        Err(Error::Invalid)
    );
    #[cfg(feature = "encode")]
    {
        let x = |n| Register::xmm(n).unwrap();
        let y = |n| Register::ymm(n).unwrap();
        let v = scalar_fp(DEFAULT, ScalarFp::Sqrtss, x(4), Some(x(2)), x(3).into()).unwrap();
        assert_eq!(v.code, scalar.code);
        assert_eq!(bytes(&scalar, 0), [0xc5, 0xea, 0x51, 0xe3]);
        assert!(
            scalar_fp(
                DEFAULT,
                ScalarFp::Addsd,
                x(1),
                None,
                Operand::Mem(Register::RAX.memory(0, 32))
            )
            .is_err()
        );
        let w = packed(DEFAULT, Packed::Pslld, y(1), Some(y(2)), x(3).into()).unwrap();
        assert_eq!(bytes(&w, 0), [0xc5, 0xed, 0xf2, 0xcb]);
        assert!(packed(DEFAULT, Packed::Pslld, y(1), Some(y(2)), y(3).into()).is_err());
    }
}

#[cfg(feature = "encode")]
#[test]
fn constructors_detach_values_from_short_lived_input() {
    // The local input cannot be promoted to a static slice. Both the original
    // input and the decoded record are gone when the caller uses these values.
    fn rebuild(source: &[u8]) -> [Instruction<'static>; 2] {
        let mut input = [0; 15];
        input[..source.len()].copy_from_slice(source);
        let i = read(&input[..source.len()]);
        let rebuilt = from_code(i.profile, i.code, i.modifiers, i.operands()).unwrap();
        let same = exact(&i, i.operands()).unwrap();
        if i.mnemonic == "mov" {
            let copy = mov(i.profile, i.operands[0], i.operands[1]).unwrap();
            assert_eq!(copy.operands, i.operands);
        }
        let foreign = Operand::Bytes(&input);
        assert_eq!(
            from_code(i.profile, i.code, i.modifiers, &[foreign]),
            Err(Error::Operand)
        );
        input.fill(0xcc);
        [rebuilt, same]
    }
    for source in [
        &[0x48, 0x8b, 0x45, 0xf8][..],         // register and memory
        &[0xb8, 0x78, 0x56, 0x34, 0x12],       // unsigned immediate
        &[0x48, 0x83, 0xc0, 0xff],             // signed immediate
        &[0x74, 0x21],                         // absolute branch target
        &[0x62, 0x21, 0x5c, 0xc7, 0x58, 0xfb], // EVEX registers and modifiers
    ] {
        let original = read(source);
        for fresh in rebuild(source) {
            assert!(fresh.bytes.is_empty());
            assert_eq!(fresh.advance, 0);
            assert_eq!(fresh.operands, original.operands);
            assert_eq!(fresh.effects, original.effects);
            assert_eq!(bytes(&fresh, original.ip), source);
        }
    }
}

#[test]
fn impossible_mov_fields_are_invalid_before_finality() {
    // DecoderTestMisc64.txt at eb021de2c. Each entry describes a run of rows:
    // first line, number of 26h prefixes, remaining header, immediate, longest
    // supplied immediate prefix. Subsequent lines shorten it one byte at a time.
    let imm16 = [0x5a, 0xa5];
    let imm32 = [0x5a, 0xa5, 0x12, 0x34];
    let imm64 = [0x04, 0x15, 0x26, 0x37, 0x5a, 0xa5, 0x12, 0x34];
    let mut cases = 0;
    for (line, prefixes, header, immediate, longest) in [
        (22, 12, &[0x66, 0xb8][..], &imm16[..], 0),
        (29, 11, &[0xb8], &imm32, 2),
        (37, 13, &[0xb8], &imm32, 0),
        (48, 6, &[0x48, 0xb8], &imm64, 6),
        (64, 12, &[0x48, 0xb8], &imm64, 0),
    ] {
        let mut full = vec![0x26; prefixes];
        full.extend(header);
        let field = full.len();
        full.extend(immediate);
        assert!(field < 15 && full.len() > 15);
        for present in (0..=longest).rev() {
            let row = line + longest - present;
            let partial = &full[..field + present];
            assert!(partial.len() < 15);
            for final_input in [false, true] {
                assert_eq!(
                    decode_fields(DEFAULT, partial, 0, final_input),
                    Err(Error::Invalid),
                    "line {row}"
                );
            }
            cases += 1;
        }
        // Every possible completion of the known field is still overlong.
        for n in field..=full.len() {
            assert_eq!(
                decode_fields(DEFAULT, &full[..n], 0, true),
                Err(Error::Invalid)
            );
        }
        // Remove only redundant prefixes. The same field can now end at byte
        // 15. Every incomplete suffix is retryable, including the empty one.
        let legal = &full[full.len() - 15..];
        for n in 15 - immediate.len()..15 {
            assert_eq!(
                decode_fields(DEFAULT, &legal[..n], 0, false),
                Err(Error::NeedMore(15 - n))
            );
            assert_eq!(
                decode_fields(DEFAULT, &legal[..n], 0, true),
                Err(Error::Truncated)
            );
        }
        let (i, f) = decode_fields(DEFAULT, legal, 0, true).unwrap();
        assert_eq!((i.mnemonic, i.bytes.len()), ("mov", 15));
        assert_eq!(
            f.immediate,
            Some(Span {
                offset: 15 - immediate.len() as u8,
                len: immediate.len() as u8
            })
        );
    }
    assert_eq!(cases, 13);
}
