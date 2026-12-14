use varcha_core::{Error, Instruction, Operand, Profile, Target};
use varcha_x86::*;

// LLVM 21.1 llvm-mc -triple=x86_64 -show-encoding --output-asm-variant=1.
// Text uses Varcha's Intel-style spacing, hexadecimal notation and index order.
const CASES: &[(&[u8], &str)] = &[
    (
        &[0x62, 0x21, 0x5c, 0xc7, 0x58, 0xfb],
        "vaddps zmm31{k7}{z}, zmm20, zmm19",
    ),
    (
        &[0x62, 0x81, 0x34, 0x5a, 0x58, 0x4c, 0xa5, 0x7f],
        "vaddps zmm17{k2}, zmm9, dword ptr [r13 + r12*4 + 0x1fc]{1to16}",
    ),
    (
        &[0x62, 0x81, 0x34, 0xca, 0x58, 0x4c, 0xa5, 0x80],
        "vaddps zmm17{k2}{z}, zmm9, zmmword ptr [r13 + r12*4 - 0x2000]",
    ),
    (
        &[0x62, 0xe1, 0xd5, 0x31, 0x58, 0x63, 0xff],
        "vaddpd ymm20{k1}, ymm21, qword ptr [rbx - 8]{1to4}",
    ),
    (
        &[0x62, 0x41, 0x5c, 0x12, 0x59, 0x7c, 0x24, 0x02],
        "vmulps xmm31{k2}, xmm20, dword ptr [r12 + 8]{1to4}",
    ),
    (
        &[0x62, 0x91, 0x8d, 0x75, 0x5c, 0xcc],
        "vsubpd zmm1{k5}, zmm30, zmm28, {rz-sae}",
    ),
    (
        &[0x62, 0xf1, 0x74, 0x1b, 0x5d, 0xdf],
        "vminps zmm3{k3}, zmm1, zmm7, {sae}",
    ),
    (
        &[0x62, 0x81, 0x46, 0xb1, 0x5e, 0xe7],
        "vdivss xmm20{k1}{z}, xmm23, xmm31, {rd-sae}",
    ),
    (
        &[0x62, 0x41, 0xfd, 0xcd, 0x6f, 0x4d, 0x7f],
        "vmovdqa64 zmm25{k5}{z}, zmmword ptr [r13 + 0x1fc0]",
    ),
    (
        &[0x62, 0x41, 0x7e, 0x4c, 0x7f, 0xb6, 0x3f, 0x00, 0x00, 0x00],
        "vmovdqu32 zmmword ptr [r14 + 0x3f]{k4}, zmm30",
    ),
    (
        &[0x62, 0x41, 0x7f, 0x0b, 0x7f, 0x69, 0x80],
        "vmovdqu8 xmmword ptr [r9 - 0x800]{k3}, xmm29",
    ),
    (
        &[0x62, 0xf1, 0xff, 0x29, 0x6f, 0x43, 0x7f],
        "vmovdqu16 ymm0{k1}, ymmword ptr [rbx + 0xfe0]",
    ),
    (
        &[0x62, 0xf1, 0x7c, 0xcb, 0x10, 0x05, 0x04, 0x00, 0x00, 0x00],
        "vmovups zmm0{k3}{z}, zmmword ptr [rip + 4]",
    ),
    (
        &[0x62, 0xe1, 0x75, 0x52, 0xfe, 0x68, 0x7f],
        "vpaddd zmm21{k2}, zmm17, dword ptr [rax + 0x1fc]{1to16}",
    ),
    (
        &[0x62, 0xe1, 0x05, 0x44, 0xf2, 0x55, 0x03],
        "vpslld zmm18{k4}, zmm31, xmmword ptr [rbp + 0x30]",
    ),
    (
        &[0x62, 0xb1, 0x5d, 0x45, 0xe1, 0xcb],
        "vpsraw zmm1{k5}, zmm20, xmm19",
    ),
    (
        &[0x62, 0x41, 0xf5, 0xd6, 0xd4, 0x78, 0x80],
        "vpaddq zmm31{k6}{z}, zmm17, qword ptr [r8 - 0x400]{1to8}",
    ),
    (
        &[0x62, 0xa1, 0xad, 0x44, 0xef, 0xfa],
        "vpxorq zmm23{k4}, zmm26, zmm18",
    ),
    (
        &[0x62, 0xf1, 0x7c, 0x59, 0x5a, 0x40, 0x01],
        "vcvtps2pd zmm0{k1}, dword ptr [rax + 4]{1to8}",
    ),
    (
        &[0x62, 0xc1, 0xfd, 0x4a, 0x5a, 0x4b, 0x01],
        "vcvtpd2ps ymm17{k2}, zmmword ptr [r11 + 0x40]",
    ),
    (
        &[
            0x62, 0xf1, 0x7d, 0xdf, 0x70, 0x05, 0x08, 0x00, 0x00, 0x00, 0x1b,
        ],
        "vpshufd zmm0{k7}{z}, dword ptr [rip + 8]{1to16}, 0x1b",
    ),
    (
        &[0x62, 0xd1, 0x35, 0x53, 0x6b, 0x45, 0x03],
        "vpackssdw zmm0{k3}, zmm25, dword ptr [r13 + 0xc]{1to16}",
    ),
    (
        &[
            0x62, 0x81, 0x34, 0x5a, 0x58, 0x8c, 0xa5, 0xfd, 0x01, 0x00, 0x00,
        ],
        "vaddps zmm17{k2}, zmm9, dword ptr [r13 + r12*4 + 0x1fd]{1to16}",
    ),
    (
        &[0x62, 0x41, 0xfe, 0x4b, 0x7f, 0x39],
        "vmovdqu64 zmmword ptr [r9]{k3}, zmm31",
    ),
    (
        &[0x62, 0xa1, 0x36, 0x8b, 0x10, 0xd7],
        "vmovss xmm18{k3}{z}, xmm9, xmm23",
    ),
    (
        &[0x62, 0xe1, 0x7e, 0x09, 0x10, 0x62, 0x7f],
        "vmovss xmm20{k1}, dword ptr [rdx + 0x1fc]",
    ),
    (
        &[0x62, 0xc1, 0xff, 0x0c, 0x11, 0x5a, 0x80],
        "vmovsd qword ptr [r10 - 0x400]{k4}, xmm19",
    ),
    (
        &[0x62, 0xd1, 0x5d, 0x54, 0x76, 0x52, 0x7f],
        "vpcmpeqd k2{k4}, zmm20, dword ptr [r10 + 0x1fc]{1to16}",
    ),
    (
        &[0x62, 0xb1, 0x0d, 0x20, 0x65, 0xca],
        "vpcmpgtw k1, ymm30, ymm18",
    ),
];

fn sample(n: usize) -> Instruction<'static> {
    decode_fields(DEFAULT, CASES[n].0, 0x1000, true).unwrap().0
}

#[test]
fn llvm_vectors_and_prefixes() {
    for &(b, s) in CASES {
        for n in 0..b.len() {
            assert_eq!(
                decode_fields(DEFAULT, &b[..n], 0, true),
                Err(Error::Truncated),
                "{s} {n}"
            );
            assert!(matches!(
                decode_fields(DEFAULT, &b[..n], 0, false),
                Err(Error::NeedMore(_))
            ));
        }
        let (i, f) = decode_fields(DEFAULT, b, 0x1000, true).unwrap();
        assert_eq!(i.mnemonic, s.split_ascii_whitespace().next().unwrap());
        assert_eq!(f.prefixes.len, 4);
        assert_eq!(f.opcode.offset, 4);
        assert_eq!(f.modrm, Some(5));
        assert_eq!(i.bytes, b);
        assert!(i.available);
        let opts = evex_options(&i).unwrap();
        assert_eq!(opts.modifiers(), Ok(i.modifiers));
        #[cfg(feature = "format")]
        {
            let mut out = String::new();
            format(&i, varcha_core::Syntax::Intel, &mut out).unwrap();
            assert_eq!(out, s);
        }
        #[cfg(feature = "encode")]
        {
            let mut dst = [0; 15];
            assert_eq!(encode(&i, i.ip, &mut []), Err(Error::Capacity(b.len())));
            let (len, again) = encode_fields(&i, i.ip, &mut dst).unwrap();
            assert_eq!(&dst[..len], b, "{s}");
            assert_eq!(f, again);
            let fresh = from_code(DEFAULT, i.code, i.modifiers, i.operands()).unwrap();
            assert_eq!(fresh.operands, i.operands);
            assert_eq!(fresh.effects, i.effects);
        }
    }
}

#[test]
fn flags_masking_and_feature_profiles() {
    assert_eq!(sample(27).effects.reads, 0b110);
    assert_eq!(
        sample(27).operands[0],
        Register::opmask(2).unwrap().operand()
    );
    assert_eq!(sample(25).effects.reads, 3);
    assert_eq!(sample(26).effects.reads, 2);
    let zero = sample(0);
    assert_eq!(zero.effects.reads, 0b110);
    assert_eq!(zero.effects.writes, 1);
    assert_eq!(zero.effects.written, 0);
    assert_eq!(sample(1).effects.reads, 0b111);
    assert_eq!(sample(11).effects.reads, 0b11);
    assert_eq!(sample(23).effects.reads, 0b10);
    assert_eq!(sample(23).effects.writes, 1);
    assert_eq!(
        evex_options(&sample(5)).unwrap().rounding,
        Some(Rounding::TowardZero)
    );
    assert_eq!(
        evex_options(&sample(6)).unwrap().rounding,
        Some(Rounding::Sae)
    );
    for (n, profile, available) in [
        (0, AVX2, false),
        (0, AVX512F, true),
        (3, AVX512F, false),
        (3, AVX512F | AVX512VL, true),
        (7, AVX512F, true),
        (10, AVX512F | AVX512VL, false),
        (10, AVX512F | AVX512VL | AVX512BW, true),
    ] {
        let i = decode_fields(
            DEFAULT.with_options(profile).with_extensions_1(0),
            CASES[n].0,
            0,
            true,
        )
        .unwrap()
        .0;
        assert_eq!(i.available, available);
        #[cfg(feature = "encode")]
        if !available {
            assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile))
        }
    }
    let apx = decode_fields(
        DEFAULT.with_options(AVX512F),
        &[0x62, 0xf4, 0xec, 0x14, 1, 0xd8],
        0,
        true,
    )
    .unwrap()
    .0;
    assert!(!apx.available);
    assert_eq!(evex_options(&apx), None);
    assert_eq!(apx.modifiers, EVEX | NF | NDD);
}

#[test]
fn extensions_register_ids_and_modes() {
    for index in 0..32 {
        for r in [
            Register::xmm(index),
            Register::ymm(index),
            Register::zmm(index),
        ] {
            let reg = r.unwrap();
            assert_eq!(reg.index(), index);
            assert_eq!(Register::from_id(reg.id()), Ok(reg));
        }
    }
    assert_eq!(Register::ymm(0).unwrap().id(), 149);
    assert_eq!(Register::xmm(16).unwrap().id(), 165);
    assert_eq!(Register::zmm(0).unwrap().id(), 197);
    assert!(Register::zmm(32).is_err());
    let code = [0x62, 0xf1, 0x4c, 0x4b, 0x58, 0x50, 0x80];
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode).with_options(AVX512F);
        let (i, f) = decode_fields(p, &code, 0, true).unwrap();
        assert_eq!(f.displacement, Some(Span { offset: 6, len: 1 }));
        let Operand::Mem(m) = i.operands[2] else {
            panic!()
        };
        assert_eq!((m.width, m.displacement), (512, -8192));
        assert_eq!(Register::from_id(m.base).unwrap().bits(), mode as u16);
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 15];
            assert_eq!(encode(&i, 0, &mut out), Ok(7));
            assert_eq!(out[..7], code);
        }
    }
    let (legacy, fields) = decode_fields(
        Profile::new(Target::X86, 32),
        &[0x62, 0, 0, 0, 0, 0],
        0,
        true,
    )
    .unwrap();
    assert_eq!((legacy.mnemonic, legacy.bytes), ("bound", &[0x62, 0][..]));
    assert_eq!(fields.modrm, Some(1));
}

#[test]
fn reserved_combinations() {
    for b in [
        [0x62, 0xf1, 0x4c, 0xc8, 0x58, 0xd3], // zeroing without a mask
        [0x62, 0xf1, 0x4c, 0x68, 0x58, 0xd3], // LL=3 without embedded rounding
        [0x62, 0xf1, 0x4e, 0x18, 0x58, 0x00], // broadcast on a scalar
        [0x62, 0xf1, 0x7d, 0xc9, 0x7f, 0x00], // zeroing destination memory
        [0x62, 0xf1, 0x75, 0x49, 0x6f, 0xc0], // reserved vvvv
        [0x62, 0xf1, 0x7d, 0x41, 0x6f, 0xc0], // reserved V'
        [0x62, 0xf1, 0x7d, 0x59, 0x6f, 0xc0], // rounding on move
        [0x62, 0xf1, 0x7d, 0x59, 0x6f, 0x00], // broadcast on move
    ] {
        assert_eq!(
            decode_fields(
                DEFAULT.with_options(DEFAULT.options | varcha_x86::STRICT_ENCODING),
                &b,
                0,
                true
            ),
            Err(Error::Invalid),
            "{b:x?}"
        )
    }
}

#[cfg(feature = "encode")]
#[test]
fn builders_compression_boundaries_and_edits() {
    let z = |n| Register::zmm(n).unwrap();
    let x = |n| Register::xmm(n).unwrap();
    let mut address = Register::gpr(13, 64).unwrap().memory(508, 32);
    address.index = Register::gpr(12, 64).unwrap().id();
    address.scale = 4;
    let mut opts = EvexOptions {
        mask: 2,
        broadcast: true,
        ..Default::default()
    };
    let mut i = evex_packed(
        DEFAULT,
        Packed::Addps,
        z(17),
        z(9),
        Operand::Mem(address),
        opts,
    )
    .unwrap();
    let mut out = [0xa5; 15];
    for (d, case, n) in [(508, 1, 1), (509, 22, 4)] {
        address.displacement = d;
        i.operands[2] = Operand::Mem(address);
        let (len, f) = encode_fields(&i, 0, &mut out).unwrap();
        assert_eq!(f.displacement, Some(Span { offset: 7, len: n }));
        assert_eq!(&out[..len], CASES[case].0);
    }
    i.modifiers &= !BROADCAST;
    let original = out;
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
    assert_eq!(out, original);
    address.width = 512;
    for (d, n) in [
        (-8256, 4),
        (-8192, 1),
        (-64, 1),
        (0, 1),
        (1, 4),
        (64, 1),
        (8128, 1),
        (8192, 4),
    ] {
        address.displacement = d;
        i.operands[2] = Operand::Mem(address);
        let (len, f) = encode_fields(&i, 0, &mut out).unwrap();
        assert_eq!(f.displacement.unwrap().len, n);
        assert_eq!(
            decode_fields(DEFAULT, &out[..len], 0, true)
                .unwrap()
                .0
                .operands,
            i.operands
        )
    }
    opts = EvexOptions {
        mask: 1,
        zeroing: true,
        rounding: Some(Rounding::Down),
        ..Default::default()
    };
    let scalar =
        evex_scalar_fp(DEFAULT, ScalarFp::Divss, x(20), x(23), x(31).into(), opts).unwrap();
    assert_eq!(scalar.code, sample(7).code);
    let len = encode(&scalar, 0, &mut out).unwrap();
    assert_eq!(&out[..len], CASES[7].0);
    opts = EvexOptions {
        mask: 3,
        ..Default::default()
    };
    let destination = Operand::Mem(Register::gpr(9, 64).unwrap().memory(0, 512));
    let store = evex_move(DEFAULT, EvexMove::Movdqu64, destination, z(31).into(), opts).unwrap();
    let len = encode(&store, 0, &mut out).unwrap();
    assert_eq!(&out[..len], CASES[23].0);
    opts.zeroing = true;
    assert!(evex_move(DEFAULT, EvexMove::Movdqu64, destination, z(31).into(), opts).is_err());
    opts.mask = 8;
    assert!(opts.modifiers().is_err());
    let pc = sample(20);
    let (len, f) = encode_fields(&pc, 0x1004, &mut out).unwrap();
    assert_eq!(f.immediate, Some(Span { offset: 10, len: 1 }));
    assert_eq!(out[6..10], [4, 0, 0, 0]);
    assert_eq!(len, 11);
}

#[test]
fn scalar_moves_keep_memory_and_register_forms_distinct() {
    // Additional LLVM 21.1 vectors for the legacy and VEX forms of the same operations.
    let cases: &[(&[u8], &str, u8)] = &[
        (&[0xc5, 0xfb, 0x10, 0x1b], "vmovsd", 2),
        (&[0xc5, 0xda, 0x10, 0xda], "vmovss", 6),
        (&[0xf3, 0x0f, 0x10, 0xda], "movss", 3),
    ];
    for &(b, s, reads) in cases {
        let i = decode_fields(DEFAULT, b, 0, true).unwrap().0;
        assert_eq!(i.mnemonic, s);
        assert_eq!(i.effects.reads, reads);
        assert_eq!(evex_options(&i), None);
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 15];
            let n = encode(&i, 0, &mut out).unwrap();
            assert_eq!(&out[..n], b);
        }
    }
    assert_ne!(sample(24).code, sample(25).code);
    assert_eq!(
        decode_fields(
            DEFAULT,
            &[0x62, 0x51, 0x5d, 0x54, 0x76, 0x52, 0x7f],
            0,
            true
        ),
        Err(Error::Invalid)
    );
    let b = [0x62, 0xd1, 0x5d, 0xd4, 0x76, 0x52, 0x7f];
    let i = decode_fields(DEFAULT, &b, 0, true).unwrap().0;
    assert!(!i.available);
    assert_ne!(i.modifiers & varcha_x86::INVALID_ENCODING, 0);
    assert!(evex_options(&i).unwrap().zeroing);
    assert_eq!(
        decode_fields(
            DEFAULT.with_options(DEFAULT.options | varcha_x86::STRICT_ENCODING),
            &b,
            0,
            true
        ),
        Err(Error::Invalid)
    );
}
#[cfg(feature = "format")]
#[test]
fn gas_decorators_follow_their_operands() {
    for (n, s) in [
        (0, "vaddps %zmm19, %zmm20, %zmm31{%k7}{z}"),
        (3, "vaddpd -8(%rbx){1to4}, %ymm21, %ymm20{%k1}"),
        (5, "vsubpd {rz-sae}, %zmm28, %zmm30, %zmm1{%k5}"),
        (27, "vpcmpeqd 0x1fc(%r10){1to16}, %zmm20, %k2{%k4}"),
    ] {
        let mut out = String::new();
        format(&sample(n), varcha_core::Syntax::Gas, &mut out).unwrap();
        assert_eq!(out, s);
    }
}
#[cfg(feature = "encode")]
#[test]
fn checked_opmask_register_classes_and_memory_forms() {
    let r10 = Register::gpr(10, 64).unwrap();
    let dst = Register::opmask(2).unwrap();
    let src = Register::zmm(20).unwrap();
    let mem = Operand::Mem(r10.memory(508, 32));
    let opts = EvexOptions {
        mask: 4,
        broadcast: true,
        ..Default::default()
    };
    let c = evex_compare(DEFAULT, EvexCompare::Pcmpeqd, dst, src, mem, opts).unwrap();
    let mut out = [0; 15];
    let n = encode(&c, 0, &mut out).unwrap();
    assert_eq!(&out[..n], CASES[27].0);
    assert!(evex_compare(DEFAULT, EvexCompare::Pcmpeqd, Register::RAX, src, mem, opts).is_err());
    assert!(
        evex_compare(
            DEFAULT,
            EvexCompare::Pcmpeqd,
            dst,
            src,
            Operand::Mem(dst.memory(0, 32)),
            opts
        )
        .is_err()
    );
    assert!(mov(DEFAULT, Register::RAX.into(), dst.into()).is_err());
    let xmm = Register::xmm(20).unwrap();
    let opts = EvexOptions {
        mask: 1,
        ..Default::default()
    };
    let load = evex_move(
        DEFAULT,
        EvexMove::Movss,
        xmm.into(),
        Operand::Mem(Register::RDX.memory(508, 32)),
        opts,
    )
    .unwrap();
    let n = encode(&load, 0, &mut out).unwrap();
    assert_eq!(&out[..n], CASES[25].0);
    assert!(evex_move(DEFAULT, EvexMove::Movss, xmm.into(), xmm.into(), opts).is_err());
    assert!(evex_scalar_fp(DEFAULT, ScalarFp::Movss, xmm, xmm, mem, opts).is_err());
    let mut bad = sample(1);
    for mods in [
        u64::MAX,
        EVEX | NF,
        EVEX | NDD,
        EVEX | REX2,
        EVEX | ROUNDING,
        EVEX | BROADCAST | ZEROING,
        EVEX | BROADCAST | LOCK,
    ] {
        bad.modifiers = mods;
        let before = out;
        assert!(encode(&bad, 0, &mut out).is_err());
        assert_eq!(out, before);
    }
}
