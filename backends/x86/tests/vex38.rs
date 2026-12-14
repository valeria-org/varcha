//! AVX2 gathers, dot products, conversion and cryptographic forms.
use varcha_core::{Error, Operand};
use varcha_x86::*;

#[test]
fn gather_widths_and_physical_register_conflicts() {
    // vpgatherqd xmm10, dword ptr [r13+ymm11*8+32], xmm12
    let mut raw = [0xc4, 0x02, 0x1d, 0x91, 0x54, 0xdd, 0x20];
    let (i, f) = decode_fields(DEFAULT, &raw, 0, true).unwrap();
    assert_eq!(i.mnemonic, "vpgatherqd");
    assert_eq!(f.displacement.unwrap().offset, 6);
    assert_eq!((i.effects.reads, i.effects.writes), (7, 5));
    let Operand::Mem(m) = i.operands[1] else {
        panic!()
    };
    assert_eq!(m.width, 32);
    assert_eq!(m.index, Register::ymm(11).unwrap().id());
    assert_eq!(i.operands[0], Register::xmm(10).unwrap().into());
    assert_eq!(i.operands[2], Register::xmm(12).unwrap().into());
    #[cfg(feature = "encode")]
    {
        let mut bad = i;
        for reg in [
            Register::xmm(11).unwrap(),
            Register::ymm(27).unwrap(),
            Register::ymm(10).unwrap(),
        ] {
            bad.operands[1] = Operand::Mem(varcha_core::Memory {
                index: reg.id(),
                ..m
            });
            assert!(encode(&bad, 0, &mut [0; 15]).is_err());
        }
    }
    for (mask, index) in [(12, 10), (12, 12), (10, 11)] {
        raw[2] = 5 | (15 - mask) << 3;
        raw[5] = 0xc5 | (index & 7) << 3;
        let (j, _) = decode_fields(DEFAULT, &raw, 0, true).unwrap();
        assert_eq!(j.bytes, raw);
        assert!(!j.available);
        let d = diagnostics(&j, None).unwrap();
        assert!(d.invalid_operand);
        assert!(d.fault.is_some());
        let strict = DEFAULT.with_options(ALL_FEATURES | STRICT_ENCODING);
        assert!(matches!(
            decode_fields(strict, &raw, 0, true),
            Err(Error::Invalid)
        ));
        #[cfg(feature = "encode")]
        assert_eq!(encode(&j, 0, &mut [0; 15]), Err(Error::Profile));
    }
}

#[test]
fn missing_extensions_preserve_structure() {
    for (bytes, required, ext, name, reads) in [
        ([0xc4, 0xe2, 0x65, 0x50, 0xd4], AVX, AVX_VNNI, "vpdpbusd", 7),
        (
            [0xc4, 0xe2, 0x64, 0x50, 0xd4],
            AVX,
            AVX_VNNI_INT8,
            "vpdpbuud",
            7,
        ),
        (
            [0xc4, 0xe2, 0x66, 0xd3, 0xd4],
            AVX,
            AVX_VNNI_INT16,
            "vpdpwsuds",
            7,
        ),
        (
            [0xc4, 0xe2, 0x7a, 0x72, 0xd3],
            AVX,
            AVX_NE_CONVERT,
            "vcvtneps2bf16",
            2,
        ),
        (
            [0xc4, 0xe2, 0xdd, 0xb4, 0xd5],
            AVX,
            AVX_IFMA,
            "vpmadd52luq",
            7,
        ),
        (
            [0xc4, 0xe2, 0x57, 0xcb, 0xd6],
            AVX,
            SHA512,
            "vsha512rnds2",
            7,
        ),
        ([0xc4, 0xe2, 0x67, 0xda, 0xd4], AVX, SM4, "vsm4rnds4", 6),
        ([0xc4, 0xe2, 0x61, 0xda, 0xd4], AVX | SM3, 0, "vsm3msg2", 7),
        ([0xc4, 0xe2, 0x65, 0xdc, 0xd4], AVX | VAES, 0, "vaesenc", 6),
        ([0xc4, 0xe2, 0x61, 0xdc, 0xd4], AVX | AES, 0, "vaesenc", 6),
        (
            [0xc4, 0xe2, 0x5d, 0xcf, 0xd5],
            AVX | GFNI,
            0,
            "vgf2p8mulb",
            6,
        ),
        ([0x45, 0x0f, 0x38, 0xcb, 0xd3], SHA, 0, "sha256rnds2", 3),
    ] {
        let p = DEFAULT.with_options(required).with_extensions(ext);
        let (i, _) = decode_fields(p, &bytes, 0, true).unwrap();
        assert!(i.available);
        assert_eq!(i.mnemonic, name);
        assert_eq!((i.effects.reads, i.effects.writes), (reads, 1));
        for q in [p.with_options(0), p.with_extensions(0)] {
            if q == p {
                continue;
            }
            let (j, _) = decode_fields(q, &bytes, 0, true).unwrap();
            assert_eq!(j.operands(), i.operands());
            assert_eq!(i.code, j.code);
            assert!(!j.available);
            #[cfg(feature = "encode")]
            assert_eq!(encode(&j, 0, &mut [0; 15]), Err(Error::Profile));
        }
    }
}

#[cfg(all(feature = "encode", feature = "format"))]
mod llvm;

#[cfg(all(feature = "encode", feature = "format"))]
#[test]
#[ignore = "Requires llvm-mc with AVX-NE-CONVERT, SHA512 and SM4"]
fn typed_forms_both_dialects() {
    use Simd38::*;
    use VectorEncoding::{Legacy, Vex};
    use varcha_core::Syntax;
    let mut lines = Vec::new();
    let mut types = Vec::new();
    let mut push = |op: Simd38, enc, bits, ops: String| {
        let name = format!("{op:?}").to_lowercase();
        let prefix = if enc == Legacy {
            ""
        } else if matches!(
            op,
            Pdpbusd | Pdpbusds | Pdpwssd | Pdpwssds | Pmadd52luq | Pmadd52huq | Cvtneps2bf16
        ) {
            "{vex} v"
        } else {
            "v"
        };
        lines.push(format!("{prefix}{name} {ops}"));
        types.push((op, enc, bits));
    };
    for src in ["xmm11", "xmmword ptr [r13-128]"] {
        for op in [
            Sha1nexte,
            Sha1msg1,
            Sha1msg2,
            Sha256rnds2,
            Sha256msg1,
            Sha256msg2,
            Gf2p8mulb,
            Aesimc,
            Aesenc,
            Aesenclast,
            Aesdec,
            Aesdeclast,
        ] {
            push(op, Legacy, 128, format!("xmm10,{src}"));
        }
        push(Aesimc, Vex, 128, format!("xmm10,{src}"));
        for op in [Sm3msg1, Sm3msg2] {
            push(op, Vex, 128, format!("xmm10,xmm12,{src}"));
        }
    }
    for (op, ops) in [
        (Sha512rnds2, "ymm10,ymm11,xmm12"),
        (Sha512msg1, "ymm10,xmm11"),
        (Sha512msg2, "ymm10,ymm11"),
    ] {
        push(op, Vex, 256, ops.into());
    }
    for (bits, v) in [(128, "xmm"), (256, "ymm")] {
        let mem = format!("{v}word ptr [r13-128]");
        for src in [format!("{v}11"), mem.clone()] {
            for op in [
                Pdpbuud, Pdpbuuds, Pdpbsud, Pdpbsuds, Pdpbssd, Pdpbssds, Pdpwuud, Pdpwuuds,
                Pdpwusd, Pdpwusds, Pdpwsud, Pdpwsuds, Pdpbusd, Pdpbusds, Pdpwssd, Pdpwssds,
                Sm4key4, Sm4rnds4, Gf2p8mulb, Aesenc, Aesenclast, Aesdec, Aesdeclast, Pmadd52luq,
                Pmadd52huq,
            ] {
                push(op, Vex, bits, format!("{v}10,{v}12,{src}"));
            }
            push(Cvtneps2bf16, Vex, bits, format!("xmm10,{src}"));
        }
        for op in [Cvtneoph2ps, Cvtneeph2ps, Cvtneebf162ps, Cvtneobf162ps] {
            push(op, Vex, bits, format!("{v}10,{mem}"));
        }
        for op in [Bcstnesh2ps, Bcstnebf162ps] {
            push(op, Vex, bits, format!("{v}10,word ptr [r13-128]"));
        }
        for (op, dst, index, size) in [
            (Pgatherdd, v, v, "dword"),
            (Pgatherdq, v, "xmm", "qword"),
            (Pgatherqd, "xmm", v, "dword"),
            (Pgatherqq, v, v, "qword"),
            (Gatherdps, v, v, "dword"),
            (Gatherdpd, v, "xmm", "qword"),
            (Gatherqps, "xmm", v, "dword"),
            (Gatherqpd, v, v, "qword"),
        ] {
            push(
                op,
                Vex,
                bits,
                format!("{dst}10,{size} ptr [r13+{index}11*8+32],{dst}12"),
            );
        }
    }
    assert_eq!(lines.len(), 165);
    let bytes = llvm::assemble(&lines, Syntax::Intel);
    for syntax in [Syntax::Intel, Syntax::Gas] {
        let mut rendered = Vec::new();
        for ((&(op, enc, bits), line), raw) in types.iter().zip(&lines).zip(&bytes) {
            let (i, _) =
                decode_fields(DEFAULT, raw, 0, true).unwrap_or_else(|e| panic!("{line} {e:?}"));
            let j = op
                .build(DEFAULT, enc, bits, i.operands())
                .unwrap_or_else(|e| panic!("{line} {e:?}"));
            assert_eq!(i.code, j.code, "{line}");
            assert_eq!(i.effects, j.effects, "{line}");
            let mut out = [0; 15];
            let n = encode(&j, 0, &mut out).unwrap();
            assert_eq!(&out[..n], raw, "{line}");
            let mut printed = String::new();
            format(&j, syntax, &mut printed).unwrap();
            rendered.push(printed);
        }
        for ((actual, expected), line) in llvm::assemble(&rendered, syntax)
            .iter()
            .zip(&bytes)
            .zip(&rendered)
        {
            assert_eq!(actual, expected, "{line}");
        }
    }
}
