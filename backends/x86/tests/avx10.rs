//! AVX10 extension fixtures and independent LLVM MC sweeps.
#[cfg(all(feature = "encode", feature = "format"))]
mod llvm;
use varcha_core::{Error, Operand, Profile, Target};
use varcha_x86::*;

#[cfg(feature = "encode")]
fn rebuilt(i: &varcha_core::Instruction<'_>) {
    let opts = evex_options(i).unwrap();
    let made = match i.mnemonic {
        "vsm4key4" | "vsm4rnds4" => {
            let op = if i.mnemonic == "vsm4key4" {
                Simd38::Sm4key4
            } else {
                Simd38::Sm4rnds4
            };
            op.build(
                i.profile,
                VectorEncoding::Evex(opts),
                width(i),
                i.operands(),
            )
        }
        m => {
            let k = match m {
                "vmovrsb" => Vmovrs::Byte,
                "vmovrsw" => Vmovrs::Word,
                "vmovrsd" => Vmovrs::Dword,
                "vmovrsq" => Vmovrs::Qword,
                _ => panic!("{m}"),
            };
            let [Operand::Reg(r), Operand::Mem(mem)] = i.operands() else {
                panic!()
            };
            k.build(i.profile, Register::from_id(*r).unwrap(), *mem, opts)
        }
    }
    .unwrap();
    assert_eq!(
        (made.code, made.modifiers, made.effects),
        (i.code, i.modifiers, i.effects)
    );
    let mut out = [0; 15];
    let len = encode(&made, i.ip, &mut out).unwrap();
    assert_eq!(&out[..len], i.bytes);
}

#[test]
fn assignments_and_dependencies() {
    for (raw, name, mode, read, bits) in [
        (
            &[0x62, 0x82, 0x46, 0x40, 0xda, 0xf0][..],
            "vsm4key4",
            64,
            6,
            512,
        ),
        (
            &[0x62, 0xf2, 0x67, 0x08, 0xda, 0xd4],
            "vsm4rnds4",
            32,
            6,
            128,
        ),
        (
            &[0x62, 0xf2, 0x66, 0x28, 0xda, 0xd4],
            "vsm4key4",
            32,
            6,
            256,
        ),
        (&[0x62, 0xf5, 0x7f, 0x28, 0x6f, 0x13], "vmovrsb", 64, 2, 256),
        (
            &[0x62, 0xf5, 0xff, 0x4e, 0x6f, 0x53, 0x7f],
            "vmovrsw",
            64,
            3,
            512,
        ),
        (
            &[0x62, 0xf5, 0x7e, 0x8f, 0x6f, 0x53, 0x80],
            "vmovrsd",
            64,
            2,
            128,
        ),
        (
            &[0x62, 0xf5, 0xfe, 0x48, 0x6f, 0x53, 0x01],
            "vmovrsq",
            64,
            2,
            512,
        ),
    ] {
        let base = Profile::new(Target::X86, mode);
        let ext = if raw[4] == 0xda {
            base.with_extensions(SM4)
        } else {
            base.with_options(MOVRS)
        };
        let p = ext.with_extensions_hi(AVX10);
        let (i, _) = decode_fields(p, raw, 0, true).unwrap();
        assert_eq!(
            (i.mnemonic, i.bytes, i.available, width(&i)),
            (name, raw, true, bits)
        );
        assert_eq!((i.effects.reads, i.effects.writes), (read, 1));
        if let Operand::Mem(mem) = i.operands[1] {
            assert_eq!(mem.width, bits);
            if raw.len() == 7 {
                assert_eq!(
                    mem.displacement,
                    i64::from(raw[6] as i8) * i64::from(bits / 8)
                );
            }
        }
        #[cfg(feature = "encode")]
        rebuilt(&i);
        for off in [ext, base.with_extensions_hi(AVX10)] {
            let (j, _) = decode_fields(off, raw, 0, true).unwrap();
            assert!(!j.available);
            assert_eq!(j.code, i.code);
            #[cfg(feature = "encode")]
            assert_eq!(encode(&j, 0, &mut []), Err(Error::Profile));
        }
        for n in 0..raw.len() {
            assert!(matches!(
                decode_fields(p, &raw[..n], 0, false),
                Err(Error::NeedMore(_))
            ));
            assert_eq!(decode_fields(p, &raw[..n], 0, true), Err(Error::Truncated));
        }
    }
}

#[test]
fn strict_rejections() {
    let p = DEFAULT.with_options(ALL_FEATURES | STRICT_ENCODING);
    for raw in [
        [0x62, 0xf5, 0x7e, 0x08, 0x6f, 0xc0], // register instead of memory
        [0x62, 0xf5, 0x7e, 0x18, 0x6f, 0x03], // broadcast
        [0x62, 0xf5, 0x76, 0x08, 0x6f, 0x03], // vvvv
        [0x62, 0xf5, 0x7e, 0x88, 0x6f, 0x03], // zeroing without mask
        [0x62, 0xf2, 0x66, 0x49, 0xda, 0xd4], // mask
        [0x62, 0xf2, 0x66, 0x58, 0xda, 0x14], // broadcast with SIB below
        [0x62, 0xf2, 0x66, 0x58, 0xda, 0xd4], // rounding
        [0x62, 0xf2, 0xe6, 0x48, 0xda, 0xd4], // W1
    ] {
        let mut bytes = [0; 15];
        bytes[..6].copy_from_slice(&raw);
        assert!(decode_fields(p, &bytes, 0, true).is_err(), "{raw:02x?}");
    }
    let raw = [0x62, 0xf5, 0x7e, 0x08, 0x6f, 0x13];
    assert!(
        decode_fields(
            Profile {
                mode: 32,
                ..p.with_options((ALL_FEATURES & !APX) | STRICT_ENCODING)
            },
            &raw,
            0,
            true
        )
        .is_err()
    );
}

#[cfg(all(feature = "encode", feature = "format"))]
#[test]
#[ignore = "Requires LLVM MC 21.1 or later"]
fn llvm_avx10_moves_and_sm4() {
    use varcha_core::Syntax;
    let mut lines = Vec::new();
    for (v, scale) in [("xmm", 16), ("ymm", 32), ("zmm", 64)] {
        for d in [0, 7, 16, 31] {
            for op in ["vsm4key4", "vsm4rnds4"] {
                for r in [1, 15, 16, 31] {
                    lines.push(format!("{{evex}} {op} {v}{d}, {v}3, {v}{r}"));
                }
            }
            for disp in [-129, -128, -1, 0, 1, 127, 128] {
                let mem = format!("{v}word ptr [r13 + 8*r10 {:+}]", scale * disp);
                for suffix in ["b", "w", "d", "q"] {
                    for mask in ["", "{k3}", "{k7}{z}"] {
                        lines.push(format!("vmovrs{suffix} {v}{d}{mask}, {mem}"));
                    }
                }
                for op in ["vsm4key4", "vsm4rnds4"] {
                    lines.push(format!("{{evex}} {op} {v}{d}, {v}3, {mem}"));
                }
            }
        }
    }
    assert_eq!(lines.len(), 1272);
    let raw = llvm::assemble(&lines, Syntax::Intel);
    for syntax in [Syntax::Intel, Syntax::Gas] {
        let mut printed = Vec::new();
        for (src, bytes) in lines.iter().zip(&raw) {
            let i = decode_fields(DEFAULT, bytes, 0, true)
                .unwrap_or_else(|e| panic!("{src} {e:?}"))
                .0;
            assert!(i.available, "{src}");
            assert_eq!(i.bytes, bytes);
            rebuilt(&i);
            let mut s = String::new();
            format(&i, syntax, &mut s).unwrap();
            printed.push(s);
        }
        for (index, result) in llvm::assemble(&printed, syntax).iter().enumerate() {
            assert_eq!(
                *result, raw[index],
                "{} rendered as {}",
                lines[index], printed[index]
            );
        }
    }
}
