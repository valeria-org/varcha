//! ACE v2 and independently gated FP outer products. See ACE.md.
use AceOp::*;
use varcha_core::{Effects, Error, Instruction, Operand, Profile, Target};
use varcha_x86::{Register as R, *};

fn profile(ace: bool, extra: u64) -> Profile {
    Profile::new(Target::X86, 64)
        .with_options(STRICT_ENCODING)
        .with_extensions_1(if ace { ACE1 } else { 0 })
        .with_extensions_2(extra)
}

fn check<'a>(raw: &'a [u8], op: AceOp, gate: u64) -> Instruction<'a> {
    let p = profile(true, gate);
    let i = decode_fields(p, raw, 0, true).unwrap().0;
    assert_eq!(
        (i.mnemonic, i.bytes, i.available, ace_op(&i)),
        (op.mnemonic(), raw, true, Some(op))
    );
    assert_eq!(op.extensions_2(), gate);
    assert_eq!(
        i.effects,
        Effects {
            reads: if raw.len() == 7 { 15 } else { 7 },
            writes: 1,
            ..Default::default()
        }
    );
    assert_eq!(i.operands().len(), raw.len() - 3);
    for ace in [false, true] {
        for mask in 0..16 {
            let alt = profile(ace, mask);
            let d = decode_fields(alt, raw, 0, true).unwrap().0;
            assert_eq!(d.code, i.code);
            assert_eq!(d.available, ace && mask & gate != 0, "{op:?} {alt:?}");
            #[cfg(feature = "encode")]
            if !d.available {
                assert_eq!(encode(&d, 0, &mut []), Err(Error::Profile));
            }
        }
    }
    for end in 0..raw.len() {
        assert_eq!(
            decode_fields(p, &raw[..end], 0, true),
            Err(Error::Truncated)
        );
        assert!(matches!(
            decode_fields(p, &raw[..end], 0, false),
            Err(Error::NeedMore(_))
        ));
    }
    for mode in [16, 32] {
        let mut other = p;
        other.mode = mode;
        // A 62 prefix with non-11 high Mod bits can also be BOUND in legacy modes.
        if let Ok((d, _)) = decode_fields(other, raw, 0, true) {
            assert_eq!(ace_op(&d), None);
        }
    }
    #[cfg(feature = "encode")]
    {
        let rounding = evex_options(&i).unwrap().rounding;
        let made = op.build_with_rounding(p, i.operands(), rounding).unwrap();
        assert_eq!(
            (made.code, made.modifiers, made.effects),
            (i.code, i.modifiers, i.effects)
        );
        let mut buf = [0x55; 15];
        let n = raw.len();
        assert_eq!(encode(&made, 0, &mut buf[..n - 1]), Err(Error::Capacity(n)));
        assert_eq!(buf, [0x55; 15]);
        assert_eq!(encode(&made, 0, &mut buf), Ok(n));
        assert_eq!(&buf[..n], raw);
    }
    i
}

#[test]
fn xed_and_manual_rank_eight_and_rank_four() {
    use AceScaleFormat::*;
    for (op, pp, byte) in [
        (Top4mxbsups, 0x1e, 0x8f),
        (Top4mxbusps, 0x1d, 0x8f),
        (Top4mxbuups, 0x1c, 0x8f),
        (Top8fmxbf4ps, 0x1e, 0x8c),
        (Top8fmxnssps, 0x1f, 0x8e),
        (Top8fmxnsups, 0x1e, 0x8e),
        (Top8fmxnusps, 0x1d, 0x8e),
        (Top8fmxnuups, 0x1c, 0x8e),
    ] {
        let raw = [0x62, 0x93, pp, 0x40, byte, 0xf5, 0x7b];
        let i = check(&raw, op, ACE_2);
        assert!(ace_mxcsr(&i).is_none());
        assert_eq!(
            i.operands(),
            &[
                R::tmm(6).unwrap().operand(),
                R::zmm(29).unwrap().operand(),
                R::zmm(28).unwrap().operand(),
                Operand::Imm(0x7b)
            ]
        );
        let rank8 = byte != 0x8f;
        let mask = if rank8 { 0x5b } else { 0x1b };
        for v in 0..=u8::MAX {
            let mut raw = raw;
            raw[6] = v;
            let j = decode_fields(DEFAULT, &raw, 0, true).unwrap().0;
            let a = v & 3;
            let b = (v >> 3) & 3;
            let format = if rank8 && v & 0x40 != 0 { E5M3 } else { E8M0 };
            assert_eq!(
                ace_scale(&j),
                Some(AceScale {
                    a,
                    b,
                    format,
                    reserved: v & !mask
                })
            );
            assert_eq!(bsr_access(&j), Some(BsrAccess::ReadGroups { a, b }));
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 7];
                assert_eq!(encode(&j, 0, &mut out), Ok(7));
                assert_eq!(out, raw);
                assert_eq!(
                    op.scale_operand(a, b, format).unwrap(),
                    Operand::Imm((v & mask).into())
                );
                assert_eq!(op.scale_operand(a, b, E5M3).is_ok(), rank8);
            }
        }
    }
    // TOP4MXBSSPS remains in v1, with E8M0 only.
    let v1 = decode_fields(
        profile(true, 0),
        &[0x62, 0x93, 0x1f, 0x40, 0x8f, 0xf5, 0x40],
        0,
        true,
    )
    .unwrap()
    .0;
    assert!(v1.available);
    assert_eq!(ace_op(&v1), Some(Top4mxbssps));
    assert_eq!(
        ace_scale(&v1),
        Some(AceScale {
            a: 0,
            b: 0,
            format: E8M0,
            reserved: 0x40
        })
    );
    #[cfg(feature = "encode")]
    {
        assert_eq!(Top4mxbssps.scale_operand(0, 0, E5M3), Err(Error::Operand));
        assert_eq!(Top8fmxbf4ps.scale_operand(4, 0, E8M0), Err(Error::Range));
        assert_eq!(Top1ps.scale_operand(0, 0, E8M0), Err(Error::Operand));
    }
}

#[test]
fn ieee_rounding_and_mxcsr() {
    let fp16 = check(&[0x62, 0x92, 0x1f, 0x40, 0x5c, 0xf5], Top2phps, ACE_OP_FP16);
    assert_eq!(ace_mxcsr(&fp16), None);
    assert_eq!(ace_scale(&fp16), None);
    #[cfg(feature = "encode")]
    assert!(
        Top2phps
            .build_with_rounding(DEFAULT, fp16.operands(), Some(Rounding::Up))
            .is_err()
    );
    for (op, pp, mr, gate) in [
        (Top1ps, 0x1c, 0xdd, ACE_OP_FP32),
        (Top1pd, 0x9f, 0xda, ACE_OP_FP64),
    ] {
        for (p2, rc) in [
            (0x40, None),
            (0x10, Some(Rounding::Nearest)),
            (0x30, Some(Rounding::Down)),
            (0x50, Some(Rounding::Up)),
            (0x70, Some(Rounding::TowardZero)),
        ] {
            let raw = [0x62, 0x92, pp, p2, 0x48, mr];
            let j = check(&raw, op, gate);
            assert_eq!(evex_options(&j).unwrap().rounding, rc);
            assert_eq!(
                ace_mxcsr(&j),
                Some(if rc.is_some() {
                    AceMxcsr {
                        read: 0x8040,
                        written: 0,
                    }
                } else {
                    AceMxcsr {
                        read: 0xfdc0,
                        written: 0x3b,
                    }
                })
            );
            assert_eq!(
                ace_source_pair(&j),
                if op == Top1pd {
                    Some([R::zmm(26).unwrap(), R::zmm(27).unwrap()])
                } else {
                    None
                }
            );
            #[cfg(feature = "encode")]
            {
                assert!(
                    op.build_with_rounding(DEFAULT, j.operands(), Some(Rounding::Sae))
                        .is_err()
                );
                for delta in [BROADCAST, MASK, ZEROING, ROUNDING] {
                    let mut changed = j;
                    changed.modifiers |= delta;
                    assert!(encode(&changed, 0, &mut [0; 15]).is_err());
                }
            }
        }
        for p2 in [0x00, 0x20, 0x60, 0x41, 0x11, 0xc0, 0x90] {
            let raw = [0x62, 0x92, pp, p2, 0x48, mr];
            assert_eq!(
                decode_fields(profile(true, gate), &raw, 0, true),
                Err(Error::Invalid)
            );
        }
    }
    #[cfg(feature = "format")]
    {
        let raw = [0x62, 0x92, 0x9f, 0x70, 0x48, 0xda];
        let i = decode_fields(DEFAULT, &raw, 0, true).unwrap().0;
        for (syntax, expected) in [
            (
                varcha_core::Syntax::Intel,
                "top1pd tmm3, zmm26, zmm28, {rz-sae}",
            ),
            (
                varcha_core::Syntax::Gas,
                "top1pd {rz-sae}, %zmm28, %zmm26, %tmm3",
            ),
        ] {
            let mut text = String::new();
            format(&i, syntax, &mut text).unwrap();
            assert_eq!(text, expected);
        }
    }
}

#[test]
fn even_pair_all_zmm_banks() {
    for z in 0..32u8 {
        let p0 = 0xf2 ^ ((z & 8) << 2) ^ ((z & 16) << 2);
        let raw = [0x62, p0, 0xff, 0x48, 0x48, 0xc0 | (z & 7)];
        let strict = decode_fields(profile(true, ACE_OP_FP64), &raw, 0, true);
        let i = decode_fields(DEFAULT, &raw, 0, true).unwrap().0;
        assert_eq!(i.operands[1], R::zmm(z).unwrap().operand());
        assert_eq!(i.available, z & 1 == 0);
        if z & 1 != 0 {
            assert_eq!(strict, Err(Error::Invalid));
            assert_ne!(i.modifiers & INVALID_ENCODING, 0);
            assert_eq!(ace_source_pair(&i), None);
            #[cfg(feature = "encode")]
            assert!(Top1pd.build(DEFAULT, i.operands()).is_err());
        } else {
            assert!(strict.unwrap().0.available);
            assert_eq!(
                ace_source_pair(&i),
                Some([R::zmm(z).unwrap(), R::zmm(z + 1).unwrap()])
            );
            #[cfg(feature = "encode")]
            {
                let mut edited = i;
                edited.operands[1] = R::zmm(z + 1).unwrap().operand();
                assert_eq!(ace_source_pair(&edited), None);
                assert!(encode(&edited, 0, &mut [0; 15]).is_err());
            }
        }
    }
}

#[cfg(all(feature = "encode", feature = "format"))]
#[test]
#[ignore = "set VARCHA_BINUTILS_I386 to gas/testsuite/gas/i386"]
fn binutils_i386_files_ace_v2() {
    let root = std::path::PathBuf::from(std::env::var_os("VARCHA_BINUTILS_I386").unwrap());
    for (file, rows) in [
        ("x86-64-ace_v2-intel.d", 8),
        ("x86-64-ace_op_fp-intel.d", 5),
    ] {
        let data = std::fs::read_to_string(root.join(file)).unwrap();
        let mut count = 0;
        for s in data.lines().filter(|s| s.starts_with("[ ")) {
            let tail = s.split_once(":[").unwrap().1.split_once("]*").unwrap().1;
            let (bytes, expected) = tail.split_once('[').unwrap();
            let raw: Vec<_> = bytes
                .split_whitespace()
                .map(|s| u8::from_str_radix(s, 16).unwrap())
                .collect();
            let expected = expected.split_once("]*").unwrap().1;
            let i = decode_fields(DEFAULT, &raw, 0, true).unwrap().0;
            assert!(i.available);
            let mut text = String::new();
            format(&i, varcha_core::Syntax::Intel, &mut text).unwrap();
            assert_eq!(
                text.replace(' ', "").replace(",{", "{"),
                expected.replace(['\\', ' '], "")
            );
            let op = ace_op(&i).unwrap();
            let made = op
                .build_with_rounding(DEFAULT, i.operands(), evex_options(&i).unwrap().rounding)
                .unwrap();
            let mut out = [0; 15];
            let n = encode(&made, 0, &mut out).unwrap();
            assert_eq!(&out[..n], raw);
            count += 1;
        }
        assert_eq!(count, rows);
    }
}
