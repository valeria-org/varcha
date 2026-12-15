//! Intel 361050-007, enhanced EFLAGS, zero-extending partial copies,
//! integer dot products, extrema and FP8/FP16/saturating conversions.
#[cfg(feature = "encode")]
use varcha_core::Error;
use varcha_core::{Instruction, Operand, Profile, Summary, Target};
use varcha_x86::*;

fn profile(mode: u32) -> Profile {
    Profile::new(Target::X86, mode)
        .with_options(STRICT_ENCODING)
        .with_extensions_hi(AVX10 | AVX10_2)
}

#[cfg(feature = "encode")]
fn typed(i: &Instruction<'_>) -> Instruction<'static> {
    let opts = evex_options(i).unwrap();
    let enc = VectorEncoding::Evex(opts);
    let args = i.operands();
    let p = i.profile;
    let bits = width(i);
    if let Some(copy) = MovZxc::of(i) {
        return copy.build(p, args[0], args[1]).unwrap();
    }
    if let Some(cvt) = AvxConvert::of(i) {
        return cvt.build(p, bits, args, opts).unwrap();
    }
    let nm = i.mnemonic;
    if nm.contains("comx") {
        let cmp = match nm {
            "vcomxss" => Comx::Ss,
            "vcomxsd" => Comx::Sd,
            "vcomxsh" => Comx::Sh,
            "vucomxss" => Comx::UnorderedSs,
            "vucomxsd" => Comx::UnorderedSd,
            "vucomxsh" => Comx::UnorderedSh,
            _ => panic!("{nm}"),
        };
        let Operand::Reg(id) = args[0] else { panic!() };
        return cmp
            .build(
                p,
                Register::from_id(id).unwrap(),
                args[1],
                opts.rounding.is_some(),
            )
            .unwrap();
    }
    if nm.starts_with("vminmax") || nm == "vmpsadbw" {
        use Simd3a::*;
        return match nm {
            "vminmaxps" => Minmax(FloatShape::Ps),
            "vminmaxpd" => Minmax(FloatShape::Pd),
            "vminmaxss" => Minmax(FloatShape::Ss),
            "vminmaxsd" => Minmax(FloatShape::Sd),
            "vminmaxbf16" => Minmaxbf16,
            "vminmaxph" => Minmaxph,
            "vminmaxsh" => Minmaxsh,
            "vmpsadbw" => Mpsadbw,
            _ => panic!("{nm}"),
        }
        .build(p, enc, bits, args)
        .unwrap();
    }
    use Simd38::*;
    match nm {
        "vdpphps" => Dpphps,
        "vpdpbuud" => Pdpbuud,
        "vpdpbuuds" => Pdpbuuds,
        "vpdpbsud" => Pdpbsud,
        "vpdpbsuds" => Pdpbsuds,
        "vpdpbssd" => Pdpbssd,
        "vpdpbssds" => Pdpbssds,
        "vpdpwuud" => Pdpwuud,
        "vpdpwuuds" => Pdpwuuds,
        "vpdpwusd" => Pdpwusd,
        "vpdpwusds" => Pdpwusds,
        "vpdpwsud" => Pdpwsud,
        "vpdpwsuds" => Pdpwsuds,
        _ => panic!("{nm}"),
    }
    .build(p, enc, bits, args)
    .unwrap()
}

fn check<'a>(mode: u32, raw: &'a [u8], name: &str, aux: bool) -> Instruction<'a> {
    let p = profile(mode);
    let (i, fields) = decode_fields(p, raw, 0, true).unwrap_or_else(|e| panic!("{raw:02x?} {e:?}"));
    assert_eq!(i.mnemonic, name);
    assert_eq!(i.bytes, raw);
    assert_eq!(fields.modrm, Some(5));
    assert!(i.available);
    assert_eq!(avx10_version(&i), Some(2));
    assert_eq!(
        decode_summary(p, raw, 0, 0, true),
        Ok(Summary::from_instruction(&i, 0))
    );
    for high in [0, AVX10, AVX10_2, AVX10_1_AUX] {
        let disabled = p.with_extensions_hi(high);
        let other = decode_fields(disabled, raw, 0, true).unwrap().0;
        assert_eq!(
            (other.code, other.effects, other.bytes),
            (i.code, i.effects, raw)
        );
        assert_eq!(
            other.available,
            aux && high == AVX10_1_AUX,
            "{name} {high:x}"
        );
        #[cfg(feature = "encode")]
        if !other.available {
            assert_eq!(encode(&other, 0, &mut [0; 15]), Err(Error::Profile));
        }
    }
    if name.contains("comx") {
        assert_eq!((i.effects.reads, i.effects.writes), (3, 0));
        assert_eq!(i.effects.written, CF | PF | ZF | SF | OF);
        assert_eq!(i.effects.cleared, AF);
    } else {
        let accumulates = name.starts_with("vpdp") || name == "vdpphps";
        let merge = raw[3] & 7 != 0 && raw[3] & 0x80 == 0;
        let reads = (1u8 << i.operands().len()) - 2 + u8::from(merge || accumulates);
        assert_eq!(
            (i.effects.reads, i.effects.writes),
            (reads, 1),
            "{name} {raw:02x?}"
        );
    }
    #[cfg(feature = "encode")]
    for rebuilt in [
        typed(&i),
        from_code(p, i.code, i.modifiers, i.operands()).unwrap(),
        exact(&i, i.operands()).unwrap(),
    ] {
        assert_eq!(
            (rebuilt.code, rebuilt.modifiers, rebuilt.effects),
            (i.code, i.modifiers, i.effects)
        );
        let mut out = [0; 15];
        let n = encode(&rebuilt, 0, &mut out).unwrap();
        assert_eq!(&out[..n], raw, "{name}");
    }
    i
}

#[test]
fn enhanced_flags_and_scalar_sae() {
    for (map, pp, suffix) in [(0xf1, 0x7e, "ss"), (0xf1, 0xff, "sd"), (0xf5, 0x7e, "sh")] {
        for (opcode, base) in [(0x2e, "vucomx"), (0x2f, "vcomx")] {
            for b in [0x08, 0x18] {
                let bytes = [0x62, map, pp, b, opcode, 0xd3];
                let i = check(64, &bytes, &format!("{base}{suffix}"), false);
                assert_eq!(
                    evex_options(&i).unwrap().rounding,
                    (b == 0x18).then_some(Rounding::Sae)
                );
            }
        }
    }
    let old = decode_fields(DEFAULT, &[0x0f, 0x2f, 0xd3], 0, true)
        .unwrap()
        .0;
    assert_eq!(
        (old.mnemonic, old.effects.written, old.effects.cleared),
        ("comiss", CF | PF | ZF, AF | SF | OF)
    );
}

#[test]
fn enhanced_compare_lengths_follow_the_references() {
    // Intel 361050-004 §§8.1–8.6 give LL=00 even with register SAE, and
    // strict decoding keeps that rule. XED reads all six forms, and LLVM
    // the SS and SD ones, with LL ignored as for COMISS, so structural
    // decoding ignores it too. LL=3 without EVEX.b stays reserved, as for
    // every scalar form.
    for (map, pp) in [(0xf1, 0x7e), (0xf1, 0xff), (0xf5, 0x7e)] {
        for opcode in [0x2e, 0x2f] {
            for (p2, mr) in [(0x08, 0xd3), (0x18, 0xd3), (0x08, 0x13)] {
                let good = [0x62, map, pp, p2, opcode, mr];
                let expected = decode_fields(DEFAULT, &good, 0, true).unwrap().0;
                for ll in [0x20, 0x40, 0x60] {
                    let mut raw = good;
                    raw[3] |= ll;
                    assert_eq!(
                        decode_fields(profile(64), &raw, 0, true),
                        Err(varcha_core::Error::Invalid)
                    );
                    let i = decode_fields(DEFAULT, &raw, 0, true).unwrap().0;
                    let reserved = ll == 0x60 && p2 & 0x10 == 0;
                    assert_eq!(i.available, !reserved);
                    assert_eq!((i.code, i.operands()), (expected.code, expected.operands()));
                    let invalid = if reserved { INVALID_ENCODING } else { 0 };
                    assert_eq!(i.modifiers, expected.modifiers | invalid);
                    assert_eq!(i.bytes, raw);
                    assert_eq!(
                        decode_summary(DEFAULT, &raw, 0, 0, true),
                        Ok(Summary::from_instruction(&i, 0))
                    );
                    #[cfg(feature = "encode")]
                    {
                        let mut out = [0; 15];
                        match encode(&i, 0, &mut out) {
                            Ok(n) => assert!(!reserved && out[..n] == good),
                            Err(_) => assert!(reserved),
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn copy_direction_tuple_and_register_class() {
    for (map, pp, op, copy, name, bits, store) in [
        (0xf1, 0x7e, 0x7e, MovZxc::LoadDword, "vmovd", 32, false),
        (0xf1, 0x7d, 0xd6, MovZxc::StoreDword, "vmovd", 32, true),
        (0xf5, 0x7e, 0x6e, MovZxc::LoadWord, "vmovw", 16, false),
        (0xf5, 0x7e, 0x7e, MovZxc::StoreWord, "vmovw", 16, true),
    ] {
        for mode in [32, 64] {
            for mr in [0xd3, 0x53] {
                let bytes = [0x62, map, pp, 0x08, op, mr, 0x80];
                let i = check(mode, &bytes[..if mr < 0xc0 { 7 } else { 6 }], name, false);
                assert_eq!(MovZxc::of(&i), Some(copy));
                assert_eq!(
                    i.operands[usize::from(store)],
                    Register::xmm(2).unwrap().operand()
                );
                let rm = i.operands[usize::from(!store)];
                if mr < 0xc0 {
                    let Operand::Mem(m) = rm else { panic!() };
                    assert_eq!(
                        (m.width, m.displacement),
                        (bits, -128 * i64::from(bits / 8))
                    );
                } else {
                    assert_eq!(rm, Register::xmm(3).unwrap().operand());
                }
            }
            for b in [0x09, 0x18, 0x28, 0x48, 0x88] {
                assert!(
                    decode_fields(profile(mode), &[0x62, map, pp, b, op, 0xd3], 0, true).is_err()
                );
            }
        }
    }
    // Both earlier 66-prefixed GPR transfers remain independently usable.
    for map in [0xf1, 0xf5] {
        let bytes = [0x62, map, 0x7d, 8, 0x6e, 0xd3];
        let i = decode_fields(DEFAULT, &bytes, 0, true).unwrap().0;
        assert_eq!(MovZxc::of(&i), None);
        assert_eq!(avx10_version(&i), None);
    }
}

#[test]
fn independent_subsets_and_accumulators() {
    for (raw, name, aux) in [
        (
            &[0x62, 0xf2, 0x65, 0x28, 0x67, 0xd4][..],
            "vcvt2ps2phx",
            true,
        ),
        (&[0x62, 0xf2, 0x66, 0x0f, 0x50, 0xd4], "vpdpbsud", true),
        (&[0x62, 0xf2, 0x64, 0x08, 0x52, 0xd4], "vdpphps", false),
        (&[0x62, 0xf5, 0x7f, 0x08, 0x69, 0xd3], "vcvtbf162ibs", false),
        (
            &[0x62, 0xf3, 0x67, 0x08, 0x52, 0xd4, 0x7b],
            "vminmaxbf16",
            false,
        ),
    ] {
        check(32, raw, name, aux);
    }
}

#[cfg(feature = "encode")]
#[test]
#[ignore = "set VARCHA_LLVM_X86 to llvm/test/MC/X86"]
fn llvm_x86_files_avx10_v2() {
    let root = std::path::PathBuf::from(std::env::var_os("VARCHA_LLVM_X86").unwrap());
    for (file, total) in [
        ("avx10.2-com-ef", 96),
        ("avx10.2convert", 740),
        ("avx10.2satcvt", 648),
        ("avx10.2minmax", 276),
        ("avx10_2ni", 676),
    ] {
        let mut count = 0;
        for mode in [32, 64] {
            let syntax = if mode == 64 && file == "avx10_2ni" {
                "att"
            } else {
                "intel"
            };
            let src =
                std::fs::read_to_string(root.join(format!("{file}-{mode}-{syntax}.s"))).unwrap();
            let mut pending = None;
            for line in src.lines() {
                let Some((_, body)) = line.split_once("CHECK:") else {
                    continue;
                };
                let Some((_, hex)) = body.split_once("encoding: [") else {
                    pending = Some(
                        body.trim()
                            .trim_start_matches("{evex}")
                            .split_whitespace()
                            .next()
                            .unwrap(),
                    );
                    continue;
                };
                let bytes = hex
                    .trim()
                    .strip_suffix(']')
                    .unwrap()
                    .split(',')
                    .map(|x| u8::from_str_radix(x.trim().trim_start_matches("0x"), 16).unwrap())
                    .collect::<Vec<_>>();
                let name = pending.take().unwrap();
                if bytes[0] != 0x62 {
                    continue;
                }
                let aux = file == "avx10.2convert" || name.starts_with("vpdp");
                check(mode, &bytes, name, aux);
                count += 1;
            }
        }
        assert_eq!(count, total, "{file}");
    }
}

// EVEX.b on the register form of the truncating BF16 conversions. XED's
// pinned patterns admit it with a fixed 512-bit length. Intel 361050-004
// gives these conversions no SAE and LLVM 21 rejects them, as for the
// non-truncating VCVTBF162IBS. The default decoder keeps the structural
// ZMM record unavailable, and strict decoding rejects it. Reproducer from
// fuzz/regressions/x86-64-diff_llvm-vcvttbf162iubs_len7_reject-2e62657ffa6ae8.repro.
#[test]
fn truncating_bf16_register_b_is_reserved() {
    for mode in [16, 32, 64] {
        let strict = profile(mode);
        let p = strict.with_options(0);
        for (raw, name) in [
            (&[0x62, 0xf5, 0x7f, 0x18, 0x68, 0xd3][..], "vcvttbf162ibs"),
            (&[0x62, 0xf5, 0x7f, 0x18, 0x6a, 0xd3], "vcvttbf162iubs"),
            (&[0x62, 0xf5, 0x7f, 0x78, 0x6a, 0xd3], "vcvttbf162iubs"),
        ] {
            assert_eq!(
                decode_fields(strict, raw, 0, true).map(|x| x.0.code),
                Err(varcha_core::Error::Invalid)
            );
            let (i, _) = decode_fields(p, raw, 0, true).unwrap();
            assert_eq!((i.mnemonic, i.bytes, width(&i)), (name, raw, 512));
            assert!(!i.available);
            assert_ne!(i.modifiers & INVALID_ENCODING, 0);
            assert_eq!(evex_options(&i).unwrap().rounding, None);
            let d = diagnostics(&i, None).unwrap();
            assert!(d.invalid_operand);
            assert_eq!(d.fault, Some(Exception::InvalidOpcode));
            #[cfg(feature = "encode")]
            assert_eq!(encode(&i, 0, &mut [0; 15]), Err(Error::Profile));
            // The same form without EVEX.b and with L'L=10 is the legal one.
            let mut legal = raw.to_vec();
            legal[3] = (legal[3] & !0x70) | 0x40;
            let (j, _) = decode_fields(strict, &legal, 0, true).unwrap();
            assert!(j.available);
            assert_eq!((j.code, j.operands()), (i.code, i.operands()));
        }
        if mode == 64 {
            let raw = [0x2e, 0x62, 0x65, 0x7f, 0xfa, 0x6a, 0xe8];
            assert!(decode_fields(strict, &raw, 0, true).is_err());
            let (i, _) = decode_fields(p, &raw, 0, true).unwrap();
            assert_eq!(i.mnemonic, "vcvttbf162iubs");
            assert!(!i.available);
        }
    }
}
