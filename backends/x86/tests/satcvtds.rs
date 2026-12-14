//! AVX10.2 SATCVTDS. See the 6C/6D patterns in Intel XED
//! 65b44abb9 datafiles/avx10-2/avx512-sat-cvt-ds-isa.xed.txt and LLVM's
//! avx10_2satcvtds-{32,64}-intel.s. Test inputs are never executed.
#[cfg(all(feature = "encode", feature = "format"))]
mod llvm;

use varcha_core::{Effects, Error, Instruction, Operand, Profile, Target};
use varcha_x86::*;

fn profile(mode: u32) -> Profile {
    Profile::new(Target::X86, mode)
        .with_options(STRICT_ENCODING)
        .with_extensions_hi(AVX10 | AVX10_2)
}

#[cfg(feature = "encode")]
fn rebuild(i: &Instruction<'_>) {
    use SatCvtDs::*;
    let kind = match i.mnemonic {
        "vcvttps2dqs" => Ps2Dqs,
        "vcvttps2udqs" => Ps2Udqs,
        "vcvttps2qqs" => Ps2Qqs,
        "vcvttps2uqqs" => Ps2Uqqs,
        "vcvttpd2dqs" => Pd2Dqs,
        "vcvttpd2udqs" => Pd2Udqs,
        "vcvttpd2qqs" => Pd2Qqs,
        "vcvttpd2uqqs" => Pd2Uqqs,
        "vcvttss2sis" => Ss2Sis,
        "vcvttss2usis" => Ss2Usis,
        "vcvttsd2sis" => Sd2Sis,
        "vcvttsd2usis" => Sd2Usis,
        _ => panic!("{}", i.mnemonic),
    };
    let [Operand::Reg(dst), src] = i.operands() else {
        panic!()
    };
    let made = kind
        .build(
            i.profile,
            width(i),
            Register::from_id(*dst).unwrap(),
            *src,
            evex_options(i).unwrap(),
        )
        .unwrap();
    assert_eq!(
        (made.code, made.modifiers, made.effects),
        (i.code, i.modifiers, i.effects)
    );
    let mut out = [0x55; 15];
    let len = i.bytes.len();
    assert_eq!(
        encode(&made, i.ip, &mut out[..len - 1]),
        Err(Error::Capacity(len))
    );
    assert_eq!(out, [0x55; 15]);
    assert_eq!(encode(&made, i.ip, &mut out[..len]), Ok(len));
    assert_eq!(&out[..len], i.bytes);
}

fn check<'a>(mode: u32, bytes: &'a [u8], name: &str) -> Instruction<'a> {
    let p = profile(mode);
    let i = decode_fields(p, bytes, 0, true).unwrap().0;
    assert_eq!(
        (i.mnemonic, i.bytes, i.available, avx10_version(&i)),
        (name, bytes, true, Some(2))
    );
    let merge = bytes[3] & 7 != 0 && bytes[3] & 0x80 == 0;
    assert_eq!(
        i.effects,
        Effects {
            reads: if merge { 3 } else { 2 },
            writes: 1,
            ..Default::default()
        }
    );
    for high in [0, AVX10, AVX10_2, AVX10 | AVX10_1_AUX] {
        let missing = decode_fields(p.with_extensions_hi(high), bytes, 0, true)
            .unwrap()
            .0;
        assert_eq!((missing.code, missing.available), (i.code, false));
        #[cfg(feature = "encode")]
        assert_eq!(encode(&missing, 0, &mut []), Err(Error::Profile));
    }
    for end in 0..bytes.len() {
        assert!(matches!(
            decode_fields(p, &bytes[..end], 0, false),
            Err(Error::NeedMore(_))
        ));
        assert_eq!(
            decode_fields(p, &bytes[..end], 0, true),
            Err(Error::Truncated)
        );
    }
    #[cfg(feature = "encode")]
    rebuild(&i);
    i
}

fn bits(o: Operand<'_>) -> u16 {
    match o {
        Operand::Reg(id) => Register::from_id(id).unwrap().bits(),
        Operand::Mem(m) => m.width,
        _ => panic!(),
    }
}

#[test]
fn sae_widths_and_opcode_assignments() {
    for (p1, op, name, dst, src) in [
        (0x7c, 0x6d, "vcvttps2dqs", 512, 512),
        (0x7c, 0x6c, "vcvttps2udqs", 512, 512),
        (0x7d, 0x6d, "vcvttps2qqs", 512, 256),
        (0x7d, 0x6c, "vcvttps2uqqs", 512, 256),
        (0xfc, 0x6d, "vcvttpd2dqs", 256, 512),
        (0xfc, 0x6c, "vcvttpd2udqs", 256, 512),
        (0xfd, 0x6d, "vcvttpd2qqs", 512, 512),
        (0xfd, 0x6c, "vcvttpd2uqqs", 512, 512),
    ] {
        let bytes = [0x62, 0xa5, p1, 0x18, op, 0xf7];
        let i = check(64, &bytes, name);
        assert_eq!(
            (width(&i), bits(i.operands[0]), bits(i.operands[1])),
            (512, dst, src)
        );
        assert_eq!(evex_options(&i).unwrap().rounding, Some(Rounding::Sae));
    }
    for (p1, op, name) in [
        (0x7e, 0x6d, "vcvttss2sis"),
        (0x7e, 0x6c, "vcvttss2usis"),
        (0x7f, 0x6d, "vcvttsd2sis"),
        (0x7f, 0x6c, "vcvttsd2usis"),
    ] {
        let bytes = [0x62, 0xf5, p1, 0x18, op, 0xca];
        let i = check(32, &bytes, name);
        assert_eq!(
            (width(&i), bits(i.operands[0]), bits(i.operands[1])),
            (128, 32, 128)
        );
        let mut bytes = bytes;
        bytes[2] |= 0x80;
        // Outside long mode the scalar W bit is ignored. Packed W is significant.
        let other = decode_fields(profile(32), &bytes, 0, true).unwrap().0;
        assert_eq!((other.code, other.operands), (i.code, i.operands));
        let high = [0x62, 0x35, p1 | 0x80, 0x18, op, 0xce];
        let wide = check(64, &high, name);
        assert_eq!(
            (width(&wide), bits(wide.operands[0]), bits(wide.operands[1])),
            (128, 64, 128)
        );
    }
}

#[test]
fn half_tuples_and_broadcast() {
    for (p1, p2, op, modrm, disp, name, size, mem, displacement) in [
        (0x7d, 0x8f, 0x6c, 0x71, 0x7f, "vcvttps2uqqs", 128, 64, 1016),
        (0x7d, 0xaf, 0x6c, 0x71, 0x7f, "vcvttps2uqqs", 256, 128, 2032),
        (0x7d, 0xcf, 0x6c, 0x71, 0x7f, "vcvttps2uqqs", 512, 256, 4064),
        (0x7d, 0xdf, 0x6c, 0x72, 0x80, "vcvttps2uqqs", 512, 32, -512),
        (0xfc, 0xbf, 0x6d, 0x72, 0x80, "vcvttpd2dqs", 256, 64, -1024),
    ] {
        let bytes = [0x62, 0xe5, p1, p2, op, modrm, disp];
        let i = check(64, &bytes, name);
        let Operand::Mem(m) = i.operands[1] else {
            panic!()
        };
        assert_eq!(
            (width(&i), m.width, m.displacement),
            (size, mem, displacement)
        );
        let options = evex_options(&i).unwrap();
        assert_eq!(
            (options.mask, options.zeroing, options.broadcast),
            (7, true, p2 & 16 != 0)
        );
    }
    let merge = check(
        64,
        &[0x62, 0xc5, 0x7d, 0x0f, 0x6c, 0xb4, 0x80, 0x23, 1, 0, 0],
        "vcvttps2uqqs",
    );
    assert_eq!(merge.effects.reads, 3);
}

// LLVM a8d64261bc4d45209be621bd01a4349aa99e50dd disassembler
// avx10.2-satcvtds-{32,64}.txt has U=0 YMM conversions with SAE. LLVM
// 21.1.0's TableGen records add the W1 double-precision sources
// (VCVTTPD2[U]DQSZ256rrb and VCVTTPD2[U]QQSZ256rrb, see LLVM-INVENTORY.md).
// XED's pinned ISA descriptions require U=1. Preserve the source
// interpretation for inspection without admitting a legal encoding.
#[test]
fn structural_ymm_sae_registers() {
    let mut count = 0;
    for mode in [16, 32, 64] {
        let strict = profile(mode);
        let p = strict.with_options(0);
        let decoder = CompactDecoder::new(p).unwrap();
        let limit = if mode == 64 { 32 } else { 8 };
        for dst in 0..limit {
            for src in 0..limit {
                let a = 0xf5 ^ ((dst & 8) << 4) ^ (dst & 16) ^ ((src & 8) << 2) ^ ((src & 16) << 2);
                let mr = 0xc0 | ((dst & 7) << 3) | (src & 7);
                for (p1, op, name) in [
                    (0x79, 0x6c, "vcvttps2uqqs"),
                    (0x79, 0x6d, "vcvttps2qqs"),
                    (0xf8, 0x6c, "vcvttpd2udqs"),
                    (0xf8, 0x6d, "vcvttpd2dqs"),
                    (0xf9, 0x6c, "vcvttpd2uqqs"),
                    (0xf9, 0x6d, "vcvttpd2qqs"),
                ] {
                    let r = match p1 {
                        0xf8 => Register::xmm(dst),
                        _ => Register::ymm(dst),
                    }
                    .unwrap();
                    let s = match p1 {
                        0x79 => Register::xmm(src),
                        _ => Register::ymm(src),
                    }
                    .unwrap()
                    .operand();
                    for mask in 0..8 {
                        for zeroing in [false, true] {
                            let d = 0x18 | mask | (u8::from(zeroing) << 7);
                            let data = [0x62, a, p1, d, op, mr, 0x90];
                            let error = if mode == 64 {
                                Error::Invalid
                            } else {
                                Error::Unsupported
                            };
                            assert_eq!(decode_fields(strict, &data, 0, true), Err(error));
                            let (i, fields) = decode_fields(p, &data, 0, false).unwrap();
                            assert_eq!((i.mnemonic, i.bytes, i.advance), (name, &data[..6], 6));
                            assert_eq!(i.operands(), &[r.operand(), s]);
                            assert_eq!(width(&i), 256);
                            assert!(!i.available);
                            assert_ne!(i.modifiers & INVALID_ENCODING, 0);
                            let diag = diagnostics(&i, None).unwrap();
                            assert!(diag.invalid_operand);
                            assert_eq!(diag.fault, Some(Exception::InvalidOpcode));
                            assert_eq!(i.effects.reads, if mask != 0 && !zeroing { 3 } else { 2 });
                            assert_eq!(i.effects.writes, 1);
                            let opts = evex_options(&i).unwrap();
                            assert_eq!(
                                opts,
                                EvexOptions {
                                    mask,
                                    zeroing,
                                    rounding: Some(Rounding::Sae),
                                    broadcast: false
                                }
                            );
                            assert_eq!(
                                (fields.prefixes.len, fields.opcode.offset, fields.modrm),
                                (4, 4, Some(5))
                            );
                            let view = decoder.decode(&data, 0, true).unwrap();
                            assert_eq!(view.expand_fields(), (i, fields));
                            assert_eq!(decoder.summary(&data, 0, false), Ok(view.summary(0)));
                            #[cfg(feature = "encode")]
                            {
                                assert_eq!(encode(&i, 0, &mut [0; 15]), Err(Error::Profile));
                                let kind = match (p1, op) {
                                    (0x79, 0x6c) => SatCvtDs::Ps2Uqqs,
                                    (0x79, _) => SatCvtDs::Ps2Qqs,
                                    (0xf8, 0x6c) => SatCvtDs::Pd2Udqs,
                                    (0xf8, _) => SatCvtDs::Pd2Dqs,
                                    (_, 0x6c) => SatCvtDs::Pd2Uqqs,
                                    _ => SatCvtDs::Pd2Qqs,
                                };
                                assert!(kind.build(p, 256, r, s, opts).is_err());
                            }
                            count += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(count, 110_592);
}

#[test]
fn structural_ymm_sae_boundaries() {
    for mode in [16, 32, 64] {
        let p = profile(mode).with_options(0);
        let data = [0x62, 0xf5, 0x79, 0x9f, 0x6d, 0xd3];
        let decoder = CompactDecoder::new(p).unwrap();
        for end in 1..data.len() {
            for last in [true, false] {
                let e = if last {
                    Error::Truncated
                } else {
                    Error::NeedMore(1)
                };
                assert_eq!(decode_fields(p, &data[..end], 0, last), Err(e));
                assert_eq!(decoder.summary(&data[..end], 0, last), Err(e));
            }
        }
        let mut prefixed = [0x67; 16];
        prefixed[10..].copy_from_slice(&data);
        assert_eq!(decode_fields(p, &prefixed, 0, false), Err(Error::Invalid));
        let full = decode_fields(p, &prefixed[1..], 0, false).unwrap().0;
        assert_eq!(full.bytes.len(), 15);
        assert!(!full.available);
        let off = p.with_extensions_hi(0);
        let missing = decode_fields(off, &data, 0, true).unwrap().0;
        assert!(!missing.available);
        assert_eq!(missing.operands(), full.operands());
        if mode == 64 {
            assert_eq!(
                decode_fields(p.with_extensions_hi(KNC), &data, 0, true),
                Err(Error::Unsupported)
            );
        }
        // W selects the double-precision source instead. The other pp,
        // LL, b, reserved V fields and neighboring opcodes are not
        // alternative spellings of this layout.
        let mut pd = data;
        pd[2] ^= 0x80;
        let i = decode_fields(p, &pd, 0, true).unwrap().0;
        assert_eq!(
            (i.mnemonic, width(&i), i.available),
            ("vcvttpd2qqs", 256, false)
        );
        assert!(decode_fields(profile(mode), &pd, 0, true).is_err());
        for (index, bit) in [
            (2, 1),
            (2, 2),
            (2, 8),
            (3, 0x20),
            (3, 0x40),
            (3, 8),
            (3, 16),
            (4, 2),
        ] {
            let mut other = data;
            other[index] ^= bit;
            assert_eq!(
                decode_fields(p, &other, 0, true),
                decode_fields(profile(mode), &other, 0, true)
            );
            assert!(decode_fields(p, &other, 0, true).is_err());
        }
        let zmm = [0x62, 0xf5, 0x7d, 0x9f, 0x6d, 0xd3];
        let i = decode_fields(p, &zmm, 0, true).unwrap().0;
        assert!(i.available);
        assert_eq!(width(&i), 512);
        let mem = [0x62, 0xf5, 0x79, 0x18, 0x6c, 0x0c, 0x18];
        if mode == 64 {
            let i = decode_fields(p, &mem, 0, true).unwrap().0;
            assert_eq!(width(&i), 128);
            assert!(evex_options(&i).unwrap().broadcast);
            let Operand::Mem(m) = i.operands[1] else {
                panic!()
            };
            assert_eq!(m.index, Register::gpr(19, 64).unwrap().id());
        } else {
            assert_eq!(decode_fields(p, &mem, 0, true), Err(Error::Unsupported));
        }
    }
}

#[test]
fn malformed_decorators_and_reserved_vvvv() {
    for (p1, p2, mr) in [
        (0x7e, 0x0f, 0xca), // masks prohibited on scalar GPR results
        (0x7f, 0x18, 0x0a), // no scalar broadcasts
        (0x7d, 0x88, 0xca), // zeroing without a writemask
        (0x7d, 0x68, 0xca), // reserved packed LL without SAE
        (0x75, 0x08, 0xca), // non-reserved vvvv
        (0x7d, 0x00, 0xca), // non-reserved V'
    ] {
        let bytes = [0x62, 0xf5, p1, p2, 0x6d, mr];
        assert_eq!(
            decode_fields(profile(64), &bytes, 0, true),
            Err(Error::Invalid)
        );
    }
}

#[cfg(feature = "encode")]
#[test]
fn constructor_rejects_mismatched_register_and_memory_roles() {
    let x = Register::xmm(1).unwrap();
    let z = Register::zmm(2).unwrap();
    let r = Register::gpr(9, 64).unwrap();
    let p = profile(64);
    let sae = EvexOptions {
        rounding: Some(Rounding::Sae),
        ..Default::default()
    };
    let rn = EvexOptions {
        rounding: Some(Rounding::Nearest),
        ..Default::default()
    };
    let mask = EvexOptions {
        mask: 3,
        ..Default::default()
    };
    let bcst = EvexOptions {
        broadcast: true,
        ..Default::default()
    };
    let ps = SatCvtDs::Ps2Dqs;
    assert!(ps.build(p, 128, x, x.operand(), sae).is_err());
    assert!(ps.build(p, 512, z, z.operand(), rn).is_err());
    assert!(ps.build(p, 512, z, z.operand(), bcst).is_err());
    assert!(ps.build(p, 512, z, x.operand(), mask).is_err());
    assert!(ps.build(p, 512, r, z.operand(), mask).is_err());
    let scalar = SatCvtDs::Sd2Sis;
    assert!(scalar.build(p, 128, r, x.operand(), mask).is_err());
    assert!(scalar.build(p, 128, r, x.operand(), rn).is_err());
    assert!(scalar.build(p, 256, r, x.operand(), sae).is_err());
    assert!(scalar.build(profile(32), 128, r, x.operand(), sae).is_err());
    let mut i = check(
        64,
        &[0x62, 0xe5, 0x7d, 0x8f, 0x6c, 0x71, 0x7f],
        "vcvttps2uqqs",
    );
    i.modifiers |= BROADCAST;
    assert!(encode(&i, 0, &mut [0; 15]).is_err()); // stale m64 instead of m32bcst
    if let Operand::Mem(ref mut m) = i.operands[1] {
        m.width = 32;
        m.displacement = -512;
    }
    let mut bytes = [0; 7];
    assert_eq!(encode(&i, 0, &mut bytes), Ok(7));
    assert_eq!(bytes, [0x62, 0xe5, 0x7d, 0x9f, 0x6c, 0x71, 0x80]);
}

#[cfg(all(feature = "encode", feature = "format"))]
#[test]
#[ignore = "Requires LLVM MC 21.1+ and VARCHA_LLVM_X86 pointing at llvm/test/MC/X86"]
fn llvm_x86_files_satcvtds() {
    use std::{collections::BTreeSet, env, fs, path::PathBuf};
    use varcha_core::Syntax;
    let root = PathBuf::from(env::var_os("VARCHA_LLVM_X86").expect("set VARCHA_LLVM_X86"));
    for (mode, count) in [(32, 244), (64, 276)] {
        let path = root.join(format!("avx10_2satcvtds-{mode}-intel.s"));
        let source = fs::read_to_string(path).unwrap();
        let mut rows = Vec::new();
        let mut names = BTreeSet::new();
        let mut expected = None;
        for line in source.lines() {
            let Some(s) = line.trim().strip_prefix("// CHECK: ") else {
                continue;
            };
            if let Some(raw) = s.strip_prefix("encoding: [") {
                let bytes = raw
                    .strip_suffix(']')
                    .unwrap()
                    .split(',')
                    .map(|x| u8::from_str_radix(x.trim().trim_start_matches("0x"), 16).unwrap())
                    .collect::<Vec<_>>();
                let op = expected.take().unwrap();
                names.insert(op);
                rows.push((op, bytes));
            } else {
                assert!(
                    expected
                        .replace(s.split_whitespace().next().unwrap())
                        .is_none()
                );
            }
        }
        assert_eq!((rows.len(), names.len(), expected), (count, 12, None));
        for (name, bytes) in &rows {
            check(mode, bytes, name);
        }
        for syntax in [Syntax::Intel, Syntax::Gas] {
            let mut lines = Vec::new();
            for (_, bytes) in &rows {
                let i = decode_fields(profile(mode), bytes, 0, true).unwrap().0;
                let mut s = String::new();
                format(&i, syntax, &mut s).unwrap();
                lines.push(s);
            }
            // Existing LLVM helper runs the x86-64 triple. Select the file's
            // actual address/register mode before its first instruction.
            lines[0].insert_str(0, if mode == 32 { ".code32\n" } else { ".code64\n" });
            let actual = llvm::assemble(&lines, syntax);
            for (n, (_, expected)) in rows.iter().enumerate() {
                assert_eq!(&actual[n], expected, "{}", lines[n]);
            }
        }
    }
}
