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
