//! ACE v1, AMX-AVX512 and shared tile configuration. See ACE.md.
use varcha_core::{Effects, Error, Instruction, Operand, Profile, Target};
use varcha_x86::{Register as R, *};

fn profile(high: u64) -> Profile {
    Profile::new(Target::X86, 64)
        .with_options(STRICT_ENCODING)
        .with_extensions_1(high)
}

#[cfg(feature = "encode")]
fn rebuild(i: &Instruction<'_>) {
    let made = if let Some(op) = ace_op(i) {
        assert_eq!(i.mnemonic, op.mnemonic());
        op.build(i.profile, i.operands())
    } else {
        match i.mnemonic {
            "ldtilecfg" => AmxOp::Ldtilecfg,
            "sttilecfg" => AmxOp::Sttilecfg,
            "tilezero" => AmxOp::Tilezero,
            "tilerelease" => AmxOp::Tilerelease,
            name => panic!("{name}"),
        }
        .build(i.profile, i.operands())
    }
    .unwrap_or_else(|e| panic!("{} {:?}: {e:?}", i.mnemonic, i.operands()));
    assert_eq!(
        (made.code, made.modifiers, made.effects),
        (i.code, i.modifiers, i.effects)
    );
    let mut out = [0x55; 15];
    let len = i.bytes.len();
    assert_eq!(
        encode(&made, 0, &mut out[..len - 1]),
        Err(Error::Capacity(len))
    );
    assert_eq!(out, [0x55; 15]);
    assert_eq!(encode(&made, 0, &mut out), Ok(len));
    assert_eq!(&out[..len], i.bytes);
}

fn check<'a>(raw: &'a [u8], name: &str) -> Instruction<'a> {
    let p = profile(ACE1);
    let i = decode_fields(p, raw, 0, true).unwrap().0;
    assert_eq!((i.mnemonic, i.bytes, i.available), (name, raw, true));
    let control = matches!(name, "ldtilecfg" | "sttilecfg" | "tilezero" | "tilerelease");
    let read = name.starts_with("tcvt") || name == "tilemovrow" && raw[2] & 0x80 == 0;
    assert_eq!(is_amx(&i), control);
    if !control {
        assert_eq!(ace_op(&i).unwrap().mnemonic(), name);
        let (reads, writes) = match name {
            "bsrinit" => (0, 0),
            "bsrmovf" => (6, 1),
            "bsrmovh" | "bsrmovl" => (2, 1),
            _ if read => (6, 1),
            _ if name.starts_with("top4mx") => (15, 1),
            _ => (7, 1),
        };
        assert_eq!(
            i.effects,
            Effects {
                reads,
                writes,
                ..Default::default()
            }
        );
    }
    for (alt, active) in [
        (DEFAULT, true),
        (profile(0), false),
        (profile(AMX_AVX512), read),
        (profile(0).with_extensions(AMX_TILE), control),
        (
            DEFAULT.with_extensions_1(DEFAULT.extensions_1 & !(ACE1 | AMX_AVX512)),
            control,
        ),
    ] {
        let j = decode_fields(alt, raw, 0, true).unwrap().0;
        assert_eq!((j.code, j.available), (i.code, active), "{name} {alt:?}");
        #[cfg(feature = "encode")]
        if !active {
            assert_eq!(encode(&j, 0, &mut []), Err(Error::Profile));
        } else {
            rebuild(&j);
        }
    }
    for end in 0..raw.len() {
        assert!(matches!(
            decode_fields(p, &raw[..end], 0, false),
            Err(Error::NeedMore(_))
        ));
        assert_eq!(
            decode_fields(p, &raw[..end], 0, true),
            Err(Error::Truncated)
        );
    }
    #[cfg(feature = "encode")]
    rebuild(&i);
    i
}

#[test]
fn block_scale_and_groups() {
    use BsrAccess::*;
    assert_eq!(
        (R::BSR0.id(), R::BSR0.bits(), R::BSR0.index()),
        (389, 1024, 0)
    );
    assert_eq!(R::from_id(389), Ok(R::BSR0));
    let init = check(&[0xc4, 0xe2, 0xfb, 0x49, 0xc0], "bsrinit");
    assert_eq!(bsr_access(&init), Some(Initialize));
    assert!(init.operands().is_empty());
    let full = check(&[0x62, 0xf6, 0xf4, 0x48, 0x95, 0xc3], "bsrmovf");
    assert_eq!(bsr_access(&full), Some(WriteFull));
    assert_eq!(
        full.operands(),
        &[
            R::BSR0.operand(),
            R::zmm(1).unwrap().operand(),
            R::zmm(3).unwrap().operand()
        ]
    );
    for (pp, name, expected) in [
        (0xff, "bsrmovh", WriteHigh),
        (0x7f, "bsrmovh", ReadHigh),
        (0xfe, "bsrmovl", WriteLow),
        (0x7e, "bsrmovl", ReadLow),
    ] {
        for (disp, displacement) in [(0x7f, 8128), (0x80, -8192)] {
            let raw = [0x62, 0xf6, pp, 0x48, 0x95, 0x41, disp];
            let j = check(&raw, name);
            let dst = usize::from(pp & 128 == 0);
            assert_eq!(j.operands[dst], R::BSR0.operand());
            assert_eq!(
                j.operands[dst ^ 1],
                Operand::Mem(R::RCX.memory(displacement, 512))
            );
            assert_eq!(bsr_access(&j), Some(expected));
        }
    }
    for v in 0..=u8::MAX {
        let raw = [0x62, 0xf3, 0x6c, 0x48, 0x8d, 0xc9, v];
        let j = check(&raw, "top4mxbf8ps");
        assert_eq!(j.operands[3], Operand::Imm(v.into()));
        assert_eq!(
            bsr_access(&j),
            Some(ReadGroups {
                a: v & 3,
                b: v >> 3 & 3
            })
        );
    }
}

#[test]
fn row_directions_controls_and_outer_product() {
    let read = check(&[0x62, 0xf2, 0x65, 0x48, 0x4a, 0xca], "tilemovrow");
    assert_eq!(
        read.operands(),
        &[
            R::zmm(1).unwrap().operand(),
            R::tmm(2).unwrap().operand(),
            R::gpr(3, 32).unwrap().operand()
        ]
    );
    let write = check(&[0x62, 0xf3, 0xfd, 0x48, 0x07, 0xca, 8], "tilemovrow");
    assert_eq!(
        write.operands(),
        &[
            R::tmm(1).unwrap().operand(),
            R::zmm(2).unwrap().operand(),
            Operand::Imm(8)
        ]
    );
    let prod = check(&[0x62, 0x92, 0x04, 0x40, 0x5e, 0xfe], "top4buud");
    assert_eq!(
        prod.operands(),
        &[
            R::tmm(7).unwrap().operand(),
            R::zmm(30).unwrap().operand(),
            R::zmm(31).unwrap().operand()
        ]
    );
    assert_eq!(bsr_access(&prod), None);
    check(&[0xc4, 0xe2, 0x7b, 0x49, 0xc0], "tilezero");
    check(&[0xc4, 0xe2, 0x78, 0x49, 0x01], "ldtilecfg");
    check(&[0xc4, 0xe2, 0x79, 0x49, 0x01], "sttilecfg");
    check(&[0xc4, 0xe2, 0x78, 0x49, 0xc0], "tilerelease");
    // The W0 LL=0 APX-promoted tile load still takes the AMX memory path.
    let load = &[0x62, 0xf2, 0x7d, 8, 0x4a, 4, 0x01];
    let j = decode_fields(DEFAULT, load, 0, true).unwrap().0;
    assert_eq!(j.mnemonic, "tileloaddrst1");
    assert!(is_amx(&j));
    assert_eq!(ace_op(&j), None);
    assert!(
        !decode_fields(profile(ACE1).with_options(APX), load, 0, true)
            .unwrap()
            .0
            .available
    );
}

#[test]
fn reserved_fields_and_mode() {
    for raw in [
        &[0x62, 0xf3, 0xf5, 0x48, 0x07, 0xca, 8][..], // reserved vvvv
        &[0x62, 0xf2, 0x6e, 0x48, 0x5c, 0x01],        // no memory source
        &[0x62, 0xf2, 0xe5, 0x48, 0x4a, 0x01],
        &[0x62, 0xf6, 0x7f, 0x48, 0x95, 0xc8], // only BSR0
        &[0x62, 0xf6, 0x77, 0x48, 0x95, 0xc0],
        &[0xc4, 0xe2, 0xfb, 0x49, 0xc1], // fixed ModRM
        &[0xc4, 0xe2, 0xf3, 0x49, 0xc0], // reserved vvvv
        &[0xc4, 0xe2, 0xff, 0x49, 0xc0], // VEX.L
    ] {
        assert!(
            decode_fields(DEFAULT.with_options(STRICT_ENCODING), raw, 0, true).is_err(),
            "{raw:x?}"
        );
    }
    let raw = [0x62, 0xf2, 0x6e, 0x48, 0x5c, 0xc1];
    for bit in [1, 2, 4, 16, 32, 64, 128] {
        let mut bad = raw;
        bad[3] ^= bit;
        assert!(
            decode_fields(profile(ACE1), &bad, 0, true).is_err(),
            "{bad:x?}"
        );
    }
    for mode in [16, 32] {
        let mut p = profile(ACE1 | AMX_AVX512);
        p.mode = mode;
        assert!(decode_fields(p, &raw, 0, true).is_err());
    }
    for raw in [
        [0x62, 0x72, 0x6e, 0x48, 0x5c, 0xc1], // TMM8 in reg
        [0x62, 0xd2, 0x65, 0x48, 0x4a, 0xca], // TMM10 in rm
        [0x62, 0x76, 0x7e, 0x48, 0x95, 0xc0], // BSR8 in reg
    ] {
        assert_eq!(
            decode_fields(profile(ACE1), &raw, 0, true),
            Err(Error::Invalid)
        );
        let j = decode_fields(DEFAULT, &raw, 0, true).unwrap().0;
        assert!(!j.available);
        assert_eq!(j.bytes, raw);
        assert_ne!(j.modifiers & INVALID_ENCODING, 0);
    }
}

#[cfg(feature = "encode")]
#[test]
fn typed_selection_apx_and_edits() {
    let z = R::zmm(31).unwrap().operand();
    let t = R::tmm(2).unwrap().operand();
    let g = R::gpr(31, 32).unwrap().operand();
    let p = profile(ACE1).with_options(APX | STRICT_ENCODING);
    let mem = Operand::Mem(R::gpr(20, 64).unwrap().memory(-64, 512));
    let b = R::BSR0.operand();
    for (op, ops) in [
        (AceOp::Tilemovrow, &[t, z, g][..]),
        (AceOp::Tcvtrowps2phh, &[z, t, g]),
        (AceOp::Bsrmovf, &[b, z, mem]),
        (AceOp::Bsrmovl, &[mem, b]),
    ] {
        let made = op.build(p, ops).unwrap();
        let mut out = [0u8; 15];
        let len = encode(&made, 0, &mut out).unwrap();
        let j = decode_fields(p, &out[..len], 0, true).unwrap().0;
        assert_eq!(j.operands(), ops);
        assert_eq!(ace_op(&j), Some(op));
        assert!(j.available);
        assert!(
            !decode_fields(profile(ACE1), &out[..len], 0, true)
                .unwrap()
                .0
                .available
        );
        assert!(op.build(profile(ACE1), ops).is_err());
    }
    for (op, ops) in [
        (AceOp::Tilemovrow, &[t, t, g][..]),
        (AceOp::Tilemovcol, &[z, t, g]),
        (AceOp::Bsrmovh, &[b, t]),
        (AceOp::Bsrmovh, &[z, z]),
        (AceOp::Bsrmovf, &[b, z, t]),
        (AceOp::Top2bf16ps, &[t, z, mem]),
        (AceOp::Top4buud, &[z, t, z]),
        (AceOp::Tcvtrowps2phh, &[z, t, z]),
        (AceOp::Top4mxbssps, &[t, z, z, Operand::Imm(256)]),
    ] {
        assert!(op.build(p, ops).is_err(), "{op:?} {ops:?}");
    }
    let mut edited = check(&[0x62, 0xf2, 0xe5, 0x48, 0x4b, 0xca], "tilemovcol");
    edited.operands[0] = z;
    assert!(encode(&edited, 0, &mut [0; 15]).is_err());
}
#[cfg(feature = "format")]
fn render(i: &Instruction<'_>, s: varcha_core::Syntax) -> String {
    let mut t = String::new();
    format(i, s, &mut t).unwrap();
    t
}

#[cfg(feature = "format")]
#[test]
fn gas_order_and_immediates() {
    use varcha_core::Syntax::Gas;
    let a = check(&[0x62, 0xf6, 0xf4, 0x48, 0x95, 0x41, 0x7f], "bsrmovf");
    assert_eq!(render(&a, Gas), "bsrmovf 0x1fc0(%rcx), %zmm1, %bsr0");
    let b = check(&[0x62, 0xf3, 0x6c, 0x48, 0x8d, 0xc9, 0x00], "top4mxbf8ps");
    assert_eq!(render(&b, Gas), "top4mxbf8ps $0, %zmm2, %zmm1, %tmm1");
}

#[cfg(all(feature = "encode", feature = "format"))]
fn compare(raw: &[u8], expected: &str) {
    let name = expected.split_whitespace().next().unwrap();
    let i = check(raw, name);
    let normalize = |s: &str| {
        s.to_ascii_lowercase()
            .replace([' ', '\\'], "")
            .replace("0x1fc0", "8128")
            .replace("0x2000", "8192")
            .replace("0x10000000", "268435456")
            .replace("0x40", "64")
            .replace(",0x0", ",0")
            .replace(",0x8", ",8")
            .replace(",0xf", ",15")
            .replace("4*rax", "rax*4")
            .replace("8*r14", "r14*8")
    };
    assert_eq!(
        normalize(&render(&i, varcha_core::Syntax::Intel)),
        normalize(expected),
        "{raw:x?}"
    );
}

#[cfg(all(feature = "encode", feature = "format"))]
#[test]
#[ignore = "set VARCHA_LLVM_X86 to llvm/test/MC/X86"]
fn llvm_x86_files_ace_v1() {
    let root = std::path::PathBuf::from(std::env::var_os("VARCHA_LLVM_X86").unwrap());
    let text = std::fs::read_to_string(root.join("ACEV1/acev1-intel.s")).unwrap();
    let mut n = 0;
    let mut checks = text.lines().filter_map(|s| s.strip_prefix("// CHECK: "));
    while let Some(asm) = checks.next() {
        let bytes = checks
            .next()
            .unwrap()
            .strip_prefix("encoding: [")
            .unwrap()
            .strip_suffix(']')
            .unwrap();
        let raw: Vec<_> = bytes
            .split(',')
            .map(|s| u8::from_str_radix(s.trim().trim_start_matches("0x"), 16).unwrap())
            .collect();
        compare(&raw, asm);
        n += 1;
    }
    assert_eq!(n, 41);
}

#[cfg(all(feature = "encode", feature = "format"))]
#[test]
#[ignore = "set VARCHA_BINUTILS_I386 to gas/testsuite/gas/i386"]
fn binutils_i386_files_ace_v1() {
    let root = std::path::PathBuf::from(std::env::var_os("VARCHA_BINUTILS_I386").unwrap());
    let text = std::fs::read_to_string(root.join("x86-64-ace_v1-intel.d")).unwrap();
    let mut n = 0;
    for s in text.lines().filter(|s| s.starts_with("[ ")) {
        let (bytes, expected) = s
            .split_once(":[")
            .unwrap()
            .1
            .split_once("]*")
            .unwrap()
            .1
            .split_once('[')
            .unwrap();
        let raw: Vec<_> = bytes
            .split_whitespace()
            .map(|s| u8::from_str_radix(s, 16).unwrap())
            .collect();
        compare(&raw, expected.split_once("]+").unwrap().1);
        n += 1;
    }
    assert_eq!(n, 41);
}
