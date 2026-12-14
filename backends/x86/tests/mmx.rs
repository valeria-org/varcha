//! Independent checks for legacy MMX, mixed MMX/XMM and APX addresses.
use varcha_core::{Error, Instruction, Operand, Profile, Target};
use varcha_x86::*;

fn mm(n: u8) -> Operand<'static> {
    Register::mm(n).unwrap().operand()
}
fn read(p: Profile, raw: &[u8]) -> Instruction<'_> {
    let (i, _) = decode_fields(p, raw, 0, true).unwrap_or_else(|e| panic!("{raw:02x?} {e:?}"));
    assert_eq!(i.bytes, raw);
    assert_eq!(i.effects, analyze(&i, None));
    assert_eq!(
        i.effects.read
            | i.effects.written
            | i.effects.set
            | i.effects.cleared
            | i.effects.undefined,
        0
    );
    i
}

#[cfg(feature = "encode")]
fn encode_bytes(i: &Instruction<'_>) -> Vec<u8> {
    let mut out = [0; 15];
    let len = encode(i, 0, &mut out).unwrap();
    assert_eq!(encode(i, 0, &mut []), Err(Error::Capacity(len)));
    out[..len].to_vec()
}

#[test]
fn memory_shapes_features_and_operands() {
    for (raw, name, bits, reads, writes) in [
        (&[0x0f, 0x60, 0x08][..], "punpcklbw", 32, 3, 1),
        (&[0x0f, 0x62, 0x08], "punpckldq", 32, 3, 1),
        (&[0x0f, 0x63, 0x08], "packsswb", 64, 3, 1),
        (&[0x0f, 0x68, 0x08], "punpckhbw", 64, 3, 1),
        (&[0x0f, 0x6e, 0x08], "movd", 32, 2, 1),
        (&[0x0f, 0x7f, 0x08], "movq", 64, 2, 1),
        (&[0x0f, 0x70, 0x08, 0xa5], "pshufw", 64, 6, 1),
        (&[0x0f, 0xc4, 0x08, 0xa5], "pinsrw", 16, 7, 1),
        (&[0x0f, 0x2a, 0x08], "cvtpi2ps", 64, 3, 1),
        (&[0x66, 0x0f, 0x2a, 0x08], "cvtpi2pd", 64, 2, 1),
        (&[0x0f, 0x2c, 0x08], "cvttps2pi", 64, 2, 1),
        (&[0x66, 0x0f, 0x2d, 0x08], "cvtpd2pi", 128, 2, 1),
        (&[0x0f, 0xe7, 0x08], "movntq", 64, 2, 1),
        (&[0x0f, 0x38, 0x00, 0x08], "pshufb", 64, 3, 1),
        (&[0x0f, 0x38, 0x1e, 0x08], "pabsd", 64, 2, 1),
        (&[0x0f, 0xf7, 0xd3], "maskmovq", 64, 6, 1),
        (&[0x0f, 0x77], "emms", 0, 0, 0),
    ] {
        let map38 = raw.starts_with(&[0x0f, 0x38]);
        let features = MMX | if map38 { SSSE3 } else { 0 };
        for mode in [16, 32, 64] {
            let p = Profile::new(Target::X86, mode).with_options(features);
            let i = read(p, raw);
            assert!(i.available);
            assert_eq!(i.mnemonic, name);
            let mem = i.operands().iter().find_map(|op| {
                if let Operand::Mem(m) = op {
                    Some(m.width)
                } else {
                    None
                }
            });
            assert_eq!(mem.unwrap_or(0), bits);
            assert_eq!((i.effects.reads, i.effects.writes), (reads, writes));
            for n in 0..raw.len() {
                assert_eq!(
                    decode_fields(p, &raw[..n], 0, true),
                    Err(Error::Truncated),
                    "{name} {n}"
                );
            }
            let missing = read(p.with_options(ALL_FEATURES & !MMX), raw);
            assert!(!missing.available);
            if map38 {
                assert!(!read(p.with_options(MMX), raw).available);
            }
            let locked = [&[0xf0][..], raw].concat();
            let bad = read(p, &locked);
            assert_eq!(bad.modifiers & (LOCK | INVALID_LOCK), LOCK | INVALID_LOCK);
            assert!(!bad.available);
            assert!(
                decode_fields(p.with_options(features | STRICT_ENCODING), &locked, 0, true)
                    .is_err()
            );
            #[cfg(feature = "encode")]
            {
                assert_eq!(encode(&missing, 0, &mut []), Err(Error::Profile));
                assert_eq!(encode_bytes(&i), raw);
                assert_eq!(
                    encode_bytes(&from_code(p, i.code, 0, i.operands()).unwrap()),
                    raw
                );
                assert_eq!(encode_bytes(&exact(&i, i.operands()).unwrap()), raw);
            }
        }
    }
}

#[test]
fn register_and_group_restrictions() {
    for op in [0x71, 0x72, 0x73] {
        for digit in 0..8 {
            let raw = [0x0f, op, 0xc3 + 8 * digit, 0xff];
            if matches!(digit, 2 | 6) || (digit == 4 && op != 0x73) {
                let i = read(DEFAULT, &raw);
                assert_eq!(i.operands(), [mm(3), Operand::Imm(255)]);
                assert_eq!((i.effects.reads, i.effects.writes), (3, 1));
                #[cfg(feature = "encode")]
                assert_eq!(encode_bytes(&i), raw);
            } else {
                assert_eq!(decode_fields(DEFAULT, &raw, 0, true), Err(Error::Invalid));
            }
        }
    }
    for raw in [
        &[0x0f, 0x71, 0x13, 3][..],
        &[0x0f, 0x72, 0x23, 3],
        &[0x0f, 0x73, 0x33, 3],
        &[0x0f, 0xc5, 0x13, 3],
        &[0x0f, 0xd7, 0x13],
        &[0x0f, 0xe7, 0xd3],
        &[0x0f, 0xf7, 0x13],
        &[0xf2, 0x0f, 0xd6, 0x13],
        &[0xf3, 0x0f, 0xd6, 0x13],
    ] {
        assert_eq!(
            decode_fields(DEFAULT, raw, 0, true),
            Err(Error::Invalid),
            "{raw:02x?}"
        );
    }
    // Same byte, unrelated forms on legacy scalar, MMX and XMM maps.
    let (arpl, _) = decode_fields(Profile::new(Target::X86, 32), &[0x63, 0xca], 0, true).unwrap();
    assert_eq!(arpl.mnemonic, "arpl");
    assert_eq!(arpl.effects.written, ZF);
    let pack = read(DEFAULT, &[0x0f, 0x63, 0xca]);
    assert_eq!(pack.operands(), [mm(1), mm(2)]);
    let xmm = read(DEFAULT, &[0x66, 0x0f, 0x38, 0x00, 0xca]);
    let small = read(DEFAULT, &[0x0f, 0x38, 0x00, 0xca]);
    assert_ne!(xmm.code, small.code);
    assert_eq!((width(&xmm), width(&small)), (128, 64));
}

#[test]
fn maskmovq_destination_and_printing() {
    for (p, base) in [
        (Profile::new(Target::X86, 16), Register::EDI),
        (Profile::new(Target::X86, 32), Register::DI),
        (DEFAULT, Register::EDI),
    ] {
        let raw = [0x64, 0x67, 0x0f, 0xf7, 0xd3];
        let i = read(p.with_options(MMX), &raw);
        assert_eq!(
            i.operands(),
            [Operand::Mem(base.memory(0, 64)), mm(2), mm(3)]
        );
        assert_eq!(i.modifiers, 0x6400 | ADDR_OVERRIDE);
        #[cfg(feature = "format")]
        {
            let mut s = String::new();
            format(&i, varcha_core::Syntax::Intel, &mut s).unwrap();
            assert!(s.ends_with("fs maskmovq mm2, mm3"), "{s}");
            assert!(s.starts_with(if base == Register::DI {
                "addr16"
            } else {
                "addr32"
            }));
        }
        #[cfg(feature = "encode")]
        {
            assert_eq!(encode_bytes(&i), raw);
            assert!(exact(&i, &[Operand::Mem(base.memory(1, 64)), mm(2), mm(3)]).is_err());
        }
    }
}

#[cfg(feature = "encode")]
#[test]
fn wide_general_register_spellings_survive_edits() {
    for (op, raw, operands) in [
        (
            MmxOp::Pinsrw,
            &[0x48, 0x0f, 0xc4, 0xcd, 0xa5][..],
            vec![mm(1), Register::RBP.operand(), Operand::Imm(0xa5)],
        ),
        (
            MmxOp::Pextrw,
            &[0x48, 0x0f, 0xc5, 0xcd, 0xa5],
            vec![Register::RCX.operand(), mm(5), Operand::Imm(0xa5)],
        ),
        (
            MmxOp::Pmovmskb,
            &[0x48, 0x0f, 0xd7, 0xcd],
            vec![Register::RCX.operand(), mm(5)],
        ),
    ] {
        let i = read(DEFAULT, raw);
        assert_eq!(i.operands(), operands);
        let j = op.build(DEFAULT, &operands).unwrap();
        assert_eq!(j.code, i.code);
        assert_eq!(encode_bytes(&j), raw);
        let narrow = read(DEFAULT, &raw[1..]);
        assert_ne!(i.code, narrow.code);
        assert!(exact(&narrow, &operands).is_err());
    }
}

#[cfg(feature = "encode")]
#[test]
fn checked_edits_and_rex2() {
    for op in [0xd8, 0xd9, 0xe8, 0xe9, 0xef, 0xf8, 0xf9, 0xfa, 0xfb] {
        let raw = [0x0f, op, 0xd2];
        let i = read(DEFAULT, &raw);
        assert_eq!((i.effects.reads, i.effects.writes), (0, 1));
        let j = exact(&i, &[mm(2), mm(3)]).unwrap();
        assert_eq!(j.effects.reads, 3);
        assert_eq!(encode_bytes(&j), [0x0f, op, 0xd3]);
        assert!(exact(&i, &[mm(2), Register::RAX.operand()]).is_err());
    }
    for (raw, op) in [
        (&[0xd5, 0x98, 0x6e, 0xd4][..], MmxOp::Movq),
        (&[0xd5, 0x91, 0x7e, 0xd8], MmxOp::Movd),
        (&[0xd5, 0x90, 0xd4, 0x13], MmxOp::Paddq),
        (&[0x66, 0xd5, 0x94, 0x2a, 0x2e], MmxOp::Cvtpi2pd),
        (&[0xd5, 0x90, 0xc4, 0xd3, 1], MmxOp::Pinsrw),
        (&[0xd5, 0xc0, 0xc5, 0xda, 1], MmxOp::Pextrw),
        (&[0xd5, 0xc0, 0xd7, 0xda], MmxOp::Pmovmskb),
    ] {
        let i = read(DEFAULT.with_options(APX | MMX), raw);
        assert!(i.available);
        assert_eq!(i.modifiers, REX2);
        assert_eq!(
            encode_bytes(&op.build(i.profile, i.operands()).unwrap()),
            raw
        );
        assert!(!read(DEFAULT.with_options(MMX), raw).available);
    }
    let xmm16 = Register::xmm(16).unwrap().operand();
    assert!(MmxOp::Movq2dq.build(DEFAULT, &[xmm16, mm(1)]).is_err());
    assert!(
        MmxOp::Pshufb
            .build(
                DEFAULT,
                &[
                    mm(1),
                    Operand::Mem(Register::gpr(16, 64).unwrap().memory(0, 64))
                ]
            )
            .is_err()
    );
    assert!(
        MmxOp::Psllw
            .build(DEFAULT, &[mm(1), Operand::Imm(256)])
            .is_err()
    );
    assert_eq!(
        encode_bytes(&MmxOp::Maskmovq.build(DEFAULT, &[mm(2), mm(3)]).unwrap()),
        [0x0f, 0xf7, 0xd3]
    );
}

#[cfg(all(feature = "encode", feature = "format"))]
mod llvm;

#[cfg(all(feature = "encode", feature = "format"))]
#[test]
#[ignore = "Requires llvm-mc on PATH"]
fn llvm_mmx() {
    use MmxOp::*;
    use varcha_core::Syntax;
    let mut cases = Vec::new();
    for mode in [16, 32, 64] {
        let mut emit = |op, line: String| cases.push((mode, op, format!(".code{mode}\n{line}")));
        let base = match mode {
            16 => "bx+si",
            32 => "eax+ecx*4",
            _ => "r9+r12*4",
        };
        let x = if mode == 64 { "xmm13" } else { "xmm3" };
        let g = if mode == 64 { "r10d" } else { "ebp" };
        let q = format!("qword ptr [{base}+13]");
        let d = format!("dword ptr [{base}-8]");
        for op in [
            Punpcklbw, Punpcklwd, Punpckldq, Packsswb, Pcmpgtb, Pcmpgtw, Pcmpgtd, Packuswb,
            Punpckhbw, Punpckhwd, Punpckhdq, Packssdw, Pcmpeqb, Pcmpeqw, Pcmpeqd, Psrlw, Psrld,
            Psrlq, Paddq, Pmullw, Psubusb, Psubusw, Pminub, Pand, Paddusb, Paddusw, Pmaxub, Pandn,
            Pavgb, Psraw, Psrad, Pavgw, Pmulhuw, Pmulhw, Psubsb, Psubsw, Pminsw, Por, Paddsb,
            Paddsw, Pmaxsw, Pxor, Psllw, Pslld, Psllq, Pmuludq, Pmaddwd, Psadbw, Psubb, Psubw,
            Psubd, Psubq, Paddb, Paddw, Paddd, Pshufb, Phaddw, Phaddd, Phaddsw, Pmaddubsw, Phsubw,
            Phsubd, Phsubsw, Psignb, Psignw, Psignd, Pmulhrsw, Pabsb, Pabsw, Pabsd,
        ] {
            let name = format!("{op:?}").to_ascii_lowercase();
            let mem = if matches!(op, Punpcklbw | Punpcklwd | Punpckldq) {
                &d
            } else {
                &q
            };
            emit(op, format!("{name} mm2,mm3"));
            emit(op, format!("{name} mm7,{mem}"));
            if matches!(
                op,
                Psrlw | Psrld | Psrlq | Psraw | Psrad | Psllw | Pslld | Psllq
            ) {
                emit(op, format!("{name} mm4,165"));
            }
        }
        for op in [Cvtpi2ps, Cvtpi2pd] {
            let name = format!("{op:?}").to_ascii_lowercase();
            emit(op, format!("{name} {x},mm2"));
            emit(op, format!("{name} {x},{q}"));
        }
        for op in [Cvttps2pi, Cvttpd2pi, Cvtps2pi, Cvtpd2pi] {
            let name = format!("{op:?}").to_ascii_lowercase();
            let size = if matches!(op, Cvttpd2pi | Cvtpd2pi) {
                "xmmword"
            } else {
                "qword"
            };
            emit(op, format!("{name} mm3,{x}"));
            emit(op, format!("{name} mm3,{size} ptr [{base}-12]"));
        }
        for (op, line) in [
            (Movd, format!("movd mm1,{g}")),
            (Movd, format!("movd {g},mm2")),
            (Movd, format!("movd mm3,{d}")),
            (Movd, format!("movd {d},mm4")),
            (Movq, "movq mm2,mm3".to_string()),
            (Movq, format!("movq mm3,{q}")),
            (Movq, format!("movq {q},mm4")),
            (Movntq, format!("movntq {q},mm7")),
            (Pshufw, "pshufw mm4,mm5,165".to_string()),
            (Pshufw, format!("pshufw mm0,{q},165")),
            (Pinsrw, format!("pinsrw mm1,{g},3")),
            (Pinsrw, format!("pinsrw mm1,word ptr [{base}],2")),
            (Pextrw, format!("pextrw {g},mm2,1")),
            (Pmovmskb, format!("pmovmskb {g},mm1")),
            (Movq2dq, format!("movq2dq {x},mm7")),
            (Movdq2q, format!("movdq2q mm1,{x}")),
            (Maskmovq, "maskmovq mm2,mm3".to_string()),
            (Emms, "emms".to_string()),
        ] {
            emit(op, line);
        }
        if mode == 64 {
            emit(Movq, "movq mm3,r13".into());
            emit(Movq, "movq r12,mm1".into());
        }
    }
    let source: Vec<_> = cases.iter().map(|(_, _, text)| text.clone()).collect();
    let expected = llvm::assemble(&source, Syntax::Intel);
    for syntax in [Syntax::Intel, Syntax::Gas] {
        let mut lines = Vec::new();
        let mut forms = std::collections::BTreeSet::new();
        for ((mode, op, src), raw) in cases.iter().zip(&expected) {
            let p = Profile::new(Target::X86, *mode).with_options(MMX | SSSE3);
            let i = read(p, raw);
            assert!(i.available);
            let j = op
                .build(p, i.operands())
                .unwrap_or_else(|e| panic!("{src} {raw:02x?} {e:?}"));
            assert_eq!(j.code, i.code, "{src}");
            assert_eq!(j.effects, i.effects);
            assert_eq!(&encode_bytes(&j), raw, "{src}");
            forms.insert(i.code);
            let mut line = format!(".code{mode}\n");
            format(&i, syntax, &mut line).unwrap();
            lines.push(line);
        }
        let rebuilt = llvm::assemble(&lines, syntax);
        for (n, result) in rebuilt.iter().enumerate() {
            assert_eq!(
                result, &expected[n],
                "{} printed as {}",
                source[n], lines[n]
            );
        }
        // LLVM normalizes PINSRW, PEXTRW and PMOVMSKB to W=0, whereas
        // iced also has three separate W=1 encoding IDs.
        assert_eq!(forms.len(), 99);
        println!(
            "{} cases and {} forms matched LLVM MC in {syntax:?}",
            source.len(),
            forms.len()
        );
    }
}
