//! Scalar legacy and VEX forms with corresponding APX encodings.
//! Intel SDM Vol. 2, Intel XED 65b44ab (MOVRS) and LLVM MC 21.1.
use varcha_core::{Error, Instruction, Operand, Profile, Summary, Target};
use varcha_x86::{Register as R, *};

fn read(p: Profile, bytes: &[u8]) -> Instruction<'_> {
    let (i, _) = decode_fields(p, bytes, 0, true).unwrap_or_else(|e| panic!("{bytes:02x?} {e:?}"));
    assert_eq!(i.bytes, bytes);
    assert_eq!(
        decode_summary(p, bytes, 0, 7, true),
        Ok(Summary::from_instruction(&i, 7))
    );
    i
}

#[cfg(feature = "encode")]
fn bytes(i: &Instruction<'_>) -> Vec<u8> {
    let mut out = [0; 15];
    let len = encode(i, 0, &mut out).unwrap();
    assert_eq!(encode(i, 0, &mut []), Err(Error::Capacity(len)));
    out[..len].to_vec()
}

#[test]
fn legacy_and_vex_use_only_their_own_features() {
    for (hex, name, required, reads, writes, read_flags, written, cleared) in [
        ("c5f990d3", "kmovb", AVX512DQ, 2, 1, 0, 0, 0),
        ("c5f89108", "kmovw", AVX512F, 2, 1, 0, 0, 0),
        ("c5fb92d3", "kmovd", AVX512BW, 2, 1, 0, 0, 0),
        ("c4e1fb93d3", "kmovq", AVX512BW, 2, 1, 0, 0, 0),
        ("c44249e522", "cmpnexadd", CMPCCXADD, 7, 3, 0, STATUS, 0),
        ("480f38f118", "movbe", MOVBE, 2, 1, 0, 0, 0),
        ("660f38f018", "movbe", MOVBE, 2, 1, 0, 0, 0),
        ("66f2440f38f10b", "crc32", SSE42, 3, 1, 0, 0, 0),
        ("f20f38f0c4", "crc32", SSE42, 3, 1, 0, 0, 0),
        ("660f38f6c3", "adcx", ADX, 3, 1, CF, CF, 0),
        ("f3480f38f6c3", "adox", ADX, 3, 1, OF, OF, 0),
        ("0f388a23", "movrs", MOVRS, 2, 1, 0, 0, 0),
        ("66450f388b11", "movrs", MOVRS, 2, 1, 0, 0, 0),
        ("66480f38f518", "wrussq", CET_SS, 2, 1, 0, 0, 0),
        ("0f38f618", "wrssd", CET_SS, 2, 1, 0, 0, 0),
        (
            "66410f388013",
            "invept",
            VMX,
            3,
            0,
            0,
            CF | ZF,
            STATUS & !(CF | ZF),
        ),
        (
            "660f388110",
            "invvpid",
            VMX,
            3,
            0,
            0,
            CF | ZF,
            STATUS & !(CF | ZF),
        ),
        ("660f388210", "invpcid", INVPCID, 3, 0, 0, 0, 0),
        ("660f38f81424", "movdir64b", MOVDIR64B, 3, 0, 0, 0, 0),
        ("480f38f918", "movdiri", MOVDIRI, 2, 1, 0, 0, 0),
        ("67f20f38f811", "enqcmd", ENQCMD, 3, 0, 0, ZF, STATUS & !ZF),
        ("f30f38f811", "enqcmds", ENQCMD, 3, 0, 0, ZF, STATUS & !ZF),
    ] {
        let raw: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|p| u8::from_str_radix(&hex[p..p + 2], 16).unwrap())
            .collect();
        let p = DEFAULT.with_extensions_hi(0).with_options(required);
        let i = read(p, &raw);
        assert!(i.available);
        assert_eq!(i.mnemonic, name);
        assert_eq!(i.modifiers & (EVEX | REX2), 0);
        let e = i.effects;
        assert_eq!(
            (
                e.reads,
                e.writes,
                e.read,
                e.written,
                e.cleared,
                e.set,
                e.undefined
            ),
            (reads, writes, read_flags, written, cleared, 0, 0),
            "{name}"
        );
        let disabled = read(
            DEFAULT
                .with_extensions_hi(0)
                .with_options(ALL_FEATURES & !required),
            &raw,
        );
        assert!(!disabled.available);
        for n in 0..raw.len() {
            assert_eq!(
                decode_fields(p, &raw[..n], 0, true),
                Err(Error::Truncated),
                "{hex} {n}"
            );
        }
        let locked = [&[0xf0][..], &raw].concat();
        let bad = read(p, &locked);
        assert_eq!(bad.modifiers & (LOCK | INVALID_LOCK), LOCK | INVALID_LOCK);
        assert!(!bad.available);
        assert!(
            decode_fields(p.with_options(required | STRICT_ENCODING), &locked, 0, true).is_err()
        );
        #[cfg(feature = "encode")]
        {
            assert_eq!(encode(&disabled, 0, &mut []), Err(Error::Profile));
            assert_eq!(bytes(&i), raw);
            assert_eq!(bytes(&exact(&i, i.operands()).unwrap()), raw);
            assert_eq!(
                bytes(&from_code(p, i.code, i.modifiers, i.operands()).unwrap()),
                raw
            );
            assert!(encode(&bad, 0, &mut []).is_err());
        }
        #[cfg(feature = "asm")]
        {
            let selected = select(
                p,
                Mnemonic::named(name).unwrap(),
                i.operands(),
                Modifiers::NONE,
            )
            .unwrap();
            assert_eq!(bytes(&selected), raw);
            assert_eq!(selected.code, i.code);
        }
    }
}

#[test]
fn mask_kmov_w_selects_width_in_all_modes() {
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode).with_options(ALL_FEATURES);
        for (pp, name, bits) in [
            (0x78, "kmovw", 16),
            (0x79, "kmovb", 8),
            (0xf8, "kmovq", 64),
            (0xf9, "kmovd", 32),
        ] {
            let b = [0xc4, 0xe1, pp, 0x90, 0xd3];
            let i = read(p, &b);
            assert_eq!((i.mnemonic, width(&i)), (name, bits));
            assert_eq!(
                i.operands(),
                [
                    R::opmask(2).unwrap().operand(),
                    R::opmask(3).unwrap().operand()
                ]
            );
            for opcode in [0x90, 0x91] {
                let b = [0xc4, 0xe1, pp, opcode, 0x13];
                let j = read(p, &b);
                assert!(
                    matches!(j.operands[usize::from(opcode==0x90)], Operand::Mem(m) if m.width==bits)
                );
                #[cfg(feature = "encode")]
                if bits >= 32 {
                    assert_eq!(bytes(&j), b);
                } else {
                    assert_eq!(bytes(&j), [0xc5, pp | 0x80, opcode, 0x13]);
                }
            }
        }
        // W cannot select r64 outside long mode. The fork maps these
        // spellings to the dword form. The other pp fields still need W=0.
        for op in [0x92, 0x93] {
            let b = [0xc4, 0xe1, 0xfb, op, 0xd3];
            let i = read(p, &b);
            assert_eq!(i.mnemonic, if mode == 64 { "kmovq" } else { "kmovd" });
            #[cfg(feature = "encode")]
            if mode != 64 {
                assert_eq!(bytes(&i), [0xc5, 0xfb, op, 0xd3]);
            }
            assert!(decode_fields(p, &[0xc4, 0xe1, 0xf8, op, 0xd3], 0, true).is_err());
        }
    }
}

#[test]
fn operand_and_mode_limits() {
    for bad in [
        &[0xc5, 0xf9, 0x91, 0xd3][..], // kmov store needs memory
        &[0xc5, 0xf9, 0x92, 0x13],     // GPR only
        &[0xc5, 0xf9, 0x93, 0x13],
        &[0xc5, 0x79, 0x90, 0xd3],       // k8 cannot be named by R
        &[0xc5, 0xfd, 0x90, 0xd3],       // L=1
        &[0xc5, 0xf1, 0x90, 0xd3],       // nonreserved vvvv
        &[0xc4, 0xe2, 0x49, 0xe0, 0xd3], // CMPccXADD is memory-only
        &[0xc4, 0xe2, 0x4d, 0xe0, 0x13], // L=1
        &[0xc4, 0xe2, 0x48, 0xe0, 0x13], // wrong pp
        &[0x0f, 0x38, 0x8a, 0xd3],       // MOVRS
        &[0x0f, 0x38, 0xf6, 0xc0],       // WRSS
        &[0x66, 0x0f, 0x38, 0xf8, 0xc0], // MOVDIR64B
        &[0x66, 0x0f, 0x38, 0x81, 0xd3], // INVVPID
    ] {
        assert!(decode_fields(DEFAULT, bad, 0, true).is_err(), "{bad:02x?}");
    }
    for mode in [16, 32] {
        let p = Profile::new(Target::X86, mode).with_options(ALL_FEATURES);
        for raw in [
            &[0xc4, 0xe2, 0x49, 0xe0, 0x13][..],
            &[0x0f, 0x38, 0x8b, 0x13],
        ] {
            assert_eq!(decode_fields(p, raw, 0, true), Err(Error::Invalid));
        }
    }
}

#[test]
fn legacy_movbe_rejects_rep_and_requires_memory_but_preserves_the_record() {
    for mode in [16, 32, 64] {
        let p = Profile { mode, ..DEFAULT };
        let strict = p.with_options(p.options | STRICT_ENCODING);
        for op in [0xf0, 0xf1] {
            for mr in [0x00, 0xce] {
                for rep in [0, 0xf2, 0xf3] {
                    let code = [rep, 0xf, 0x38, op, mr];
                    let raw = &code[usize::from(rep == 0)..];
                    let i = read(p, raw);
                    let crc = rep == 0xf2;
                    let invalid = !crc && (rep == 0xf3 || mr >= 0xc0);
                    assert_eq!(i.mnemonic, if crc { "crc32" } else { "movbe" });
                    assert_eq!(i.available, !invalid);
                    let d = diagnostics(&i, None).unwrap();
                    assert_eq!(d.fault, invalid.then_some(Exception::InvalidOpcode));
                    assert_eq!(d.invalid_operand, !crc && mr >= 0xc0);
                    assert_eq!(decode_fields(strict, raw, 0, true).is_ok(), !invalid);
                    #[cfg(feature = "encode")]
                    if invalid {
                        assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
                    }
                }
            }
        }
        for raw in [[15, 0, 0xf1], [15, 0xb8, 0xce]] {
            assert_eq!(decode_fields(strict, &raw, 0, true), Err(Error::Invalid));
        }
    }
}

#[cfg(feature = "asm")]
#[test]
fn edited_operands_keep_the_form_or_require_a_new_selection() {
    use Mnemonic::*;
    let k = R::opmask(3).unwrap().operand();
    let m = Operand::Mem(R::RBX.memory(0, 32));
    let high = R::gpr(18, 32).unwrap().operand();
    let i = read(DEFAULT, &[0xc5, 0xfb, 0x92, 0xd3]);
    assert!(exact(&i, &[k, high]).is_err());
    assert!(exact(&i, &[k, m]).is_err());
    let j = select(DEFAULT, Kmovd, &[k, high], Modifiers::NONE).unwrap();
    assert_eq!(j.modifiers, EVEX);
    assert_eq!(read(DEFAULT, &bytes(&j)).operands(), [k, high]);
    let j = select(DEFAULT, Kmovd, &[k, m], Modifiers::NONE).unwrap();
    assert_eq!(j.modifiers, 0);
    assert_eq!(j.mnemonic, "kmovd");
    assert_ne!(j.code, i.code);
    let load = read(DEFAULT, &[0x0f, 0x38, 0xf0, 0x03]);
    let pair = [R::EAX.operand(), R::EBX.operand()];
    assert!(exact(&load, &pair).is_err());
    let rr = select(DEFAULT, Movbe, &pair, Modifiers::NONE).unwrap();
    assert_eq!(rr.modifiers, EVEX);
    assert_eq!(read(DEFAULT, &bytes(&rr)).operands(), pair);
    let crc = read(DEFAULT, &[0xf2, 0x0f, 0x38, 0xf0, 0xc4]);
    assert_eq!(crc.operands()[1], R::AH.operand());
    assert!(exact(&crc, &[R::gpr(8, 32).unwrap().operand(), R::AH.operand()]).is_err());
    let crc_low = exact(&crc, &[R::EAX.operand(), R::gpr(4, 8).unwrap().operand()]).unwrap();
    assert_eq!(bytes(&crc_low), [0xf2, 0x40, 0x0f, 0x38, 0xf0, 0xc4]);
    for n in 0..16 {
        let b = [0xc4, 0xe2, 0x49, 0xe0 + n, 0x13];
        let i = read(DEFAULT, &b);
        let cc = Condition::ALL[n as usize];
        assert_eq!(condition(&i), Some(cc));
        let j = exact(&i, &[m, R::EAX.operand(), R::ECX.operand()]).unwrap();
        assert_eq!(bytes(&j), [0xc4, 0xe2, 0x71, 0xe0 + n, 0x03]);
        assert_eq!(j.effects, i.effects);
        let k = select(
            DEFAULT,
            Cmpccxadd(cc),
            &[m, R::EAX.operand(), high],
            Modifiers::NONE,
        )
        .unwrap();
        assert_eq!(k.modifiers, EVEX);
        assert_ne!(k.code, i.code);
    }
}

#[cfg(all(feature = "asm", feature = "format"))]
mod llvm;

#[cfg(all(feature = "asm", feature = "format"))]
#[test]
#[ignore = "Requires llvm-mc on PATH with MOVRS and CMPccXADD support"]
fn llvm_counterparts() {
    use varcha_core::Syntax;
    let mut cases = Vec::new();
    for mode in [16, 32, 64] {
        let mut emit = |line: String| cases.push((mode, line));
        let base = match mode {
            16 => "bx",
            32 => "ebx",
            _ => "r11",
        };
        let address = match mode {
            16 => "bx+si",
            32 => "ebx+edx*4",
            _ => "r11+r12*4",
        };
        let reg = if mode == 64 { "r10" } else { "edx" };
        for (suffix, word) in [("b", "byte"), ("w", "word"), ("d", "dword"), ("q", "qword")] {
            for mask in ["k0", "k3", "k7"] {
                emit(format!("kmov{suffix} {mask},k5"));
                emit(format!("kmov{suffix} {mask},{word} ptr [{address}+13]"));
                emit(format!("kmov{suffix} {word} ptr [{address}+13],{mask}"));
                if mode == 64 || suffix != "q" {
                    let gpr = match (suffix, mode) {
                        ("q", _) => "r15",
                        (_, 64) => "r15d",
                        _ => "edi",
                    };
                    emit(format!("kmov{suffix} {mask},{gpr}"));
                    emit(format!("kmov{suffix} {gpr},{mask}"));
                }
            }
        }
        for op in ["invept", "invvpid", "invpcid"] {
            emit(format!("{op} {reg},xmmword ptr [{base}]"));
        }
        for op in ["movdir64b", "enqcmd", "enqcmds"] {
            for (dst, addr) in [
                ("edx", "ebx"),
                if mode == 64 {
                    ("r10", "r11")
                } else {
                    ("dx", "bx")
                },
            ] {
                emit(format!("{op} {dst},zmmword ptr [{addr}]"));
            }
        }
        for (dst, src, size) in [
            ("ax", "dx", "word"),
            ("eax", "edx", "dword"),
            ("rax", "rdx", "qword"),
        ] {
            if mode != 64 && size == "qword" {
                continue;
            }
            let mem = format!("{size} ptr [{address}+13]");
            emit(format!("movbe {dst},{mem}"));
            emit(format!("movbe {mem},{src}"));
            let crc = if size == "qword" { "rax" } else { "eax" };
            emit(format!("crc32 {crc},{src}"));
            emit(format!("crc32 {crc},{mem}"));
            if size != "word" {
                for op in ["adcx", "adox"] {
                    emit(format!("{op} {dst},{src}"));
                    emit(format!("{op} {dst},{mem}"));
                }
                let s = if size == "qword" { "q" } else { "d" };
                for op in ["wrss", "wruss"] {
                    emit(format!("{op}{s} {mem},{src}"));
                }
                emit(format!("movdiri {mem},{src}"));
            }
        }
        emit("crc32 eax,ah".into());
        if mode == 64 {
            for (dst, size) in [
                ("ah", "byte"),
                ("spl", "byte"),
                ("r10w", "word"),
                ("r10d", "dword"),
                ("r10", "qword"),
            ] {
                emit(format!("movrs {dst},{size} ptr [rbx+13]"));
            }
            emit("crc32 r9,r10b".into());
            emit("crc32 r9d,byte ptr [r10+r11*8+32]".into());
            for cc in [
                "o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le",
                "g",
            ] {
                for (s, r, v) in [("dword", "r10d", "r15d"), ("qword", "r10", "r15")] {
                    for mem in ["rbx", "r11+r12*4+13", "rsi-128", "eax+ecx*4+128"] {
                        emit(format!("cmp{cc}xadd {s} ptr [{mem}],{r},{v}"));
                    }
                }
            }
        }
    }
    let source: Vec<_> = cases
        .iter()
        .map(|(mode, line)| format!(".code{mode}\n{line}"))
        .collect();
    let expected = llvm::assemble(&source, Syntax::Intel);
    for syntax in [Syntax::Intel, Syntax::Gas] {
        let mut forms = std::collections::BTreeSet::new();
        let mut lines = Vec::new();
        for ((mode, src), raw) in cases.iter().zip(&expected) {
            let p = Profile::new(Target::X86, *mode).with_options(ALL_FEATURES & !APX);
            let i = read(p, raw);
            assert!(i.available, "{src}");
            assert_eq!(i.modifiers & (EVEX | REX2), 0);
            let op = Mnemonic::named(i.mnemonic).unwrap();
            let j = select(p, op, i.operands(), Modifiers::NONE)
                .unwrap_or_else(|e| panic!("{src} {e:?}"));
            assert_eq!(j.code, i.code, "{src}");
            assert_eq!(j.effects, i.effects);
            assert_eq!(&bytes(&j), raw, "{src}");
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
        assert_eq!(forms.len(), 92);
        println!(
            "{} cases and {} forms matched LLVM MC in {syntax:?}",
            source.len(),
            forms.len()
        );
    }
}
