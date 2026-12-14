use varcha_core::{Error, Instruction, Operand, Profile, Summary, Target};
use varcha_x86::*;

fn profile(mode: u32) -> Profile {
    Profile::new(Target::X86, mode)
        .with_options(ALL_FEATURES)
        .with_extensions(ALL_EXTENSIONS)
}

fn read(p: Profile, raw: &[u8]) -> Instruction<'_> {
    let (i, _) = decode_fields(p, raw, 0, true).unwrap_or_else(|e| panic!("{raw:02x?}: {e:?}"));
    assert_eq!(i.bytes, raw);
    assert_eq!(
        decode_summary(p, raw, 0, 9, true),
        Ok(Summary::from_instruction(&i, 9))
    );
    i
}

fn strict(p: Profile) -> Profile {
    p.with_options(p.options | STRICT_ENCODING)
}

fn invalid(p: Profile, raw: &[u8]) {
    let i = read(p, raw);
    assert!(!i.available);
    assert_eq!(
        diagnostics(&i, None).unwrap().fault,
        Some(Exception::InvalidOpcode)
    );
    assert_eq!(
        decode_fields(strict(p), raw, 0, true).unwrap_err(),
        Error::Invalid
    );
    #[cfg(feature = "encode")]
    {
        let mut out = [0x55; 15];
        assert_eq!(encode(&i, 0, &mut out), Err(Error::Profile));
        assert_eq!(out, [0x55; 15]);
    }
}

#[cfg(feature = "encode")]
fn bytes(i: &Instruction<'_>) -> Vec<u8> {
    let mut out = [0; 15];
    let len = encode(i, i.ip, &mut out).unwrap();
    let mut short = [0xaa; 15];
    assert_eq!(
        encode(i, i.ip, &mut short[..len - 1]),
        Err(Error::Capacity(len))
    );
    assert_eq!(short, [0xaa; 15]);
    out[..len].to_vec()
}

#[test]
fn suffix_space_and_operand_dependencies() {
    for mode in [16, 32, 64] {
        let p = profile(mode);
        let mut valid = 0;
        for tail in 0..=255 {
            let raw = [0x0f, 0x0f, 0xcd, tail];
            let i = read(p, &raw);
            let Some(&(op, _, name)) = D3NowOp::ALL.iter().find(|t| t.1 == tail) else {
                invalid(p, &raw);
                assert!(d3now_op(&i).is_none());
                assert_eq!(i.operands[2], Operand::Imm(tail.into()));
                assert_eq!(i.effects, varcha_core::Effects::default());
                continue;
            };
            assert_eq!(i.mnemonic, name);
            assert_eq!(d3now_op(&i), Some(op));
            assert_eq!(
                i.operands(),
                &[
                    Register::mm(1).unwrap().operand(),
                    Register::mm(5).unwrap().operand()
                ]
            );
            assert_eq!(i.effects.writes, 1);
            let unary = matches!(
                tail,
                0x0c | 0x0d | 0x1c | 0x1d | 0x86 | 0x87 | 0x96 | 0x97 | 0xbb
            );
            assert_eq!(i.effects.reads, if unary { 2 } else { 3 });
            if matches!(tail, 0x86 | 0x87) && mode == 64 {
                invalid(p, &raw);
                assert!(diagnostics(&i, None).unwrap().invalid_mode);
                continue;
            }
            valid += 1;
            assert!(read(strict(p), &raw).available);
            assert!(!read(p.with_extensions(!op.extensions() & ALL_EXTENSIONS), &raw).available);
            assert!(read(p.with_extensions(op.extensions()), &raw).available);
            #[cfg(feature = "encode")]
            {
                assert_eq!(bytes(&op.build(p, i.operands()).unwrap()), raw);
                assert_eq!(bytes(&exact(&i, i.operands()).unwrap()), raw);
                assert!(
                    op.build(p, &[Register::EAX.operand(), i.operands[1]])
                        .is_err()
                );
                assert!(
                    op.build(
                        p,
                        &[i.operands[0], Operand::Mem(Register::EAX.memory(0, 32))]
                    )
                    .is_err()
                );
            }
        }
        assert_eq!(valid, if mode == 64 { 24 } else { 26 });
        let femms = read(p, &[15, 14]);
        assert!(femms.available && femms.operands().is_empty());
        assert!(!read(p.with_extensions(D3NOWEXT), &[15, 14]).available);
        invalid(p, &[0xf0, 15, 14]);
        invalid(p, &[0xf0, 15, 15, 0x08, 0x9e]);
    }
}

#[test]
fn suffix_after_displacement_counts_toward_pc_and_length() {
    let raw = [0x4f, 15, 15, 0x0d, 1, 0, 0, 0, 0x9e];
    for n in 0..raw.len() {
        assert_eq!(
            decode_fields(DEFAULT, &raw[..n], 0, true).unwrap_err(),
            Error::Truncated
        );
        assert!(matches!(
            decode_summary(DEFAULT, &raw[..n], 0, 0, false),
            Err(Error::NeedMore(_))
        ));
    }
    let (i, fields) = decode_fields(DEFAULT, &raw, 0x1000, true).unwrap();
    assert_eq!(i.mnemonic, "pfadd");
    assert_eq!(fields.modrm, Some(3));
    assert_eq!(fields.displacement, Some(Span { offset: 4, len: 4 }));
    assert!(fields.immediate.is_none() && fields.immediate2.is_none());
    let Operand::Mem(m) = i.operands[1] else {
        panic!()
    };
    assert_eq!((m.width, m.target), (64, Some(0x100a)));
    let mut maximal = vec![0x66; 7];
    maximal.extend_from_slice(&raw[1..]);
    assert!(read(DEFAULT, &maximal).available);
    maximal.insert(0, 0x66);
    assert_eq!(
        decode_fields(DEFAULT, &maximal, 0, false).unwrap_err(),
        Error::Invalid
    );
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 15];
        let (n, f) = encode_fields(&i, 0x1003, &mut out).unwrap();
        assert_eq!(&out[..n], &[15, 15, 13, 255, 255, 255, 255, 0x9e]);
        assert_eq!(f.displacement, Some(Span { offset: 3, len: 4 }));
        assert_eq!(f.immediate, None);
        let edited = exact(&i, &[i.operands[0], Register::mm(7).unwrap().operand()]).unwrap();
        assert_eq!(bytes(&edited), [15, 15, 0xcf, 0x9e]);
        let sib = [0x43, 15, 15, 0x4c, 0x88, 0x80, 0x9e];
        assert_eq!(bytes(&read(DEFAULT, &sib)), sib);
    }
}

#[test]
fn partial_decode_aliases_and_implicit_address_modes() {
    let mut valid = 0;
    for mode in [16, 32, 64] {
        let p = profile(mode);
        for address in [false, true] {
            let bits = if address {
                if mode == 32 { 16 } else { 32 }
            } else {
                mode as u8
            };
            for map in [0xa6, 0xa7] {
                for mr in 0xc0..=0xff {
                    for rep in [0, 0xf2, 0xf3] {
                        let mut raw = Vec::new();
                        if address {
                            raw.push(0x67);
                        }
                        if rep != 0 {
                            raw.push(rep);
                        }
                        raw.extend_from_slice(&[0x0f, map, mr]);
                        let i = read(p, &raw);
                        let info = padlock_info(&i).unwrap();
                        let group = mr & 0xf8;
                        assert!(i.operands().is_empty());
                        assert_eq!(info.address_bits, bits);
                        if (rep, map, mr) != (0xf2, 0xa6, 0xc0)
                            && ((rep != 0xf3 && (map, group) != (0xa7, 0xc0))
                                || ((map, group) == (0xa6, 0xc0) && bits != 32))
                        {
                            invalid(p, &raw);
                            assert_eq!(info.access, None);
                            continue;
                        }
                        valid += 1;
                        assert!(read(strict(p), &raw).available);
                        assert!(info.access.is_some());
                        assert!(
                            !read(
                                p.with_extensions(ALL_EXTENSIONS & !info.op.extensions()),
                                &raw
                            )
                            .available
                        );
                        assert!(read(p.with_extensions(info.op.extensions()), &raw).available);
                        #[cfg(feature = "encode")]
                        {
                            let mut canonical = raw.clone();
                            *canonical.last_mut().unwrap() = group;
                            assert_eq!(bytes(&i), canonical);
                            assert_eq!(bytes(&info.op.build(p, i.modifiers).unwrap()), canonical);
                            let mut edited = i;
                            edited.modifiers ^= ADDR_OVERRIDE;
                            assert!(encode(&edited, 0, &mut [0; 15]).is_err());
                        }
                    }
                }
            }
        }
    }
    assert_eq!(valid, 846);
    invalid(DEFAULT, &[0xf0, 0xf3, 0x0f, 0xa6, 0xc8]);
    assert_eq!(
        decode_fields(DEFAULT, &[15, 0xa6, 0], 0, true).unwrap_err(),
        Error::Unsupported
    );
}

#[test]
fn presence_and_enable_bits_are_distinct() {
    let via = PadLockModel::Via;
    let zx = PadLockModel::Zhaoxin;
    assert_eq!(PadLockModel::Union.features(u32::MAX), None);
    for (model, bit, extension) in [
        (via, 2, PADLOCK_RNG),
        (via, 6, PADLOCK_ACE),
        (via, 8, PADLOCK_ACE2),
        (via, 10, PADLOCK_PHE),
        (via, 12, PADLOCK_PMM),
        (zx, 0, GMI_SM2),
        (zx, 4, PADLOCK_GMI),
        (zx, 6, PADLOCK_ACE | PADLOCK_ACE2),
        (zx, 22, PADLOCK_RNG2),
        (zx, 25, PADLOCK_PHE2),
        (zx, 27, PADLOCK_PMM2),
    ] {
        for field in 0..4 {
            let f = model.features(field << bit).unwrap();
            assert_eq!(f.present, if field & 1 != 0 { extension } else { 0 });
            assert_eq!(f.enabled, if field == 3 { extension } else { 0 });
        }
    }
    let ctr = [0xf3, 15, 0xa7, 0xd8];
    assert!(
        !read(
            DEFAULT.with_extensions(via.features(0xc0).unwrap().enabled),
            &ctr
        )
        .available
    );
    assert!(
        read(
            DEFAULT.with_extensions(zx.features(0xc0).unwrap().enabled),
            &ctr
        )
        .available
    );
}

#[test]
fn padlock_access_sets_include_only_relevant_gprs() {
    let get = |raw: &[u8]| padlock_info(&read(DEFAULT, raw)).unwrap().access.unwrap();
    let once = get(&[15, 0xa7, 0xc0]);
    assert_eq!(
        once,
        PadLockAccess {
            gpr_read: 0x84,
            gpr_written: 0x85,
            memory_read: 0,
            memory_written: 0x80
        }
    );
    let rep = get(&[0xf3, 15, 0xa7, 0xc0]);
    assert_eq!((rep.gpr_read, rep.gpr_written), (0x86, 0x87));
    assert_eq!(rep, get(&[0xf2, 15, 0xa7, 0xc7]));
    let sha = get(&[0xf3, 15, 0xa6, 0xe0]);
    assert_eq!(
        sha,
        PadLockAccess {
            gpr_read: 0xc2,
            gpr_written: 0x42,
            memory_read: 0xc0,
            memory_written: 0x80
        }
    );
    assert_eq!(sha, get(&[0xf3, 15, 0xa6, 0xd8]));
    assert_eq!(get(&[0xf3, 15, 0xa6, 0xe8]).gpr_read, 0xcb);
    let ecb = get(&[0xf3, 15, 0xa7, 0xc8]);
    assert_eq!((ecb.memory_read, ecb.memory_written), (0x4c, 0x80));
    let cbc = get(&[0xf3, 15, 0xa7, 0xd0]);
    assert_eq!((cbc.memory_read, cbc.memory_written), (0x4d, 0x81));
    assert_eq!(cbc.gpr_written, 0xc3);
    for mr in [0xd0, 0xe0] {
        let raw = [0xf3, 15, 0xa7, mr];
        let i = read(DEFAULT, &raw);
        assert_eq!(
            padlock_info_for(&i, PadLockModel::Via)
                .unwrap()
                .access
                .unwrap()
                .gpr_written,
            0xc3
        );
        assert_eq!(
            padlock_info_for(&i, PadLockModel::Zhaoxin)
                .unwrap()
                .access
                .unwrap()
                .gpr_written,
            0xc2
        );
    }
    let sm2 = get(&[0xf2, 15, 0xa6, 0xc0]);
    assert_eq!(
        (
            sm2.gpr_read,
            sm2.gpr_written,
            sm2.memory_read,
            sm2.memory_written
        ),
        (0xcf, 0x87, 0xc9, 0xc0)
    );
    assert_eq!(get(&[0xf3, 15, 0xa7, 0xf0]).memory_written, 0x84);
}

#[cfg(all(feature = "encode", feature = "format"))]
mod llvm;

#[cfg(all(feature = "encode", feature = "format"))]
#[test]
#[ignore = "Requires llvm-mc"]
fn llvm_vendor_register_and_memory_forms() {
    use varcha_core::Syntax;
    let mut cases = Vec::new();
    for mode in [16, 32, 64] {
        let address = match mode {
            16 => "bx+si",
            32 => "eax+ecx*4",
            _ => "r12+r9*4",
        };
        for (op, _, name) in D3NowOp::ALL {
            if op.extensions() == CYRIX_D3NOW {
                continue;
            }
            cases.push((mode, format!("{name} mm2,mm4")));
            cases.push((mode, format!("{name} mm2,qword ptr [{address}+8]")));
        }
        for name in [
            "femms",
            "xstore",
            "rep xstore",
            "rep xsha1",
            "rep xsha256",
            "rep xcryptecb",
            "rep xcryptcbc",
            "rep xcryptctr",
            "rep xcryptcfb",
            "rep xcryptofb",
        ] {
            cases.push((mode, name.to_string()));
        }
    }
    cases.push((32, "rep montmul".into()));
    let lines = cases
        .iter()
        .map(|(mode, line)| format!(".code{mode}\n{line}"))
        .collect::<Vec<_>>();
    let expected = llvm::assemble(&lines, Syntax::Intel);
    for syntax in [Syntax::Intel, Syntax::Gas] {
        let mut rendered = Vec::new();
        for ((mode, _), raw) in cases.iter().zip(&expected) {
            let i = read(strict(profile(*mode)), raw);
            assert_eq!(bytes(&i), *raw);
            let mut line = format!(".code{mode}\n");
            format(&i, syntax, &mut line).unwrap();
            rendered.push(line);
        }
        assert_eq!(llvm::assemble(&rendered, syntax), expected);
        println!("{} cases matched LLVM in {syntax:?}", rendered.len());
    }
}
