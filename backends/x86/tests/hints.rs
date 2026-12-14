//! Independent encodings from LLVM MC 21.1; documented fallback and
//! reserved cases follow Intel SDM revision 090 and AMD APM volume 3.
use varcha_core::*;
use varcha_x86::*;

fn read(p: Profile, b: &[u8]) -> Instruction<'_> {
    let (i, _) = decode_fields(p, b, 0x1000, true).unwrap_or_else(|e| panic!("{b:02x?}: {e:?}"));
    assert_eq!(i.bytes, b);
    i
}

#[cfg(feature = "encode")]
fn encoded(i: &Instruction<'_>) -> Vec<u8> {
    let mut out = [0; 15];
    let len = encode(i, i.ip, &mut out).unwrap_or_else(|e| panic!("{i:?} {e:?}"));
    assert_eq!(encode(i, i.ip, &mut []), Err(Error::Capacity(len)));
    out[..len].to_vec()
}

#[test]
fn assigned_instructions() {
    for &(b, name) in &[
        (&[0x43u8, 15, 13, 0x44, 0x51, 16][..], "prefetch"),
        (&[0x43, 15, 13, 0x4c, 0x51, 16], "prefetchw"),
        (&[0x43, 15, 13, 0x54, 0x51, 16], "prefetchwt1"),
        (&[0x43, 15, 24, 0x44, 0x51, 16], "prefetchnta"),
        (&[0x43, 15, 24, 0x4c, 0x51, 16], "prefetcht0"),
        (&[0x43, 15, 24, 0x54, 0x51, 16], "prefetcht1"),
        (&[0x43, 15, 24, 0x5c, 0x51, 16], "prefetcht2"),
        (&[0x43, 15, 24, 0x64, 0x51, 16], "prefetchrst2"),
        (&[0xf3, 0x48, 15, 30, 0xf8], "ibhf"),
        (&[15, 24, 0x3d, 32, 0, 0, 0], "prefetchit0"),
        (&[15, 24, 0x35, 32, 0, 0, 0], "prefetchit1"),
        (&[0x43, 15, 28, 0x44, 0x51, 16], "cldemote"),
        (&[0xf3, 0x41, 15, 30, 0xc9], "rdsspd"),
        (&[0xf3, 0x49, 15, 30, 0xc9], "rdsspq"),
        (&[0xf3, 15, 30, 0xfb], "endbr32"),
        (&[0xf3, 15, 30, 0xfa], "endbr64"),
        (&[0x43, 15, 31, 0x44, 0x51, 16], "nop"),
        (&[0x49, 15, 31, 0xc1], "nop"),
    ] {
        let i = read(DEFAULT, b);
        assert!(i.available);
        assert_eq!(name, i.mnemonic);
        assert_eq!(hint_status(&i), Some(HintStatus::Defined));
        assert_eq!(
            i.effects,
            Effects {
                writes: u8::from(name.starts_with("rdssp")),
                ..Effects::default()
            }
        );
        for end in 0..b.len() {
            assert_eq!(
                decode_fields(DEFAULT, &b[..end], 0, true),
                Err(Error::Truncated)
            );
            assert!(matches!(
                decode_fields(DEFAULT, &b[..end], 0, false),
                Err(Error::NeedMore(_))
            ));
        }
        #[cfg(feature = "encode")]
        assert_eq!(encoded(&i), b);
        #[cfg(feature = "asm")]
        {
            let j = select(
                DEFAULT,
                Mnemonic::named(name).unwrap(),
                i.operands(),
                Modifiers::NONE,
            )
            .unwrap();
            assert_eq!(j.code, i.code);
            assert_eq!(j.effects, i.effects);
        }
    }
}

#[test]
fn p5_repeat_and_ignored_prefixes() {
    // Intel XED tests-base 187–216, including both orders of conflicting
    // prefixes. Canonicalization uses the semantic condition and one REP.
    for mode in [16, 32] {
        let standard = Profile::new(Target::X86, mode);
        let p5 = standard.with_extensions_hi(P5_REP);
        for prefix in [&[][..], &[0xf2], &[0xf3], &[0xf2, 0xf3], &[0xf3, 0xf2]] {
            for profile in [p5, standard] {
                let rep = if profile == p5 {
                    prefix.first()
                } else {
                    prefix.last()
                };
                let hint = match rep {
                    Some(0xf2) => HINT_F2,
                    Some(0xf3) => HINT_F3,
                    _ => 0,
                };
                for op in [0xa7, 0xe0, 0xe1, 0xe2, 0xe3] {
                    let mut data = prefix.to_vec();
                    data.push(op);
                    if op != 0xa7 {
                        data.push(0xaa);
                    }
                    let i = read(profile, &data);
                    assert_eq!(i.modifiers & (HINT_F2 | HINT_F3), hint);
                    if matches!(op, 0xe0 | 0xe1) {
                        let eq = if profile == p5 && rep.is_some() {
                            hint == HINT_F3
                        } else {
                            op == 0xe1
                        };
                        assert_eq!(i.mnemonic, if eq { "loope" } else { "loopne" });
                        assert_eq!(i.effects.read, ZF);
                    }
                    #[cfg(feature = "encode")]
                    {
                        let out = encoded(&i);
                        let j = read(profile, &out);
                        assert_eq!(
                            (i.code, i.operands, i.modifiers),
                            (j.code, j.operands, j.modifiers)
                        );
                        assert_eq!(data.len() - out.len(), usize::from(prefix.len() == 2));
                        if profile == standard
                            && matches!((op, hint), (0xe0, HINT_F3) | (0xe1, HINT_F2))
                        {
                            let mut edit = i;
                            edit.profile = p5;
                            assert_eq!(encode(&edit, edit.ip, &mut [0; 15]), Err(Error::Operand));
                        }
                    }
                }
            }
        }
    }
    assert_eq!(
        decode_fields(DEFAULT.with_extensions_hi(P5_REP), &[0x90], 0, true),
        Err(Error::Profile)
    );
    for (bytes, name) in [
        (&[0xf3, 0x91][..], "xchg"),
        (&[0xf2, 0x90], "nop"),
        (
            &[
                0xf3, 0xf2, 0x67, 0x66, 0x2e, 0x64, 0x65, 0x36, 0x3e, 0x26, 0xc0, 0, 0xff,
            ],
            "rol",
        ),
        (
            &[
                0xf3, 0xf2, 0x67, 0x66, 0x2e, 0x64, 0x65, 0x36, 0x3e, 0x26, 0xd0, 0,
            ],
            "rol",
        ),
    ] {
        let i = read(DEFAULT, bytes);
        assert_eq!(i.mnemonic, name);
        if name == "rol" {
            assert_eq!(i.modifiers, HINT_F2 | ADDR_OVERRIDE | 0x6500);
        }
        #[cfg(feature = "encode")]
        {
            let out = encoded(&i);
            let j = read(DEFAULT, &out);
            assert_eq!(
                (i.code, i.operands, i.modifiers),
                (j.code, j.operands, j.modifiers)
            );
        }
    }
}

#[test]
fn profile_selected_wide_nop_aliases() {
    // Intel XED tests-base 555 to 558, including a neighboring wide NOP.
    let b = [0xf3, 0x48, 0x0f, 0x1e, 0xf8];
    let p = DEFAULT.with_extensions_hi(DEFAULT.extensions_hi & !IBHF);
    for (profile, raw) in [
        (p, b),
        (DEFAULT, [0xf3, 0x41, 15, 30, 0xfc]),
        (DEFAULT, [0xf3, 0x40, 15, 30, 0xf8]),
        (DEFAULT, [0xf2, 0x48, 15, 30, 0xf8]),
        (DEFAULT, [0xf3, 0x48, 15, 30, 0xf9]),
    ] {
        let i = read(profile, &raw);
        assert_eq!(i.mnemonic, "reservednop");
        assert_eq!(i.operands().len(), 2);
        #[cfg(feature = "encode")]
        {
            let bytes = encoded(&i);
            assert_eq!(read(profile, &bytes).operands(), i.operands());
        }
    }
    let raw = [15, 24, 0x23];
    for mode in [16, 32, 64] {
        let plain = Profile::new(Target::X86, mode);
        let enabled = plain.with_options(MOVRS);
        assert_eq!(read(enabled, &raw).mnemonic, "prefetchrst2");
        assert_eq!(read(plain, &raw).mnemonic, "reservednop");
        assert_eq!(
            read(enabled.with_extensions_hi(FORCE_RESERVED_NOP), &raw).mnemonic,
            "reservednop"
        );
        assert_eq!(read(enabled, &[15, 24, 0xe3]).mnemonic, "reservednop");
        #[cfg(feature = "encode")]
        {
            let mut r = read(plain, &raw);
            r.profile = enabled;
            assert!(encode(&r, 0, &mut [0; 15]).is_err());
        }
    }
    #[cfg(feature = "encode")]
    {
        let mut i = read(p, &b);
        i.profile = DEFAULT;
        assert_eq!(encode(&i, 0, &mut [0; 15]), Err(Error::Operand));
        let mut i = read(DEFAULT, &b);
        i.profile = p;
        assert_eq!(encode(&i, 0, &mut [0; 15]), Err(Error::Profile));
    }
}

#[test]
fn all_modrm_fields_preserve_the_selected_form() {
    let mut count = 0;
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode).with_options(ALL_FEATURES);
        let strict = p.with_options(ALL_FEATURES | STRICT_ENCODING);
        for prefix in [None, Some(0x66), Some(0x67), Some(0xf2), Some(0xf3)] {
            for op in [13, 24, 25, 26, 27, 28, 29, 30, 31] {
                for mr in 0..=255u8 {
                    let mut raw = [0; 15];
                    let start = usize::from(prefix.is_some());
                    raw[0] = prefix.unwrap_or(0);
                    raw[start..start + 3].copy_from_slice(&[15, op, mr]);
                    let (i, fields) = decode_fields(p, &raw, 0, true)
                        .unwrap_or_else(|e| panic!("{mode} {raw:02x?}: {e:?}"));
                    assert_eq!(fields.modrm, Some(start as u8 + 2));
                    let status = hint_status(&i).unwrap();
                    let strict_result = decode_fields(strict, &raw, 0, true);
                    match status {
                        HintStatus::Defined | HintStatus::Inactive => {
                            assert_eq!(strict_result.unwrap().0.code, i.code);
                        }
                        HintStatus::Reserved | HintStatus::InvalidOperand => {
                            assert_eq!(strict_result, Err(Error::Invalid));
                        }
                    }
                    assert_eq!(i.available, status != HintStatus::InvalidOperand);
                    assert_eq!(status == HintStatus::InvalidOperand, op == 13 && mr >= 0xc0);
                    #[cfg(feature = "encode")]
                    if i.available {
                        let j = from_code(p, i.code, i.modifiers, i.operands())
                            .unwrap_or_else(|e| panic!("{mode} {raw:02x?}: {e:?}"));
                        let out = encoded(&j);
                        let (k, _) = decode_fields(p, &out, 0, true).unwrap();
                        assert_eq!(
                            (k.code, k.modifiers, k.operands, k.effects),
                            (i.code, i.modifiers, i.operands, i.effects),
                            "{raw:02x?}"
                        );
                    } else {
                        assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
                    }
                    count += 1;
                }
            }
        }
    }
    assert_eq!(count, 34560);
}

#[test]
fn amd_prefetch_aliases_and_invalid_registers() {
    let amd = DEFAULT.with_options(PREFETCHW | AMD_PREFETCH | STRICT_ENCODING);
    for group in 0..8 {
        let b = [15, 13, group << 3];
        let generic = read(DEFAULT, &b);
        assert_eq!(
            generic.mnemonic,
            match group {
                1 | 3 => "prefetchw",
                2 => "prefetchwt1",
                _ => "prefetch",
            }
        );
        let status = if group >= 3 {
            HintStatus::Reserved
        } else {
            HintStatus::Defined
        };
        assert_eq!(hint_status(&generic), Some(status));
        let alias = read(amd, &b);
        assert_eq!(
            alias.mnemonic,
            if group == 1 { "prefetchw" } else { "prefetch" }
        );
        assert_eq!(hint_status(&alias), Some(HintStatus::Defined));
        assert!(alias.available);
        assert_eq!(alias.code == generic.code, group < 2);
        #[cfg(feature = "encode")]
        assert_eq!(encoded(&alias), b);
        let reg = [15, 13, 0xc0 | group << 3];
        let bad = read(DEFAULT, &reg);
        assert!(!bad.available);
        assert_eq!(hint_status(&bad), Some(HintStatus::InvalidOperand));
        assert_eq!(decode_fields(amd, &reg, 0, true), Err(Error::Invalid));
    }
    assert!(!read(DEFAULT.with_options(PREFETCHW), &[15, 13, 16]).available);
    assert!(!read(DEFAULT.with_options(PREFETCHWT1), &[15, 13, 8]).available);
}

#[test]
fn inactive_hints_and_cet_overlaps() {
    let minimal = DEFAULT.with_options(0);
    for b in [
        &[15, 28, 0][..],
        &[0xf3, 15, 30, 0xc9],
        &[15, 24, 0x35, 0, 0, 0, 0],
    ] {
        let i = read(minimal, b);
        assert_eq!(hint_status(&i), Some(HintStatus::Inactive));
        assert!(i.available);
        assert_eq!(i.effects, Effects::default());
        assert_eq!(hint_status(&read(DEFAULT, b)), Some(HintStatus::Defined));
    }
    for b in [&[15, 24, 0x38][..], &[0x67, 15, 24, 0x3d, 0, 0, 0, 0]] {
        assert_eq!(hint_status(&read(DEFAULT, b)), Some(HintStatus::Inactive));
    }
    for b in [
        &[15, 24, 0xc0][..],
        &[0xf3, 15, 28, 0],
        &[0x66, 15, 28, 0],
        &[0x66, 15, 30, 0xfa],
        &[15, 31, 8],
        &[15, 25, 0],
        &[15, 29, 0],
    ] {
        let i = read(DEFAULT, b);
        assert_eq!(
            (i.mnemonic, hint_status(&i)),
            ("reservednop", Some(HintStatus::Reserved))
        );
        assert_eq!(i.effects, Effects::default());
        #[cfg(feature = "encode")]
        assert_eq!(encoded(&i), b);
    }
    let i = read(DEFAULT, &[0xf3, 0x4f, 15, 30, 0xfa]);
    assert_eq!(i.mnemonic, "endbr64");
    #[cfg(feature = "encode")]
    assert_eq!(encoded(&i), [0xf3, 15, 30, 0xfa]);
}

#[test]
fn hle_selection_uses_last_prefix_and_a_memory_destination() {
    for &(b, kind, label) in &[
        (
            &[0xf2u8, 0xf0, 1, 8][..],
            Some(Hle::Xacquire),
            "xacquire lock add dword ptr [rax], ecx",
        ),
        (
            &[0xf0, 0xf3, 1, 8],
            Some(Hle::Xrelease),
            "xrelease lock add dword ptr [rax], ecx",
        ),
        (
            &[0xf2, 0xf0, 0xf3, 1, 8],
            Some(Hle::Xrelease),
            "xrelease lock add dword ptr [rax], ecx",
        ),
        (
            &[0xf3, 0xf2, 0x87, 8],
            Some(Hle::Xacquire),
            "xacquire xchg dword ptr [rax], ecx",
        ),
        (
            &[0xf3, 0x89, 8],
            Some(Hle::Xrelease),
            "xrelease mov dword ptr [rax], ecx",
        ),
        (
            &[0xf3, 0xc6, 0, 1],
            Some(Hle::Xrelease),
            "xrelease mov byte ptr [rax], 1",
        ),
        (&[0xf2, 0x89, 8], None, "repne mov dword ptr [rax], ecx"),
        (&[0xf3, 1, 8], None, "rep add dword ptr [rax], ecx"),
        (&[0xf3, 0x87, 0xc8], None, "rep xchg eax, ecx"),
    ] {
        let i = read(DEFAULT, b);
        assert!(i.available, "{label}");
        assert_eq!(hle(&i), kind, "{label}");
        assert_eq!(hint_status(&i), None);
        #[cfg(feature = "format")]
        {
            let mut s = String::new();
            format(&i, Syntax::Intel, &mut s).unwrap();
            assert_eq!(s, label);
        }
        #[cfg(feature = "encode")]
        {
            let out = encoded(&i);
            let j = read(DEFAULT, &out);
            assert_eq!(
                (j.code, j.modifiers, j.effects, hle(&j)),
                (i.code, i.modifiers, i.effects, kind)
            );
        }
    }
    let invalid = read(DEFAULT, &[0xf3, 0xf0, 1, 0xc8]);
    assert_eq!(hle(&invalid), None);
    assert!(!invalid.available);
    assert_eq!(invalid.modifiers & INVALID_LOCK, INVALID_LOCK);
    let add = read(DEFAULT, &[0xf0, 0x66, 0x67, 0xf3, 0xf2, 1, 24]);
    assert_eq!(add.modifiers, LOCK | HINT_F2 | ADDR_OVERRIDE);
    #[cfg(feature = "encode")]
    assert_eq!(encoded(&add), [0xf0, 0x66, 0x67, 0xf2, 1, 24]);
}

#[cfg(feature = "asm")]
#[test]
fn typed_hle_and_hint_edits_are_checked() {
    use Mnemonic::*;
    let m = Operand::Mem(Register::RAX.memory(0, 32));
    let args = [m, Register::ECX.operand()];
    let lock = Modifiers::LOCK;
    let a = Modifiers::XACQUIRE;
    let r = Modifiers::XRELEASE;
    for (op, mods, kind) in [
        (Add, lock | a, Hle::Xacquire),
        (Xadd, lock | r, Hle::Xrelease),
        (Mov, r, Hle::Xrelease),
        (Xchg, a, Hle::Xacquire),
    ] {
        let i = select(DEFAULT, op, &args, mods).unwrap();
        assert_eq!(hle(&read(DEFAULT, &encoded(&i))), Some(kind));
    }
    for (op, mods) in [(Add, a), (Mov, a), (Mov, r | a), (Xadd, r), (Cmp, a | lock)] {
        assert!(select(DEFAULT, op, &args, mods).is_err());
    }
    assert!(select(DEFAULT, Mov, &[Register::EAX.operand(), m], r).is_err());
    let reserved = read(DEFAULT, &[15, 31, 8]);
    assert!(exact(&reserved, &[m, Register::EAX.operand()]).is_err()); // would become /0
    let mut prefetch = read(DEFAULT, &[15, 13, 8]);
    prefetch.operands[0] = Register::AL.operand();
    assert_eq!(encode(&prefetch, 0, &mut []), Err(Error::Operand));
    let mut rdssp = read(DEFAULT, &[0xf3, 15, 30, 0xc8]);
    rdssp.operands[0] = m;
    assert_eq!(encode(&rdssp, 0, &mut []), Err(Error::Operand));
    let wide = select(DEFAULT, Nop, &[m], Modifiers::NONE).unwrap();
    assert_eq!(encoded(&wide), [15, 31, 0]);
    assert!(select(DEFAULT, Prefetchw, &[m], Modifiers::NONE).is_err());
}

#[test]
fn prefix_and_address_boundaries() {
    let b = [
        0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0,
    ];
    let (i, f) = decode_fields(DEFAULT, &b, 0, true).unwrap();
    assert_eq!((i.mnemonic, i.advance), ("nop", 15));
    assert_eq!(f.prefixes.len, 7);
    assert_eq!(f.sib, Some(10));
    assert_eq!(f.displacement, Some(Span { offset: 11, len: 4 }));
    for n in 0..b.len() {
        assert_eq!(
            decode_fields(DEFAULT, &b[..n], 0, true),
            Err(Error::Truncated)
        );
    }
    let mut too_long = [0x66; 16];
    too_long[1..].copy_from_slice(&b);
    assert_eq!(
        decode_fields(DEFAULT, &too_long, 0, false),
        Err(Error::Invalid)
    );
    let mixed = read(DEFAULT, &[0x66, 0xf2, 0x48, 15, 28, 8]);
    assert_eq!(mixed.modifiers, HINT_66 | HINT_F2);
    assert_eq!(mixed.mnemonic, "reservednop");
    #[cfg(feature = "encode")]
    {
        assert_eq!(encoded(&mixed), mixed.bytes);
        let rip = read(DEFAULT, &[15, 24, 0x3d, 7, 0, 0, 0]);
        let mut out = [0; 7];
        assert_eq!(encode(&rip, 0x1007, &mut out), Ok(7));
        assert_eq!(out, [15, 24, 0x3d, 0, 0, 0, 0]);
    }
}
