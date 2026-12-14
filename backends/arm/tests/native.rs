#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use varcha_arm::*;
#[cfg(feature = "encode")]
#[test]
#[cfg(feature = "wip-arm32")]
fn move_complete_predicate_groups() {
    for (p, bytes) in [
        (THUMB, &[0x14, 0xbf, 8, 0x46, 0x41, 0xf2, 0x34, 0x23][..]),
        (
            THUMB.with_options(MVE | M_PROFILE),
            &[
                0x71, 0xfe, 0x4d, 0x8f, 0x22, 0xef, 0x44, 8, 0x2a, 0xff, 0x4e, 0x48,
            ],
        ),
    ] {
        let (head, state) = decode(p, bytes, 0, State::default(), true).unwrap();
        let start = head.bytes.len();
        let (first, state) = decode(p, &bytes[start..], start as u64, state, true).unwrap();
        let end = start + first.bytes.len();
        let (last, _) = decode(p, &bytes[end..], end as u64, state, true).unwrap();
        let mut out = [0xaa; 12];
        assert_eq!(
            encode_group(&[head, first], 0x1000, &mut out),
            Err(Error::Context)
        );
        assert_eq!(
            encode_group(&[head, last, first], 0x1000, &mut out),
            Err(Error::Context)
        );
        assert_eq!(out, [0xaa; 12]);
        assert_eq!(check_move(&head), Err(Error::Context));
        assert_eq!(
            encode_group(&[head, first, last], 0x1000, &mut out),
            Ok(bytes.len())
        );
        assert_eq!(&out[..bytes.len()], bytes)
    }
}
#[cfg(feature = "asm")]
#[test]
fn construct_address_pair() {
    let [page, low] = page_address(A64, 0x1000, 0, 0x3123).unwrap();
    assert_eq!(page.operands[1], Target(0x3000));
    assert_eq!(low.operands[2], Imm(0x123));
    let mut out = [0; 4];
    encode(&page, 0x1000, &mut out).unwrap();
    assert_eq!(out, [0, 0, 0, 0xd0]);
    encode(&low, 0x1004, &mut out).unwrap();
    assert_eq!(out, [0, 0x8c, 4, 0x91]);
    assert_eq!(page_address(A64, 0, 31, 0), Err(Error::Operand))
}
#[cfg(feature = "encode")]
#[test]
fn supported_words_rebuild() {
    let mut seed = 0x1af6_a9f5u32;
    let profiles = [
        A64.with_options(SVE),
        #[cfg(feature = "wip-arm32")]
        A32,
        #[cfg(feature = "wip-arm32")]
        THUMB.with_options(MVE | M_PROFILE),
        #[cfg(feature = "wip-arm32")]
        THUMB.with_options(BIG_ENDIAN),
    ];
    for p in profiles {
        for _ in 0..60000 {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            let bytes = seed.to_le_bytes();
            if let Ok((i, s)) = decode(p, &bytes, 0x1000, State::default(), true) {
                let mut raw = [0; 4];
                // Structural decode also retains unavailable forms.
                // Check the rejection before choosing a supporting profile.
                // The separate extension catalogs below also feed load::effects.
                // Keep their profile and constrained checks in those branches.
                if !i.available
                    && (load::Op::of(&i).is_some()
                        || pauth::Form::of(&i).is_some()
                        || matches!(i.mnemonic, "ldp" | "ldnp"))
                    && load::effects(&i).is_some_and(|m| m.constrained)
                {
                    let error = if load::Op::of(&i).is_some() {
                        Error::Invalid
                    } else if pauth::Form::of(&i).is_some() {
                        Error::Profile
                    } else {
                        assert!(simd::Op::of(&i).is_some());
                        Error::Operand
                    };
                    assert_eq!(encode(&i, i.ip, &mut raw), Err(error));
                    assert_eq!(raw, [0; 4]);
                    continue;
                }
                #[cfg(feature = "wip-arm32")]
                if !i.available
                    && let Some(meta) = mcp::info(&i)
                {
                    assert!(meta.reserved_cp || meta.constrained);
                    let error = if meta.reserved_cp {
                        Error::Profile
                    } else {
                        Error::Operand
                    };
                    assert_eq!(encode(&i, i.ip, &mut raw), Err(error));
                    assert_eq!(raw, [0; 4]);
                    continue;
                }
                #[cfg(feature = "wip-arm32")]
                if !i.available
                    && let Some(meta) = thumb_mem::info(&i)
                {
                    assert!(meta.constrained);
                    assert!(matches!(
                        encode(&i, i.ip, &mut raw),
                        Err(Error::Operand | Error::Alignment)
                    ));
                    assert_eq!(raw, [0; 4]);
                    continue;
                }
                #[cfg(feature = "wip-arm32")]
                if !i.available
                    && let Some(meta) = loops::info(&i)
                {
                    // This sweep already enables MVE, so a recognized LOB
                    // word can be unavailable only for constrained fields.
                    assert!(meta.constrained);
                    assert_eq!(encode(&i, i.ip, &mut raw), Err(Error::Operand));
                    assert_eq!(raw, [0; 4]);
                    continue;
                }
                #[cfg(feature = "wip-arm32")]
                if !i.available
                    && let Some(meta) = mve::info(&i)
                {
                    let err = if meta.floating_point {
                        Error::Profile
                    } else {
                        Error::Operand
                    };
                    assert_eq!(encode(&i, i.ip, &mut raw), Err(err));
                    assert_eq!(raw, [0; 4]);
                    if !meta.constrained {
                        let p = p
                            .with_options(p.options | M_FP | FP16)
                            .with_extensions_1(mve::FLOAT);
                        let enabled = decode(p, &bytes, i.ip, State::default(), true).unwrap().0;
                        assert!(enabled.available);
                        assert_eq!(encode(&enabled, i.ip, &mut raw), Ok(4));
                        assert_eq!(raw, bytes);
                    }
                    continue;
                }
                #[cfg(feature = "wip-arm32")]
                let i = if !i.available
                    && let Some(op) = neon::Op::of(&i)
                {
                    assert_eq!(encode(&i, i.ip, &mut raw), Err(Error::Profile));
                    assert_eq!(raw, [0; 4]);
                    let enabled = p.with_options(p.options | op.feature());
                    let candidate = decode(enabled, &bytes, i.ip, State::default(), true)
                        .unwrap()
                        .0;
                    assert_eq!(neon::Op::of(&candidate), Some(op));
                    assert!(candidate.available);
                    candidate
                } else if !i.available
                    && let Some(op) = vfp::Op::of(&i)
                {
                    assert_eq!(encode(&i, i.ip, &mut raw), Err(Error::Profile));
                    assert_eq!(raw, [0; 4]);
                    // A-profile has the full D bank. MVE lane aliases can
                    // change the register view but preserve the form key.
                    let enabled = p.with_options(p.options & BIG_ENDIAN | op.feature());
                    let candidate = decode(enabled, &bytes, i.ip, State::default(), true)
                        .unwrap()
                        .0;
                    assert_eq!(vfp::Op::of(&candidate), Some(op));
                    assert!(candidate.available);
                    assert_eq!(encode(&candidate, i.ip, &mut raw), Ok(4));
                    assert_eq!(raw, bytes);
                    candidate
                } else if !i.available
                    && let Some(op) = control32::Op::of(&i)
                {
                    if !op.available(p) {
                        assert_eq!(encode(&i, i.ip, &mut raw), Err(Error::Profile));
                        assert_eq!(raw, [0; 4]);
                    }
                    let enabled = p.with_extensions_1(
                        p.extensions_1 | mve::MAIN | status::SECURITY | status::PACBTI,
                    );
                    let candidate = decode(enabled, &bytes, i.ip, State::default(), true)
                        .unwrap()
                        .0;
                    assert_eq!(control32::Op::of(&candidate), Some(op));
                    assert_eq!(candidate.operands, i.operands);
                    if !candidate.available {
                        assert_eq!(encode(&candidate, i.ip, &mut raw), Err(Error::Operand));
                        assert_eq!(raw, [0; 4]);
                        continue;
                    }
                    candidate
                } else {
                    i
                };
                if i.modifiers & (SYSTEM_SBZ | INTEGER_SBO | FP_SBZ) != 0 {
                    assert!(!i.available);
                    assert_eq!(encode(&i, i.ip, &mut raw), Err(Error::Operand));
                    assert_eq!(raw, [0; 4]);
                    continue;
                }
                let i = if !i.available
                    && let Some(form) = system::Form::of(&i)
                {
                    assert_eq!(encode(&i, i.ip, &mut raw), Err(Error::Profile));
                    assert_eq!(raw, [0; 4]);
                    let enabled = p
                        .with_options(p.options | form.options())
                        .with_extensions(p.extensions | form.extensions());
                    let candidate = decode(enabled, &bytes, i.ip, State::default(), true)
                        .unwrap()
                        .0;
                    assert!(candidate.available);
                    assert_eq!(system::Form::of(&candidate), Some(form));
                    assert_eq!(candidate.operands, i.operands);
                    candidate
                } else if !i.available
                    && let Some(meta) = fpatomic::info(&i)
                {
                    assert_eq!(encode(&i, i.ip, &mut raw), Err(Error::Profile));
                    assert_eq!(raw, [0; 4]);
                    let enabled = p.with_extensions(p.extensions | meta.extensions);
                    let candidate = decode(enabled, &bytes, i.ip, State::default(), true)
                        .unwrap()
                        .0;
                    assert!(candidate.available);
                    assert_eq!(fpatomic::info(&candidate), Some(meta));
                    assert_eq!(candidate.operands, i.operands);
                    candidate
                } else if !i.available
                    && let Some(feature) = integer::Form::of(&i)
                        .map(|form| form.options())
                        .or_else(|| pauth::Form::of(&i).map(|form| form.options()))
                        .or_else(|| branch64::Form::of(&i).map(|form| form.options()))
                        .or_else(|| simd::mixed::Form::of(&i).map(|form| form.options()))
                {
                    assert_eq!(encode(&i, i.ip, &mut raw), Err(Error::Profile));
                    assert_eq!(raw, [0; 4]);
                    let extension = simd::mixed::Form::of(&i).map_or(0, |f| f.extensions());
                    assert_ne!(feature | extension, 0);
                    let enabled = p
                        .with_options(p.options | feature)
                        .with_extensions(p.extensions | extension);
                    let candidate = decode(enabled, &bytes, i.ip, State::default(), true)
                        .unwrap()
                        .0;
                    assert_eq!(
                        (candidate.code, candidate.mnemonic, candidate.operands),
                        (i.code, i.mnemonic, i.operands)
                    );
                    assert_eq!(integer::Form::of(&candidate), integer::Form::of(&i));
                    assert_eq!(pauth::Form::of(&candidate), pauth::Form::of(&i));
                    assert_eq!(branch64::Form::of(&candidate), branch64::Form::of(&i));
                    assert_eq!(simd::mixed::Form::of(&candidate), simd::mixed::Form::of(&i));
                    assert!(candidate.available);
                    candidate
                } else if !i.available
                    && let Some(meta) = sve::info(&i)
                {
                    assert_eq!(encode(&i, i.ip, &mut raw), Err(Error::Profile));
                    assert_eq!(raw, [0; 4]);
                    let enabled = p
                        .with_options(p.options | meta.options)
                        .with_extensions(p.extensions | meta.extensions);
                    let candidate = decode(enabled, &bytes, i.ip, State::default(), true)
                        .unwrap()
                        .0;
                    assert_eq!(sve::info(&candidate), Some(meta));
                    assert!(candidate.available);
                    candidate
                } else if !i.available
                    && let Some(meta) = sme::info(&i)
                {
                    assert_eq!(encode(&i, i.ip, &mut raw), Err(Error::Profile));
                    assert_eq!(raw, [0; 4]);
                    let enabled = p
                        .with_options(p.options | meta.options)
                        .with_extensions(p.extensions | meta.extensions);
                    let candidate = decode(enabled, &bytes, i.ip, State::default(), true)
                        .unwrap()
                        .0;
                    assert_eq!(sme::info(&candidate), Some(meta));
                    assert!(candidate.available);
                    candidate
                } else if !i.available
                    && let Some(info) = mops::info(&i)
                {
                    assert_eq!(encode(&i, i.ip, &mut raw), Err(Error::Profile));
                    let enabled = p
                        .with_options(p.options | info.form.options())
                        .with_extensions(p.extensions | info.form.extensions());
                    let candidate = decode(enabled, &bytes, i.ip, State::default(), true)
                        .unwrap()
                        .0;
                    assert_eq!(mops::info(&candidate), Some(info));
                    assert_eq!(candidate.available, !info.constrained);
                    if info.constrained {
                        assert_eq!(encode(&candidate, i.ip, &mut raw), Err(Error::Operand));
                        assert_eq!(raw, [0; 4]);
                        continue;
                    }
                    candidate
                } else if !i.available
                    && let Some(info) = mte::info(&i)
                {
                    assert_eq!(encode(&i, i.ip, &mut raw), Err(Error::Profile));
                    assert_eq!(raw, [0; 4]);
                    let enabled = p.with_options(p.options | info.op.options());
                    let candidate = decode(enabled, &bytes, i.ip, State::default(), true)
                        .unwrap()
                        .0;
                    assert_eq!(mte::info(&candidate), Some(info));
                    assert_eq!(candidate.available, !info.constrained);
                    if info.constrained {
                        assert_eq!(candidate.bytes, bytes);
                        assert_eq!(encode(&candidate, i.ip, &mut raw), Err(Error::Operand));
                        assert_eq!(raw, [0; 4]);
                        continue;
                    }
                    assert_eq!(encode(&candidate, i.ip, &mut raw), Ok(4));
                    assert_eq!(raw, bytes);
                    candidate
                } else if !i.available
                    && let Some(meta) = atomic::info(&i)
                {
                    let m_pair = p.options & M_PROFILE != 0 && meta.elements == 2;
                    let error = if meta.options != 0 || m_pair {
                        Error::Profile
                    } else {
                        Error::Operand
                    };
                    assert_eq!(encode(&i, i.ip, &mut raw), Err(error));
                    let enabled = if m_pair {
                        p.with_options(p.options & !(M_PROFILE | MVE))
                    } else {
                        p.with_options(p.options | meta.options)
                    };
                    let candidate = decode(enabled, &bytes, i.ip, State::default(), true)
                        .unwrap()
                        .0;
                    assert_eq!(candidate.bytes, bytes);
                    let updated = atomic::info(&candidate).unwrap();
                    if m_pair {
                        assert_eq!(atomic::form(&i), atomic::form(&candidate));
                    } else {
                        assert_eq!(updated, meta);
                    }
                    if updated.constrained {
                        assert!(!candidate.available);
                        assert_eq!(encode(&candidate, i.ip, &mut raw), Err(Error::Operand));
                        assert_eq!(raw, [0; 4]);
                        continue;
                    }
                    assert!(candidate.available);
                    candidate
                } else if !i.available
                    && let Some(op) = load::Op::of(&i)
                {
                    assert_ne!(op.extensions(), 0);
                    assert_eq!(encode(&i, i.ip, &mut raw), Err(Error::Profile));
                    let enabled = p.with_extensions(p.extensions | op.extensions());
                    let candidate = decode(enabled, &bytes, i.ip, State::default(), true)
                        .unwrap()
                        .0;
                    assert_eq!(load::Op::of(&candidate), Some(op));
                    assert!(candidate.available);
                    candidate
                } else if !i.available
                    && let Some(meta) = lsui::info(&i)
                {
                    let error = if p.extensions & ext::LSUI == 0
                        || meta.form.vector() && p.options & NO_FP != 0
                    {
                        Error::Profile
                    } else {
                        Error::Operand
                    };
                    assert_eq!(encode(&i, i.ip, &mut raw), Err(error));
                    let enabled = p
                        .with_extensions(p.extensions | ext::LSUI)
                        .with_options(p.options & !NO_FP);
                    let candidate = decode(enabled, &bytes, i.ip, State::default(), true)
                        .unwrap()
                        .0;
                    assert_eq!(lsui::info(&candidate), Some(meta));
                    assert_eq!(candidate.available, !meta.constrained);
                    if meta.constrained {
                        assert_eq!(encode(&candidate, i.ip, &mut raw), Err(Error::Operand));
                        assert_eq!(raw, [0; 4]);
                        continue;
                    }
                    candidate
                } else if !i.available
                    && let Some(meta) = ordered::info(&i)
                {
                    assert_eq!(encode(&i, i.ip, &mut raw), Err(Error::Profile));
                    let enabled = p.with_extensions(p.extensions | meta.form.extensions());
                    let candidate = decode(enabled, &bytes, i.ip, State::default(), true)
                        .unwrap()
                        .0;
                    assert_eq!(ordered::info(&candidate), Some(meta));
                    assert_eq!(candidate.available, !meta.constrained);
                    if meta.constrained {
                        assert_eq!(encode(&candidate, i.ip, &mut raw), Err(Error::Operand));
                        assert_eq!(raw, [0; 4]);
                        continue;
                    }
                    candidate
                } else if !i.available
                    && let Some(meta) = rcw::info(&i)
                {
                    let error = if p.extensions & meta.extensions == meta.extensions {
                        Error::Operand
                    } else {
                        Error::Profile
                    };
                    assert_eq!(encode(&i, i.ip, &mut raw), Err(error));
                    let enabled = p.with_extensions(p.extensions | meta.extensions);
                    let candidate = decode(enabled, &bytes, i.ip, State::default(), true)
                        .unwrap()
                        .0;
                    assert_eq!(rcw::info(&candidate), Some(meta));
                    assert_eq!(candidate.available, !meta.constrained);
                    if meta.constrained {
                        assert_eq!(encode(&candidate, i.ip, &mut raw), Err(Error::Operand));
                        assert_eq!(raw, [0; 4]);
                        continue;
                    }
                    assert_eq!(encode(&candidate, i.ip, &mut raw), Ok(4));
                    assert_eq!(raw, bytes);
                    candidate
                } else if !i.available
                    && p.mode == 64
                    && crypto::operation(&i).is_some_and(|op| op.options() == CRC32)
                {
                    assert_eq!(encode(&i, i.ip, &mut raw), Err(Error::Profile));
                    assert_eq!(raw, [0; 4]);
                    let enabled = p.with_options(p.options | CRC32);
                    let candidate = decode(enabled, &bytes, i.ip, State::default(), true)
                        .unwrap()
                        .0;
                    assert_eq!(
                        candidate,
                        varcha_core::Instruction {
                            profile: enabled,
                            available: true,
                            ..i
                        }
                    );
                    candidate
                } else if !i.available && simd::Op::of(&i).is_some() {
                    assert_eq!(encode(&i, i.ip, &mut raw), Err(Error::Profile));
                    assert_eq!(raw, [0; 4]);
                    let features =
                        FP16 | FPRCVT | JSCVT | FRINTTS | BF16 | RDM | DOTPROD | I8MM | FCMA | FHM;
                    let enabled = p.with_options(p.options | features | CRYPTO_EXT);
                    let candidate = decode(enabled, &bytes, i.ip, State::default(), true)
                        .unwrap()
                        .0;
                    assert_eq!(
                        candidate,
                        varcha_core::Instruction {
                            profile: enabled,
                            available: true,
                            ..i
                        }
                    );
                    candidate
                } else {
                    i
                };
                let n = encode(&i, i.ip, &mut raw).unwrap_or_else(|e| panic!("{i:?} {e:?}"));
                let (j, t) = decode(i.profile, &raw[..n], i.ip, State::default(), true).unwrap();
                assert_eq!(
                    (i.code, i.operands, i.modifiers, s),
                    (j.code, j.operands, j.modifiers, t)
                );
            }
        }
    }
}
use varcha_core::{Error, Operand::*, Profile, State};
fn one(p: Profile, bytes: &[u8]) -> varcha_core::Instruction<'_> {
    let s = State::default();
    let (i, _) = decode(p, bytes, 0x1000, s, true).unwrap();
    assert_eq!(i.bytes, bytes);
    for k in 0..bytes.len() {
        assert!(matches!(
            decode(p, &bytes[..k], 0x1000, s, false),
            Err(Error::NeedMore(_))
        ));
        assert_eq!(
            decode(p, &bytes[..k], 0x1000, s, true),
            Err(Error::Truncated)
        );
    }
    #[cfg(feature = "encode")]
    {
        let mut out = [0u8; 4];
        let n = encode(&i, i.ip, &mut out).unwrap();
        assert_eq!(&out[..n], bytes);
        assert_eq!(encode(&i, i.ip, &mut []), Err(Error::Capacity(n)));
    }
    i
}
#[test]
fn arm64_register_classes_and_memory() {
    let i = one(A64, &[0xe0, 0x03, 0x02, 0x91]);
    assert_eq!(i.operands[1], Reg(SP));
    let i = one(A64, &[0x1f, 0x04, 0x00, 0xf1]);
    assert_eq!(i.operands[0], Reg(XZR));
    assert_eq!(i.effects.written, NZCV);
    let i = one(A64, &[0x41, 0, 0x1f, 0x8b]);
    assert_eq!(i.operands[2], Reg(XZR));
    let i = one(A64, &[0x83, 0x44, 0x40, 0xb8]);
    assert_ne!(i.modifiers & POST_INDEX, 0);
    for bytes in [
        [0x41, 0x0c, 0x1f, 0xf8],
        [0xfd, 0x7b, 0xbf, 0xa9],
        [0xfd, 0x7b, 0xc1, 0xa8],
        [0xc0, 3, 0x5f, 0xd6],
        [0x1f, 0x20, 3, 0xd5],
        [0x20, 0, 0, 0x58],
    ] {
        one(A64, &bytes);
    }
    let i = one(A64, &[0x40, 0, 0, 0x54]);
    assert_eq!(i.operands[0], Target(0x1008));
    assert_eq!(i.effects.read, ZF);
}
#[test]
fn sve_register_group() {
    let b = [0x6d, 0xf4, 0x23, 0xa5];
    let disabled = decode(A64, &b, 0, State::default(), true).unwrap().0;
    assert!(!disabled.available);
    #[cfg(feature = "encode")]
    assert_eq!(encode(&disabled, 0, &mut []), Err(Error::Profile));
    let i = one(A64.with_options(SVE), &b);
    assert_eq!(&i.operands[..3], &[Reg(109), Imm(2), Reg(133)]);
    #[cfg(feature = "format")]
    {
        let mut out = String::new();
        format(&i, Default::default(), &mut out).unwrap();
        assert_eq!(out, "ld2w {z13.s, z14.s}, p5/z, [x3, #6, mul vl]");
    }
}
#[test]
#[cfg(feature = "wip-arm32")]
fn arm32_and_interworking() {
    one(A32, &[0x1e, 0xff, 0x2f, 0xe1]);
    one(A32.with_options(BIG_ENDIAN), &[0xe3, 0xa0, 0, 1]);
    one(A32, &[1, 0, 0x80, 0xe2]);
    one(A32, &[0, 0, 0, 0xeb]);
    for b in [
        [0x41, 0xf2, 0x34, 0x23],
        [0, 0xf0, 6, 0xb8],
        [0, 0xf0, 4, 0xf8],
        [0, 0xf0, 4, 0xe8],
    ] {
        one(THUMB, &b);
    }
    let i = one(THUMB, &[0x70, 0x47]);
    assert_ne!(i.modifiers & INTERWORK, 0);
    assert_eq!(
        decode(
            THUMB.with_options(M_PROFILE),
            &[0, 0xf0, 4, 0xe8],
            0,
            State::default(),
            true
        ),
        Err(Error::Invalid)
    );
}
#[test]
#[cfg(feature = "wip-arm32")]
fn predication_split_everywhere() {
    for (p, head, first, last) in [
        (
            THUMB,
            &[0x14, 0xbf][..],
            &[8, 0x46][..],
            &[0x41, 0xf2, 0x34, 0x23][..],
        ),
        (
            THUMB.with_options(MVE | M_PROFILE),
            &[0x71, 0xfe, 0x4d, 0x8f],
            &[0x22, 0xef, 0x44, 8],
            &[0x2a, 0xff, 0x4e, 0x48],
        ),
    ] {
        let mut s = State::default();
        let mut ip = 0x1000;
        for (k, b) in [head, first, last].iter().enumerate() {
            for j in 0..b.len() {
                assert!(matches!(
                    decode(p, &b[..j], ip, s, false),
                    Err(Error::NeedMore(_))
                ))
            }
            let (i, t) = decode(p, b, ip, s, true).unwrap();
            if k > 0 {
                assert_eq!(predicate_state(&i), s);
                if p == THUMB {
                    assert_eq!(condition(&i), Some(if k == 1 { 1 } else { 0 }))
                } else {
                    assert_eq!(vector_then(&i), Some(k == 1))
                }
            }
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 4];
                let n = encode(&i, ip, &mut out).unwrap();
                assert_eq!(&out[..n], *b);
                if k > 0 {
                    assert_eq!(encode(&i, ip + 4, &mut out), Err(Error::Context))
                }
            }
            ip += i.advance;
            s = t
        }
        assert_eq!(s, State::default())
    }
}
#[test]
#[cfg(feature = "encode")]
fn page_and_literal_moves() {
    let mut out = [0; 4];
    for b in [[0, 0, 0, 0xd0], [0x20, 0, 0, 0x58], [0x40, 0, 0, 0x54]] {
        let i = one(A64, &b);
        encode(&i, 0x2000, &mut out).unwrap();
        let moved = decode(A64, &out, 0x2000, State::default(), true).unwrap().0;
        assert_eq!(i.operands, moved.operands);
    }
    let mut i = one(A64, &[0xe0, 0x03, 0x02, 0x91]);
    i.operands[2] = Imm(1);
    encode(&i, i.ip, &mut out).unwrap();
    assert_eq!(out, [0xe0, 7, 0, 0x91]);
    i.operands[1] = Reg(XZR);
    assert_eq!(encode(&i, i.ip, &mut out), Err(Error::Operand));
}
#[test]
#[cfg(feature = "asm")]
fn checked_branches() {
    let profiles = [
        A64,
        #[cfg(feature = "wip-arm32")]
        A32,
        #[cfg(feature = "wip-arm32")]
        THUMB,
    ];
    for p in profiles {
        for link in [true, false] {
            let b = branch(p, 0x1000, 0x3000, link).unwrap();
            assert_eq!(encode(&b, 0x1000, &mut []), Err(Error::Capacity(4)));
            assert_eq!(encode(&b, 0x40000000, &mut []), Err(Error::Range));
        }
    }
}
