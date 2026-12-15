//! LLVM MC 21.1.0 examples and A64 DDI0602 SIMD&FP boundary checks.
#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use varcha_arm::{
    simd::mixed::{Destination, Form, Shape, forms},
    *,
};
use varcha_core::{Error, Flow, State};
const ALL: u64 = FPRCVT | LUT | FAMINMAX | FP8 | FP8DOT2 | FP8DOT4 | FP8FMA | F8F16MM | F8F32MM;
const P: varcha_core::Profile = A64
    .with_options(ALL)
    .with_extensions(ext::F16F32DOT | ext::F16MM | ext::F16F32MM);

#[test]
fn words_effects_and_views() {
    // word, text, explicit reads, physical reads, physical writes, FPMR read.
    for (word, _expected, reads, mask, written, fpmr) in [
        (
            0x1eea005fu32,
            "fcvtns s31, h2",
            3,
            0x80000004,
            1 << 31,
            false,
        ),
        (0x9efd03e1, "ucvtf h1, d31", 3, 0x80000002, 2, false),
        (0x9e3b0022, "fcvtau d2, s1", 3, 6, 4, false),
        (
            0x4e5073e5,
            "luti4 v5.8h, {v31.8h, v0.8h}, v16[3]",
            10,
            0x80010001,
            32,
            false,
        ),
        (
            0x4e5063e5,
            "luti4 v5.16b, {v31.16b}, v16[1]",
            10,
            0x80010000,
            32,
            false,
        ),
        (
            0x4e9073e5,
            "luti2 v5.16b, {v31.16b}, v16[3]",
            10,
            0x80010000,
            32,
            false,
        ),
        (
            0x4ed073e5,
            "luti2 v5.8h, {v31.8h}, v16[7]",
            10,
            0x80010000,
            32,
            false,
        ),
        (0x4ee2dc20, "famax v0.2d, v1.2d, v2.2d", 6, 6, 1, false),
        (0x2ec21c20, "famin v0.4h, v1.4h, v2.4h", 6, 6, 1, false),
        (0x2ea2fc20, "fscale v0.2s, v1.2s, v2.2s", 6, 6, 1, false),
        (0x4e02f420, "fcvtn2 v0.16b, v1.4s, v2.4s", 7, 7, 1, true),
        (0x4e42f420, "fcvtn v0.16b, v1.8h, v2.8h", 6, 6, 1, true),
        (0x6e217820, "f1cvtl2 v0.8h, v1.16b", 2, 2, 1, true),
        (0x2ee17820, "bf2cvtl v0.8h, v1.8b", 2, 2, 1, true),
        (
            0x4f7f0820,
            "fdot v0.8h, v1.16b, v15.2b[7]",
            7,
            0x8003,
            1,
            true,
        ),
        (
            0x0f3f0820,
            "fdot v0.2s, v1.8b, v31.4b[3]",
            7,
            0x80000003,
            1,
            true,
        ),
        (
            0x4fff0820,
            "fmlalt v0.8h, v1.16b, v7.b[15]",
            7,
            0x83,
            1,
            true,
        ),
        (
            0x2f7f8820,
            "fmlallbt v0.4s, v1.16b, v7.b[15]",
            7,
            0x83,
            1,
            true,
        ),
        (0x6e02ec20, "fmmla v0.8h, v1.16b, v2.16b", 7, 7, 1, true),
        (0x6e82ec20, "fmmla v0.4s, v1.16b, v2.16b", 7, 7, 1, true),
    ] {
        let bytes = word.to_le_bytes();
        let (i, state) = decode(P, &bytes, 0, State::default(), true).unwrap();
        assert_eq!(state, State::default());
        let form = Form::of(&i).unwrap();
        assert_eq!(form.uses_fpcr(), !i.mnemonic.starts_with("luti"));
        assert_eq!(form.uses_fpmr(), fpmr);
        assert!(i.available);
        assert_eq!(i.flow, Flow::Next);
        assert_eq!(
            i.effects,
            varcha_core::Effects {
                reads,
                writes: 1,
                ..Default::default()
            }
        );
        let mask_actual = simd::effects(&i).unwrap();
        assert_eq!(
            mask_actual,
            simd::Effects {
                vector_read: mask,
                vector_written: written,
                ..Default::default()
            }
        );
        #[cfg(feature = "format")]
        {
            let mut shown = String::new();
            format(&i, Default::default(), &mut shown).unwrap();
            assert_eq!(shown, _expected);
        }
    }
}

#[test]
fn independent_options_and_fixed_field_catalog() {
    let mut ids = std::collections::BTreeSet::new();
    let mut per_option = [0; 9];
    for f in forms() {
        let (dst, src) = f.views();
        assert!(ids.insert(f.code()));
        assert_eq!(
            Form::select(
                f.operation(),
                dst,
                src,
                matches!(f.shape(), Shape::Indexed { .. })
            ),
            Ok(f)
        );
        assert_ne!(f.options() == 0, f.extensions() == 0);
        if f.options() != 0 {
            assert!(f.options().is_power_of_two());
            per_option[(f.options().trailing_zeros() - 48) as usize] += 1;
        } else {
            assert!(f.extensions().is_power_of_two());
        }
        let bytes = f.code().to_le_bytes();
        assert_eq!(Form::from_code(f.code() | 1), None);
        for p in [
            A64,
            A64.with_options((ALL | FP16 | BF16 | FHM) & !f.options()),
        ] {
            let disabled = decode(p, &bytes, 0, State::default(), true).unwrap().0;
            assert_eq!(Form::of(&disabled), Some(f));
            assert!(!disabled.available);
            #[cfg(feature = "encode")]
            assert_eq!(encode(&disabled, 0, &mut []), Err(Error::Profile));
        }
        let p = A64
            .with_options(f.options())
            .with_extensions(f.extensions());
        let i = decode(p, &bytes, 0, State::default(), true).unwrap().0;
        assert_eq!(Form::of(&i), Some(f));
        assert_eq!(i.mnemonic, f.mnemonic());
        assert_eq!(i.operands[0], simd::reg(dst, 0).unwrap());
        assert_eq!(i.operands[1], simd::reg(src, 0).unwrap());
        if f.options() == FPRCVT {
            assert_eq!(f.destination(), Destination::MergeIfEnabled);
            #[cfg(feature = "asm")]
            {
                let built = simd::scalar::assemble(p, 0, i.mnemonic, i.operands(), None).unwrap();
                assert_eq!(
                    (built.code, built.operands, built.effects),
                    (i.code, i.operands, i.effects)
                );
                assert_eq!(
                    simd::scalar::info(&built).unwrap().registers,
                    simd::effects(&i).unwrap()
                );
            }
            assert!(
                decode(
                    A64.with_options(FPRCVT | NO_ASIMD),
                    &bytes,
                    0,
                    State::default(),
                    true
                )
                .is_ok()
            );
        } else {
            assert_eq!(
                check_profile(p.with_options(f.options() | NO_ASIMD)),
                Err(Error::Profile)
            );
        }
        assert_eq!(
            check_profile(p.with_options(f.options() | NO_FP)),
            Err(Error::Profile)
        );
        for profile in [A32, THUMB] {
            assert_eq!(
                check_profile(
                    profile
                        .with_options(f.options())
                        .with_extensions(f.extensions())
                ),
                Err(Error::Profile)
            );
        }
        assert_eq!(
            decode(p, &bytes[..3], 0, State::default(), true),
            Err(Error::Truncated)
        );
        assert_eq!(
            decode(p, &bytes[..3], 0, State::default(), false),
            Err(Error::NeedMore(1))
        );
    }
    assert_eq!(ids.len(), 107);
    assert_eq!(per_option, [48, 4, 10, 17, 4, 4, 12, 1, 1]);
}

#[test]
fn neighboring_encodings_do_not_become_mixed() {
    for word in [
        0x1e2a0020u32,
        0x9e6a0020,
        0x1eaa0020, // same width and reserved precision
        0x4e420020,
        0x4e424020,
        0x4e820020,
        0x0ec20020, // reserved LUT segments, Q=0
        0x0ee2dc20,
        0x2ee2dc20,
        0x2ee2fc20, // 1D
        0x2e02ec20,
        0x2e82ec20, // short matrix shape
    ] {
        assert!(
            decode(P, &word.to_le_bytes(), 0, State::default(), true).is_err(),
            "{word:08x}"
        );
    }
    for (word, name) in [
        (0x4e021020u32, "tbx"),
        (0x1e620020, "scvtf"),
        (0x1e780020, "fcvtzs"),
        (0x6e42ec20, "bfmmla"),
        (0x0f820020, "fmlal"),
        (0x4e217820, "fcvtl2"),
    ] {
        let bytes = word.to_le_bytes();
        let base = A64.with_options(BF16 | FHM | FP16);
        let a = decode(base, &bytes, 0, State::default(), true).unwrap().0;
        let b = decode(
            A64.with_options(base.options | ALL),
            &bytes,
            0,
            State::default(),
            true,
        )
        .unwrap()
        .0;
        assert_eq!(a.mnemonic, name);
        assert_eq!(a.code, b.code);
        assert_eq!(a.operands, b.operands);
        assert_eq!(a.effects, b.effects);
        assert_eq!(Form::of(&b), None);
    }
}

#[cfg(feature = "asm")]
#[test]
fn typed_forms_move_and_rebuild() {
    use simd::mixed::Registers::*;
    use varcha_core::Operand::Imm;
    for form in forms() {
        let profile = A64
            .with_options(form.options())
            .with_extensions(form.extensions());
        for d in 0..32 {
            let n = 31 - d;
            let fields = match form.shape() {
                Shape::Pair => Pair { d, n },
                Shape::Three => Three { d, n, m: d ^ 13 },
                Shape::Indexed { bytes } => Indexed {
                    d,
                    n,
                    m: 8 * bytes - 1,
                    lane: 16 / bytes - 1,
                },
                Shape::Lookup { segments, .. } => Lookup {
                    d,
                    first: n,
                    indices: d ^ 13,
                    segment: segments - 1,
                },
            };
            let mut built = form.assemble(profile, 4, fields).unwrap();
            assert_eq!(built.advance, 4);
            assert!(built.bytes.is_empty());
            assert_eq!(built.code, form.code());
            assert!(form.assemble(A64, 4, fields).is_err());
            assert_eq!(form.assemble(profile, 1, fields), Err(Error::Alignment));
            let mut out = [0; 4];
            assert_eq!(encode(&built, 0x8000, &mut []), Err(Error::Capacity(4)));
            assert_eq!(encode(&built, 0x8000, &mut out), Ok(4));
            let decoded = decode(profile, &out, 0x8000, State::default(), true)
                .unwrap()
                .0;
            assert_eq!(built.operands, decoded.operands);
            assert_eq!(built.effects, decoded.effects);
            assert_eq!(simd::Op::of(&decoded).unwrap().code(), form.code());
            assert_eq!(simd::effects(&built), simd::effects(&decoded));
            let mut edited = decoded;
            edited.operands[0] = simd::reg(form.views().0, n).unwrap();
            let mut changed = [0; 4];
            encode(&edited, 0, &mut changed).unwrap();
            assert_eq!(
                u32::from_le_bytes(changed),
                u32::from_le_bytes(out) & !31 | u32::from(n)
            );
            assert_eq!(edited.bytes, &out);
            let mut untouched = [0x55; 4];
            built.operands[1] = Imm(u64::MAX);
            assert_eq!(encode(&built, 4, &mut untouched), Err(Error::Operand));
            assert_eq!(untouched, [0x55; 4]);
        }
    }
}

#[cfg(feature = "asm")]
#[test]
fn indices_fit_their_register_and_segment_fields() {
    use FpView::*;
    use simd::mixed::{Operation::*, Registers::*};
    use varcha_core::Operand::Imm;
    for form in forms() {
        let (slot, highest) = match form.shape() {
            Shape::Indexed { bytes } => {
                let make = |m, lane| {
                    form.assemble(
                        P,
                        0,
                        Indexed {
                            d: 1,
                            n: 2,
                            m,
                            lane,
                        },
                    )
                };
                assert!(make(8 * bytes, 0).is_err());
                assert_eq!(make(0, 16 / bytes), Err(Error::Range));
                (3, make(0, 16 / bytes - 1).unwrap())
            }
            Shape::Lookup { segments, .. } => {
                let make = |segment| {
                    form.assemble(
                        P,
                        0,
                        Lookup {
                            d: 1,
                            first: 31,
                            indices: 31,
                            segment,
                        },
                    )
                };
                assert_eq!(make(segments), Err(Error::Range));
                let mut wrong_count = make(0).unwrap();
                wrong_count.operands[2] = Imm(3);
                assert_eq!(encode(&wrong_count, 0, &mut [0; 4]), Err(Error::Operand));
                (4, make(segments - 1).unwrap())
            }
            _ => continue,
        };
        let mut moved = highest;
        moved.operands[slot] = Imm(0);
        let mut bytes = [0; 4];
        encode(&moved, 4, &mut bytes).unwrap();
        assert_eq!(
            decode(P, &bytes, 4, State::default(), true)
                .unwrap()
                .0
                .operands,
            moved.operands
        );
        moved.operands[slot] = Imm(u64::MAX);
        assert_eq!(encode(&moved, 0, &mut []), Err(Error::Range));
    }
    let h = Form::select(Fcvtns, S, H, false).unwrap();
    assert!(h.assemble(P, 0, Pair { d: 32, n: 0 }).is_err());
    assert!(h.assemble(P, 0, Three { d: 0, n: 1, m: 2 }).is_err());
    assert!(Form::select(Fcvtns, H, S, false).is_err());
    assert!(Form::select(Famax, V1D, V1D, false).is_err());
    assert!(Form::select(Fmlallbt, V4S, V8B, true).is_err());
    let mut stale = h.assemble(P, 0, Pair { d: 0, n: 1 }).unwrap();
    stale.operands[0] = simd::reg(D, 0).unwrap();
    assert_eq!(encode(&stale, 0, &mut [0; 4]), Err(Error::Operand));
}

#[cfg(feature = "format")]
#[test]
fn table_and_index_tokens_keep_operand_links() {
    use varcha_core::printing::{Printer, Role};
    for (word, roles) in [
        (0x4e5073e5u32, &[0, 1, 1, 3, 4][..]),
        (0x4ed073e5, &[0, 1, 3, 4]),
        (0x0f3f0820, &[0, 1, 2, 3]),
        (0x4fff0820, &[0, 1, 2, 3]),
    ] {
        let bytes = word.to_le_bytes();
        let i = decode(P, &bytes, 0, State::default(), true).unwrap().0;
        let mut text = String::new();
        let mut seen = Vec::new();
        render(
            &i,
            &mut Printer::new(
                &mut text,
                Default::default(),
                None,
                Some(&mut |part| {
                    if matches!(part.role, Role::Register | Role::Index) {
                        let index = part.operand.unwrap();
                        assert_eq!(part.role == Role::Index, index == *roles.last().unwrap());
                        seen.push(index)
                    }
                }),
            ),
        )
        .unwrap();
        assert_eq!(seen, roles, "{text}");
    }
}
