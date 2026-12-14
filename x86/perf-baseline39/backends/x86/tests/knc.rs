use varcha_core::{Error, Flow, Instruction, Operand, Profile, Target};
use varcha_x86::{Register as R, *};
fn one(b: &[u8]) -> Instruction<'_> {
    decode_fields(KNIGHTS_CORNER, b, 0, true).unwrap().0
}
fn z(n: u8) -> Operand<'static> {
    R::zmm(n).unwrap().operand()
}
fn mask(n: u8) -> Operand<'static> {
    R::opmask(n).unwrap().operand()
}

#[test]
fn selectors_are_unique_and_profile_specific() {
    let mut ids = std::collections::BTreeSet::new();
    let mut vex = 0;
    for f in KncForm::all() {
        assert_eq!(KncForm::from_code(f.code()), Some(f));
        assert!(ids.insert(f.code()));
        assert!(KncForm::from_code(f.code() ^ 0x40000).is_none());
        vex += usize::from(!f.is_mvex());
    }
    assert_eq!((ids.len(), vex), (255, 48));
    assert_eq!(KncForm::named("KMOV").count(), 3);
    let b = [0xc5, 0xf8, 0x90, 0xd3];
    let mut i = one(&b);
    assert_eq!(i.mnemonic, "kmov");
    assert_eq!(i.operands(), [mask(2), mask(3)]);
    let modern = decode_fields(DEFAULT, &b, 0, true).unwrap().0;
    assert_eq!(modern.mnemonic, "kmovw");
    assert!(knc_form(&modern).is_none());
    i.profile = Profile::new(Target::Mips, 64);
    assert!(knc_form(&i).is_none());
    for mode in [16, 32] {
        assert_eq!(
            decode_fields(
                Profile::new(Target::X86, mode).with_extensions_hi(KNC),
                &b,
                0,
                true
            )
            .unwrap_err(),
            Error::Profile
        );
    }
}

#[test]
#[cfg(feature = "encode")]
fn modern_prefixes_cannot_be_built_in_the_knights_corner_dialect() {
    let p = DEFAULT.with_extensions_hi(DEFAULT.extensions_hi | KNC);
    for raw in [
        &[0xc5, 0xf8, 0x90, 0xd3][..],         // KMOVW overlaps KNC KMOV
        &[0xc4, 0xe2, 0xfb, 0x49, 0xc0],       // BSRINIT
        &[0x62, 0xf2, 0x6e, 0x48, 0x5c, 0xc1], // TOP2BF16PS
        &[0x62, 0xf5, 0x65, 0x08, 0x58, 0xd4], // VADDBF16
        &[0x62, 0xf4, 0x7c, 0x08, 0x01, 0xc0], // APX ADD
        &[0x62, 0xf2, 0x7d, 8, 0x4a, 4, 1],    // APX TILELOADDRST1
    ] {
        let mut i = decode_fields(DEFAULT, raw, 0, true).unwrap().0;
        if let Some(form) = VectorForm::of(&i) {
            let options = evex_options(&i).unwrap_or_default();
            assert_eq!(form.build(p, i.operands(), options), Err(Error::Profile));
        }
        assert_eq!(
            from_code(p, i.code, i.modifiers, i.operands()),
            Err(Error::Profile),
            "{}",
            i.mnemonic
        );
        i.profile = p;
        let mut out = [0xaa; 15];
        assert_eq!(encode(&i, 0, &mut out), Err(Error::Profile));
        assert_eq!(out, [0xaa; 15]);
    }
    // Native KNC VEX/MVEX, XOP and legacy inputs keep their own encodings.
    for raw in [
        &[0xc5, 0xf8, 0x90, 0xd3][..],
        &[0x62, 0xf1, 0x48, 0x1b, 0x58, 0xd3],
        &[0x8f, 0xe9, 0xc8, 0x01, 0xcb],
        &[0x0f, 0x58, 0xc1],
    ] {
        let i = decode_fields(p, raw, 0, true).unwrap().0;
        let mut out = [0; 15];
        let n = encode(&i, 0, &mut out).unwrap();
        assert_eq!(&out[..n], raw);
    }
}

#[test]
fn register_swizzle_and_memory_broadcast_are_distinct() {
    let a = one(&[0x62, 0xf1, 0x48, 0x1b, 0x58, 0xd3]);
    assert_eq!(a.operands(), [z(2), z(6), z(3)]);
    assert_eq!(a.effects.reads, 7);
    assert_eq!(
        mvex_options(&a),
        Some(MvexOptions {
            mask: 3,
            transform: MvexTransform::Register(Swizzle::Cdab),
            eviction: false
        })
    );
    let b = one(&[0x62, 0xf1, 0x48, 0x9b, 0x58, 0x50, 0x80]);
    assert_eq!(a.code, b.code);
    assert_eq!(b.operands[2], Operand::Mem(R::RAX.memory(-512, 32)));
    assert_eq!(
        mvex_options(&b),
        Some(MvexOptions {
            mask: 3,
            transform: MvexTransform::Memory(Conversion::BroadcastOne),
            eviction: true
        })
    );
    for (d, sae) in [(0xb0, false), (0xf0, true)] {
        let raw = [0x62, 0xf1, 8, d, 0x58, 0xd3];
        let i = one(&raw);
        assert_eq!(i.operands(), [z(2), z(30), z(3)]);
        assert_eq!(
            mvex_options(&i).unwrap().transform,
            MvexTransform::Control {
                rounding: Some(MvexRounding::TowardZero),
                sae
            }
        );
    }
    let i = one(&[0x62, 0xf3, 0x79, 0xf8, 0x52, 0xd3, 0x5a]);
    assert_eq!(
        mvex_options(&i).unwrap().transform,
        MvexTransform::Control {
            rounding: None,
            sae: true
        }
    );
}

#[test]
fn rejected_selector_fields_preserve_shape() {
    let p = KNIGHTS_CORNER;
    let strict = p.with_options(p.options | STRICT_ENCODING);
    for bytes in [
        &[0x62, 0xf1, 0x78, 0x98, 0x28, 0xd3][..],
        &[0x62, 0xf1, 0x78, 0x18, 0x28, 0x50, 1],
        &[0x62, 0xf2, 0x79, 8, 0x92, 0x54, 0xa1, 1],
        &[0x62, 0xf2, 0x79, 11, 0xb0, 0x24, 0xa1],
        &[0x62, 0xf2, 0x79, 11, 0x90, 0x24, 0xa1],
        &[0xf0, 0xc5, 0xf8, 0x18, 0x08],
        &[0xc5, 0xf0, 0x41, 0xd3],
    ] {
        let i = one(bytes);
        assert_eq!(i.bytes, bytes);
        assert_eq!(i.advance, bytes.len() as u64);
        assert!(!i.available);
        let d = diagnostics(&i, None).unwrap();
        assert_eq!(d.fault, Some(Exception::InvalidOpcode));
        assert!(d.invalid_operand || d.lock == LockUse::Forbidden);
        assert_eq!(
            decode_fields(strict, bytes, 0, true).unwrap_err(),
            Error::Invalid
        );
        #[cfg(feature = "encode")]
        {
            let mut out = [0xcc; 15];
            assert_eq!(encode(&i, 0, &mut out), Err(Error::Profile));
            assert_eq!(out, [0xcc; 15]);
        }
    }
}

#[test]
fn count_mask_and_carry_effects() {
    for b in [
        [0xc5, 0xfa, 0xbc, 0xce],
        [0xc5, 0xfb, 0xbc, 0xce],
        [0xc5, 0xfa, 0xbd, 0xce],
    ] {
        let i = one(&b);
        assert_eq!(i.effects.written, CF | ZF);
        assert_eq!(i.effects.cleared, PF | OF | AF | SF);
        assert_eq!(i.effects.undefined, 0);
        assert_eq!(i.effects.reads, if i.mnemonic == "tzcnti" { 3 } else { 2 });
    }
    assert_eq!(one(&[0xc5, 0xfa, 0xae, 0xf3]).effects.reads, 1);
    assert_eq!(one(&[0xc5, 0xfa, 0xae, 0x38]).effects.reads, 0);
    for op in [0x5c, 0x5d, 0x5e, 0x5f, 0x6e, 0x6f] {
        let a = one(&[0x62, 0xf2, 0x49, 8, op, 0xd3]).effects;
        let b = one(&[0x62, 0xf2, 0x49, 11, op, 0xd3]).effects;
        assert_eq!((a.reads, a.writes), (if op & 1 != 0 { 5 } else { 7 }, 3));
        assert_eq!((b.reads, b.writes), (7, 3));
    }
    assert_eq!(
        one(&[0x62, 0xf2, 0x49, 0x4b, 0x65, 0x50, 1]).effects.reads,
        6
    );
    let branch = one(&[0xc4, 0xe0, 0x50, 0x74, 0xfe]);
    assert_eq!((branch.flow, branch.effects.reads), (Flow::Conditional, 3));
    assert_eq!(branch.operands(), [mask(5), Operand::Target(3)]);
}

#[test]
fn vsib_and_prefix_boundaries() {
    let raw = [0x62, 0x02, 0x79, 0xf3, 0x92, 0x54, 0xa1, 0x7f];
    for n in 0..raw.len() {
        assert!(matches!(
            decode_fields(KNIGHTS_CORNER, &raw[..n], 0, false),
            Err(Error::NeedMore(_))
        ));
        assert_eq!(
            decode_fields(KNIGHTS_CORNER, &raw[..n], 0, true).unwrap_err(),
            Error::Truncated
        );
    }
    let (i, f) = decode_fields(KNIGHTS_CORNER, &raw, 0, true).unwrap();
    let Operand::Mem(m) = i.operands[1] else {
        panic!()
    };
    assert_eq!(i.operands[0], z(26));
    assert_eq!(m.index, R::zmm(28).unwrap().id());
    assert_eq!(m.base, R::gpr(9, 64).unwrap().id());
    assert_eq!((m.displacement, m.scale, m.width), (254, 4, 16));
    assert_eq!(
        (
            f.prefixes.len,
            f.opcode.offset,
            f.modrm,
            f.sib,
            f.displacement.unwrap().offset
        ),
        (4, 4, Some(5), Some(6), 7)
    );
    assert!(knc_form(&i).unwrap().writes_mask());
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 15];
        let (n, rebuilt) = encode_fields(&i, 0, &mut out).unwrap();
        assert_eq!(&out[..n], raw);
        assert_eq!(rebuilt, f);
    }
}

#[cfg(feature = "encode")]
#[test]
fn checked_build_and_edits() {
    let f = KncForm::named("vaddps").next().unwrap();
    let o = MvexOptions {
        mask: 3,
        transform: MvexTransform::Register(Swizzle::Cdab),
        eviction: false,
    };
    let mut i = f.build(KNIGHTS_CORNER, &[z(2), z(6), z(3)], o).unwrap();
    assert!(f.build(DEFAULT, i.operands(), o).is_err());
    assert!(
        f.build(
            KNIGHTS_CORNER,
            &[z(2), z(6), Operand::Mem(R::RAX.memory(0, 512))],
            o
        )
        .is_err()
    );
    assert!(
        f.build(KNIGHTS_CORNER, i.operands(), MvexOptions { mask: 8, ..o })
            .is_err()
    );
    let mut out = [0; 15];
    let n = encode(&i, 0, &mut out).unwrap();
    assert_eq!(out[..n], [0x62, 0xf1, 0x48, 0x1b, 0x58, 0xd3]);
    i.operands[2] = z(31);
    let n = encode(&i, 0, &mut out).unwrap();
    assert_eq!(one(&out[..n]).operands(), i.operands());
    let g = KncForm::named("vgatherdps").next().unwrap();
    let mut m = R::RAX.memory(0, 32);
    m.index = R::zmm(7).unwrap().id();
    assert!(
        g.build(
            KNIGHTS_CORNER,
            &[z(2), Operand::Mem(m)],
            MvexOptions::default()
        )
        .is_err()
    );
    let opts = MvexOptions {
        mask: 3,
        ..Default::default()
    };
    assert!(
        g.build(KNIGHTS_CORNER, &[z(7), Operand::Mem(m)], opts)
            .is_err()
    );
    m.base = R::gpr(22, 64).unwrap().id();
    assert!(
        g.build(KNIGHTS_CORNER, &[z(2), Operand::Mem(m)], opts)
            .is_err()
    );
}

#[cfg(feature = "format")]
#[test]
fn decorators_follow_the_transformed_operand() {
    use varcha_core::Syntax;
    for (bytes, expected) in [
        (
            &[0x62, 0xf1, 0x48, 0x1b, 0x58, 0xd3][..],
            "vaddps zmm2{k3}, zmm6, zmm3{cdab}",
        ),
        (
            &[0x62, 0xf2, 0x79, 0xfb, 0x92, 0x54, 0xa1, 1],
            "vgatherdps zmm2{k3}, word ptr [rcx + zmm4*4 + 2]{sint16}{eh}",
        ),
        (
            &[0x62, 0xf1, 8, 0xf0, 0x58, 0xd3],
            "vaddps zmm2, zmm30, zmm3{rz-sae}",
        ),
    ] {
        let mut out = String::new();
        format(&one(bytes), Syntax::Intel, &mut out).unwrap();
        assert_eq!(out, expected);
    }
}
