//! MXCSR and x87 state queries on independent encodings. See EFFECTS.md.
use varcha_core::State;
use varcha_x86::*;

fn decode64(bytes: &[u8]) -> varcha_core::Instruction<'_> {
    let (i, _) = decode(DEFAULT, bytes, 0, State::default(), true).unwrap();
    assert_eq!(i.bytes.len(), bytes.len(), "{bytes:02x?}");
    i
}

fn m(bytes: &[u8]) -> Option<Mxcsr> {
    mxcsr(&decode64(bytes))
}

const ARITH: u8 = MXCSR_IE | MXCSR_DE | MXCSR_OE | MXCSR_UE | MXCSR_PE;

#[test]
fn simd_floating_point_classes() {
    let op = |rounding, exceptions: u8| {
        Some(Mxcsr {
            rounding,
            daz: true,
            ftz: exceptions & MXCSR_UE != 0,
            exceptions,
            image: None,
        })
    };
    // ADDPS, DIVSS, SQRTPS, MAXPS, VFMADD231PS.
    assert_eq!(m(&[0x0f, 0x58, 0xc1]), op(true, ARITH));
    assert_eq!(m(&[0xf3, 0x0f, 0x5e, 0xc1]), op(true, ARITH | MXCSR_ZE));
    assert_eq!(
        m(&[0x0f, 0x51, 0xc1]),
        op(true, MXCSR_IE | MXCSR_DE | MXCSR_PE)
    );
    assert_eq!(m(&[0x0f, 0x5f, 0xc1]), op(false, MXCSR_IE | MXCSR_DE));
    assert_eq!(m(&[0xc4, 0xe2, 0x71, 0xb8, 0xc2]), op(true, ARITH));
    // ROUNDPS with imm8 4 takes RC from MXCSR, with 8 suppresses PE.
    assert_eq!(
        m(&[0x66, 0x0f, 0x3a, 0x08, 0xc1, 0x04]),
        op(true, MXCSR_IE | MXCSR_PE)
    );
    assert_eq!(
        m(&[0x66, 0x0f, 0x3a, 0x08, 0xc1, 0x08]),
        op(false, MXCSR_IE)
    );
    // VRCP14PS consults DAZ only. RCPPS and ANDPS do not use MXCSR.
    assert_eq!(m(&[0x62, 0xf2, 0x7d, 0x48, 0x4c, 0xc1]), op(false, 0));
    assert_eq!(m(&[0x0f, 0x53, 0xc1]), None);
    assert_eq!(m(&[0x0f, 0x54, 0xc1]), None);
    // The string CMPSD is not the SSE2 comparison.
    assert_eq!(m(&[0xa7]), None);
    assert!(m(&[0xf2, 0x0f, 0xc2, 0xc1, 0x00]).is_some());
}

#[test]
fn conversions() {
    let cvt = |rounding, daz, exceptions: u8| {
        Some(Mxcsr {
            rounding,
            daz,
            ftz: exceptions & MXCSR_UE != 0,
            exceptions,
            image: None,
        })
    };
    // CVTTSS2SI truncates. CVTPS2PD widens, CVTPD2PS narrows.
    assert_eq!(
        m(&[0xf3, 0x0f, 0x2c, 0xc0]),
        cvt(false, true, MXCSR_IE | MXCSR_PE)
    );
    assert_eq!(
        m(&[0x0f, 0x5a, 0xc1]),
        cvt(false, true, MXCSR_IE | MXCSR_DE)
    );
    assert_eq!(m(&[0x66, 0x0f, 0x5a, 0xc1]), cvt(true, true, ARITH));
    // A 32-bit integer always fits a double, a 64-bit one may round.
    assert_eq!(m(&[0xf3, 0x0f, 0xe6, 0xc1]), None);
    assert_eq!(m(&[0xf2, 0x0f, 0x2a, 0xc0]), None);
    assert_eq!(
        m(&[0xf2, 0x48, 0x0f, 0x2a, 0xc0]),
        cvt(true, false, MXCSR_PE)
    );
    assert_eq!(m(&[0x0f, 0x5b, 0xc1]), cvt(true, false, MXCSR_PE));
    // VCVTPS2PH takes RC from MXCSR only with imm8 bit 2.
    assert!(m(&[0xc4, 0xe3, 0x79, 0x1d, 0xc1, 0x04]).unwrap().rounding);
    assert!(!m(&[0xc4, 0xe3, 0x79, 0x1d, 0xc1, 0x00]).unwrap().rounding);
}

#[test]
fn embedded_rounding_suppresses_exceptions() {
    // VADDPS zmm0, zmm0, zmm1 with {rz-sae}, then plain.
    // Both keep DAZ and FTZ.
    let rz = m(&[0x62, 0xf1, 0x7c, 0x78, 0x58, 0xc1]).unwrap();
    assert_eq!(
        (rz.rounding, rz.daz, rz.ftz, rz.exceptions),
        (false, true, true, 0)
    );
    let plain = m(&[0x62, 0xf1, 0x7c, 0x48, 0x58, 0xc1]).unwrap();
    assert_eq!(
        (plain.rounding, plain.ftz, plain.exceptions),
        (true, true, ARITH)
    );
    // VCVTSI2SS from RAX with {rz-sae} consults nothing in MXCSR.
    assert_eq!(m(&[0x62, 0xf1, 0xfe, 0x78, 0x2a, 0xc0]), None);
    assert!(m(&[0x62, 0xf1, 0xfe, 0x08, 0x2a, 0xc0]).is_some());
}

#[test]
fn whole_register_transfers() {
    let image = |a| {
        Some(Mxcsr {
            image: Some(a),
            ..Mxcsr::default()
        })
    };
    assert_eq!(m(&[0x0f, 0xae, 0x10]), image(Access::Write));
    assert_eq!(m(&[0x0f, 0xae, 0x18]), image(Access::Read));
    assert_eq!(m(&[0x0f, 0xae, 0x00]), image(Access::Read));
    assert_eq!(m(&[0x0f, 0xae, 0x20]), image(Access::ConditionalRead));
    assert_eq!(m(&[0x0f, 0xae, 0x28]), image(Access::ConditionalWrite));
}

#[test]
fn x87_control_tags_and_status() {
    use Access::*;
    let s = |bytes: &[u8]| x87_state(&decode64(bytes));
    let state = |control, tags, status, top_reset| {
        Some(X87State {
            control,
            tags,
            status,
            top_reset,
        })
    };
    // FADD reads the masks and RC and may set exception flags.
    assert_eq!(
        s(&[0xd8, 0xc1]),
        state(Some(Read), None, Some(ConditionalWrite), false)
    );
    assert_eq!(
        s(&[0xdb, 0xe3]),
        state(Some(Write), Some(Write), Some(Write), false)
    );
    assert_eq!(s(&[0xd9, 0x28]), state(Some(Write), None, None, false));
    assert_eq!(s(&[0xdd, 0xc1]), state(None, Some(Write), None, false));
    assert_eq!(s(&[0xd9, 0xe5]), state(None, None, None, false));
    // EMMS empties every tag. MMX forms reset TOP and mark them valid.
    assert_eq!(s(&[0x0f, 0x77]), state(None, Some(Write), None, false));
    assert_eq!(s(&[0x0f, 0xfc, 0xc1]), state(None, Some(Write), None, true));
    assert_eq!(s(&[0x0f, 0x58, 0xc1]), None);
}

#[test]
fn audit_reports_each_category() {
    use audit::{Coverage, Gap, Source, audit};
    let a = audit(&decode64(&[0x0f, 0x58, 0x43, 0x08])).unwrap();
    assert_eq!(a.registers, Coverage::Known(Source::Usage));
    assert_eq!(a.memory, Coverage::Known(Source::Usage));
    assert_eq!(a.stack, Coverage::None);
    assert_eq!(a.flags, Coverage::None);
    assert_eq!(a.mxcsr, Coverage::Known(Source::Mxcsr));
    let int3 = audit(&decode64(&[0xcc])).unwrap();
    assert_eq!(int3.stack, Coverage::Unknown(Gap::Interrupt));
    assert!(!int3.complete());
    let push = audit(&decode64(&[0x50])).unwrap();
    assert_eq!(push.stack, Coverage::Known(Source::Usage));
    assert!(push.complete());
}

#[test]
fn classes_from_independent_references() {
    use audit::{Coverage, Source, audit};
    let truncating = Some(Mxcsr {
        rounding: false,
        daz: true,
        ftz: false,
        exceptions: MXCSR_IE | MXCSR_PE,
        image: None,
    });
    // VCVTTPS2DQS zmm2, zmm3 and VCVTTSS2SIS ecx, xmm2 saturate but keep
    // the class of the truncating conversions.
    assert_eq!(m(&[0x62, 0xf5, 0x7c, 0x48, 0x6d, 0xd3]), truncating);
    assert_eq!(m(&[0x62, 0xf5, 0x7e, 0x08, 0x6d, 0xca]), truncating);
    // VCVTTBF162IBS zmm2, zmm3 and VDPPHPS zmm2, zmm3, zmm4 use no MXCSR.
    let a = |b: &[u8]| audit(&decode64(b)).unwrap();
    for b in [
        &[0x62, 0xf5, 0x7f, 0x48, 0x68, 0xd3][..],
        &[0x62, 0xf2, 0x64, 0x48, 0x52, 0xd4],
    ] {
        assert_eq!(m(b), None);
        assert_eq!(a(b).mxcsr, Coverage::None);
    }
    let sat = a(&[0x62, 0xf5, 0x7c, 0x48, 0x6d, 0xd3]);
    assert_eq!(sat.mxcsr, Coverage::Known(Source::Mxcsr));
    // VCVT[T]{PS,PH}2I[U]BS saturate to bytes: XED 65b44abb (MXCSR, E2)
    // and bddisasm (IE and PE) report exceptions, and LLVM 21 gives MXCSR
    // to their embedded-rounding and SAE records.
    let to_int = |rounding| {
        Some(Mxcsr {
            rounding,
            daz: true,
            ftz: false,
            exceptions: MXCSR_IE | MXCSR_PE,
            image: None,
        })
    };
    let ibs = witness("vcvtph2ibs", &[0x62, 0xa5, 0x7c, 0x48, 0x69, 0xf7]);
    assert_eq!(mxcsr(&ibs), to_int(true));
    assert_eq!(audit(&ibs).unwrap().mxcsr, Coverage::Known(Source::Mxcsr));
    assert_eq!(m(&[0x62, 0xf5, 0x7d, 0x48, 0x69, 0xd3]), to_int(true));
    assert_eq!(m(&[0x62, 0xf5, 0x7d, 0x48, 0x68, 0xd3]), to_int(false));
    // VCVTPS2IUBS {rz-sae} and VCVTTPH2IUBS {sae} raise nothing.
    for b in [
        &[0x62, 0xf5, 0x7d, 0x78, 0x6b, 0xd3][..],
        &[0x62, 0xf5, 0x7c, 0x18, 0x6a, 0xd3],
    ] {
        let v = m(b).unwrap();
        assert_eq!(
            (v.rounding, v.daz, v.exceptions),
            (false, true, 0),
            "{b:02x?}"
        );
    }
}

#[test]
fn classes_from_bddisasm() {
    let cvt = |rounding, daz, exceptions: u8| {
        Some(Mxcsr {
            rounding,
            daz,
            ftz: exceptions & MXCSR_UE != 0,
            exceptions,
            image: None,
        })
    };
    // Integers wider than a signed word can exceed 65504: VCVTDQ2PH,
    // VCVTUW2PH, VCVTSI2SH from EAX and VCVTUSI2SH from RAX overflow, and
    // VCVTW2PH only rounds.
    let half = cvt(true, false, MXCSR_OE | MXCSR_PE);
    assert_eq!(m(&[0x62, 0xf5, 0x7c, 0x48, 0x5b, 0xd3]), half);
    assert_eq!(m(&[0x62, 0xf5, 0x7f, 0x48, 0x7d, 0xd3]), half);
    assert_eq!(m(&[0x62, 0xf5, 0x66, 0x08, 0x2a, 0xd0]), half);
    assert_eq!(m(&[0x62, 0xf5, 0xe6, 0x08, 0x7b, 0xd0]), half);
    assert_eq!(
        m(&[0x62, 0xf5, 0x7e, 0x48, 0x7d, 0xd3]),
        cvt(true, false, MXCSR_PE)
    );
    // VRNDSCALEPH and VRNDSCALESH can produce 2^-15, below the smallest
    // half-precision normal. VRNDSCALEPS and VREDUCEPH cannot underflow.
    let round = |exceptions| cvt(false, true, exceptions);
    assert_eq!(
        m(&[0x62, 0xf3, 0x7c, 0x48, 0x08, 0xd3, 0xf0]),
        round(MXCSR_IE | MXCSR_UE | MXCSR_PE)
    );
    assert_eq!(
        m(&[0x62, 0xf3, 0x64, 0x08, 0x0a, 0xd4, 0xf0]),
        round(MXCSR_IE | MXCSR_UE | MXCSR_PE)
    );
    assert_eq!(
        m(&[0x62, 0xf3, 0x7d, 0x48, 0x08, 0xd3, 0xf0]),
        round(MXCSR_IE | MXCSR_PE)
    );
    assert_eq!(
        m(&[0x62, 0xf3, 0x7c, 0x48, 0x56, 0xd3, 0x01]),
        round(MXCSR_IE | MXCSR_PE)
    );
    // The EVEX VCVTPH2PS raises only IE and ignores DAZ like the F16C form
    // measured below, and with SAE it consults nothing. VCVTPH2PSX keeps
    // the widening class.
    assert_eq!(
        m(&[0x62, 0xf2, 0x7d, 0x48, 0x13, 0xd3]),
        cvt(false, false, MXCSR_IE)
    );
    assert_eq!(m(&[0x62, 0xf2, 0x7d, 0x18, 0x13, 0xd3]), None);
    assert_eq!(
        m(&[0x62, 0xf6, 0x7d, 0x48, 0x13, 0xd3]),
        cvt(false, true, MXCSR_IE | MXCSR_DE)
    );
}

/// Form name, bytes, exceptions set, and whether RC, DAZ and FTZ change
/// the result or the flags.
type Measured = (&'static str, &'static [u8], u8, bool, bool, bool);

/// MXCSR use measured with tools/check_mxcsr.rs on the P-cores and E-cores
/// of an Intel Core Ultra 7 265 (coverage/x86-ultra7-265.md): the union of
/// the flags set with every exception masked, and whether the result or
/// the flags depend on RC, DAZ and FTZ.
#[rustfmt::skip]
const MEASURED: [Measured; 49] = {
    const IE: u8 = MXCSR_IE;
    const DE: u8 = MXCSR_DE;
    const ZE: u8 = MXCSR_ZE;
    const PE: u8 = MXCSR_PE;
    [
        ("addps", &[0x0f, 0x58, 0xc1], ARITH, true, true, true),
        ("mulps", &[0x0f, 0x59, 0xc1], ARITH, true, true, true),
        ("divps", &[0x0f, 0x5e, 0xc1], ARITH | ZE, true, true, true),
        ("sqrtps", &[0x0f, 0x51, 0xc1], IE | DE | PE, true, true, false),
        ("minps", &[0x0f, 0x5d, 0xc1], IE | DE, false, true, false),
        ("cmpps", &[0x0f, 0xc2, 0xc1, 0x01], IE | DE, false, true, false),
        ("rcpps", &[0x0f, 0x53, 0xc1], 0, false, false, false),
        ("rsqrtps", &[0x0f, 0x52, 0xc1], 0, false, false, false),
        ("cvtps2dq", &[0x66, 0x0f, 0x5b, 0xc1], IE | PE, true, true, false),
        ("cvttps2dq", &[0xf3, 0x0f, 0x5b, 0xc1], IE | PE, false, true, false),
        ("cvtdq2ps", &[0x0f, 0x5b, 0xc1], PE, true, false, false),
        ("cvtps2pd", &[0x0f, 0x5a, 0xc1], IE | DE, false, true, false),
        ("addpd", &[0x66, 0x0f, 0x58, 0xc1], ARITH, true, true, true),
        ("divsd", &[0xf2, 0x0f, 0x5e, 0xc1], ARITH | ZE, true, true, true),
        ("sqrtsd", &[0xf2, 0x0f, 0x51, 0xc1], IE | DE | PE, true, true, false),
        ("maxsd", &[0xf2, 0x0f, 0x5f, 0xc1], IE | DE, false, true, false),
        ("cvtpd2ps", &[0x66, 0x0f, 0x5a, 0xc1], ARITH, true, true, true),
        ("cvtsd2ss", &[0xf2, 0x0f, 0x5a, 0xc1], ARITH, true, true, true),
        ("cvtss2sd", &[0xf3, 0x0f, 0x5a, 0xc1], IE | DE, false, true, false),
        ("cvtpd2dq", &[0xf2, 0x0f, 0xe6, 0xc1], IE | PE, true, true, false),
        ("cvttpd2dq", &[0x66, 0x0f, 0xe6, 0xc1], IE | PE, false, true, false),
        ("cvtdq2pd", &[0xf3, 0x0f, 0xe6, 0xc1], 0, false, false, false),
        ("comiss", &[0x0f, 0x2f, 0xc1], IE | DE, false, true, false),
        ("ucomiss", &[0x0f, 0x2e, 0xc1], IE | DE, false, true, false),
        ("comisd", &[0x66, 0x0f, 0x2f, 0xc1], IE | DE, false, true, false),
        ("cvtsi2sd", &[0xf2, 0x0f, 0x2a, 0xc0], 0, false, false, false),
        ("cvtsi2sd", &[0xf2, 0x48, 0x0f, 0x2a, 0xc0], PE, true, false, false),
        ("cvtsi2ss", &[0xf3, 0x0f, 0x2a, 0xc0], PE, true, false, false),
        ("cvtsi2ss", &[0xf3, 0x48, 0x0f, 0x2a, 0xc0], PE, true, false, false),
        ("cvtpi2pd", &[0x66, 0x0f, 0x2a, 0xc0], 0, false, false, false),
        ("cvtpi2ps", &[0x0f, 0x2a, 0xc0], PE, true, false, false),
        ("haddps", &[0xf2, 0x0f, 0x7c, 0xc1], ARITH, true, true, true),
        ("addsubpd", &[0x66, 0x0f, 0xd0, 0xc1], ARITH, true, true, true),
        ("roundps", &[0x66, 0x0f, 0x3a, 0x08, 0xc1, 0x04], IE | PE, true, true, false),
        ("roundps", &[0x66, 0x0f, 0x3a, 0x08, 0xc1, 0x01], IE | PE, false, true, false),
        ("roundps", &[0x66, 0x0f, 0x3a, 0x08, 0xc1, 0x0c], IE, true, true, false),
        ("roundsd", &[0x66, 0x0f, 0x3a, 0x0b, 0xc1, 0x04], IE | PE, true, true, false),
        ("dpps", &[0x66, 0x0f, 0x3a, 0x40, 0xc1, 0xf1], ARITH, true, true, true),
        ("vfmadd231ps", &[0xc4, 0xe2, 0x71, 0xb8, 0xc1], ARITH, true, true, true),
        ("vfmadd231sd", &[0xc4, 0xe2, 0xf1, 0xb9, 0xc1], ARITH, true, true, true),
        ("vcvtph2ps", &[0xc4, 0xe2, 0x79, 0x13, 0xc1], IE, false, false, false),
        ("vcvtps2ph", &[0xc4, 0xe3, 0x79, 0x1d, 0xc8, 0x00], ARITH, false, true, false),
        ("vcvtps2ph", &[0xc4, 0xe3, 0x79, 0x1d, 0xc8, 0x04], ARITH, true, true, false),
        ("vcvtneps2bf16", &[0xc4, 0xe2, 0x7a, 0x72, 0xc1], 0, false, false, false),
        ("vcvtneeph2ps", &[0xc4, 0xe2, 0x79, 0xb0, 0x00], 0, false, false, false),
        ("vcvtneoph2ps", &[0xc4, 0xe2, 0x78, 0xb0, 0x00], 0, false, false, false),
        ("vbcstnesh2ps", &[0xc4, 0xe2, 0x79, 0xb1, 0x00], 0, false, false, false),
        ("vcvtneebf162ps", &[0xc4, 0xe2, 0x7a, 0xb0, 0x00], 0, false, false, false),
        ("vbcstnebf162ps", &[0xc4, 0xe2, 0x7a, 0xb1, 0x00], 0, false, false, false),
    ]
};

#[test]
fn measured_mxcsr() {
    for (name, bytes, exceptions, rounding, daz, ftz) in MEASURED {
        let i = witness(name, bytes);
        let expected = (exceptions != 0 || rounding || daz || ftz).then_some(Mxcsr {
            rounding,
            daz,
            ftz,
            exceptions,
            image: None,
        });
        assert_eq!(mxcsr(&i), expected, "{name} {bytes:02x?}");
    }
}

/// Witnesses of the XED 65b44abb inventory, with the name of their form.
fn witness<'a>(name: &str, bytes: &'a [u8]) -> varcha_core::Instruction<'a> {
    let i = decode64(bytes);
    assert_eq!(form_name(i.profile, i.code, i.modifiers), Some(name));
    i
}

#[test]
fn fp8_conversions_with_the_pinned_xed() {
    use audit::{Coverage, Source, audit};
    // LLVM 21 raises no exception and uses no MXCSR for the AVX10.2 FP8
    // conversions. XED 65b44abb drops the MXCSR attribute that 2025.06.08
    // listed and keeps exception class E4NF, or E4 for VCVTHF82PH.
    let independent: [(&str, &[u8]); 13] = [
        ("vcvthf82ph", &[0x62, 0xa5, 0x7f, 0x48, 0x1e, 0xf7]),
        ("vcvtph2bf8", &[0x62, 0xa2, 0x7e, 0x48, 0x74, 0xf7]),
        ("vcvtph2bf8s", &[0x62, 0xa5, 0x7e, 0x48, 0x74, 0xf7]),
        ("vcvtph2hf8", &[0x62, 0xa5, 0x7e, 0x48, 0x18, 0xf7]),
        ("vcvtph2hf8s", &[0x62, 0xa5, 0x7e, 0x48, 0x1b, 0xf7]),
        ("vcvt2ph2bf8", &[0x62, 0x82, 0x47, 0x40, 0x74, 0xf0]),
        ("vcvt2ph2bf8s", &[0x62, 0x85, 0x47, 0x40, 0x74, 0xf0]),
        ("vcvt2ph2hf8", &[0x62, 0x85, 0x47, 0x40, 0x18, 0xf0]),
        ("vcvt2ph2hf8s", &[0x62, 0x85, 0x47, 0x40, 0x1b, 0xf0]),
        ("vcvtbiasph2bf8", &[0x62, 0x82, 0x44, 0x40, 0x74, 0xf0]),
        ("vcvtbiasph2bf8s", &[0x62, 0x85, 0x44, 0x40, 0x74, 0xf0]),
        ("vcvtbiasph2hf8", &[0x62, 0x85, 0x44, 0x40, 0x18, 0xf0]),
        ("vcvtbiasph2hf8s", &[0x62, 0x85, 0x44, 0x40, 0x1b, 0xf0]),
    ];
    for (name, bytes) in independent {
        let i = witness(name, bytes);
        assert_eq!(mxcsr(&i), None, "{name}");
        let a = audit(&i).unwrap();
        assert_eq!(a.mxcsr, Coverage::None, "{name}");
        assert!(a.complete(), "{name}");
    }
    // Settled from the primary specifications (ACE v1/v2, Intel 319433-024,
    // Intel 327364-001, and AMD64 APM Vol. 4 26568).
    let no_mxcsr: [(&str, &[u8]); 3] = [
        ("vcvtbf162bf8", &[0x62, 0x02, 0xfe, 0x48, 0x74, 0xf5]),
        ("vcvtps2bf8", &[0x62, 0xf5, 0x7e, 0x48, 0x39, 0xc1]),
        ("vcvtbf82ps", &[0x62, 0xf5, 0xfc, 0x48, 0x36, 0xc1]),
    ];
    for (name, bytes) in no_mxcsr {
        let i = witness(name, bytes);
        assert_eq!(mxcsr(&i), None, "{name}");
        let a = audit(&i).unwrap();
        assert_eq!(a.mxcsr, Coverage::None, "{name}");
        assert!(a.complete(), "{name}");
    }
    let frcz = witness("vfrczps", &[0x8f, 0xe9, 0x78, 0x80, 0xc1]);
    assert_eq!(
        mxcsr(&frcz),
        Some(Mxcsr {
            rounding: true,
            daz: true,
            ftz: true,
            exceptions: MXCSR_IE | MXCSR_DE | MXCSR_UE | MXCSR_PE,
            image: None,
        })
    );
    assert_eq!(audit(&frcz).unwrap().mxcsr, Coverage::Known(Source::Mxcsr));
    let rcp28 = witness("vrcp28ps", &[0x62, 0xf2, 0x7d, 0x4b, 0xca, 0xd3]);
    assert_eq!(
        mxcsr(&rcp28),
        Some(Mxcsr {
            rounding: false,
            daz: false,
            ftz: false,
            exceptions: MXCSR_IE | MXCSR_ZE,
            image: None,
        })
    );
    assert_eq!(audit(&rcp28).unwrap().mxcsr, Coverage::Known(Source::Mxcsr));
    // EVEX {sae} on VRCP28PS suppresses IE and ZE; with no RC, DAZ or FTZ, nothing remains.
    let rcp28_sae = witness("vrcp28ps", &[0x62, 0xf2, 0x7d, 0x5b, 0xca, 0xd3]);
    assert_eq!(mxcsr(&rcp28_sae), None);
    let rsqrt28 = witness("vrsqrt28ps", &[0x62, 0xf2, 0x7d, 0x4b, 0xcc, 0xd3]);
    assert_eq!(
        mxcsr(&rsqrt28),
        Some(Mxcsr {
            rounding: false,
            daz: false,
            ftz: false,
            exceptions: MXCSR_IE | MXCSR_ZE,
            image: None,
        })
    );
    let exp2 = witness("vexp2ps", &[0x62, 0xf2, 0x7d, 0x4b, 0xc8, 0xd3]);
    assert_eq!(
        mxcsr(&exp2),
        Some(Mxcsr {
            rounding: false,
            daz: false,
            ftz: false,
            exceptions: MXCSR_IE | MXCSR_OE,
            image: None,
        })
    );
    let exp2_sae = witness("vexp2ps", &[0x62, 0xf2, 0x7d, 0x5b, 0xc8, 0xd3]);
    assert_eq!(mxcsr(&exp2_sae), None);
    #[cfg(feature = "encode")]
    {
        // KNC VEXP223PS raises OE only, flushes tiny results unconditionally, and
        // suppresses OE when MVEX {sae} (E=1, SSS=4) is set.
        let knc_exp2 = representative(KNIGHTS_CORNER, 0xd001_85c8, OperandShape::Register).unwrap();
        assert_eq!(knc_exp2.mnemonic, "vexp223ps");
        assert_eq!(
            mxcsr(&knc_exp2),
            Some(Mxcsr {
                rounding: false,
                daz: false,
                ftz: false,
                exceptions: MXCSR_OE,
                image: None,
            })
        );
        assert_eq!(
            audit(&knc_exp2).unwrap().mxcsr,
            Coverage::Known(Source::Mxcsr)
        );
        let mut knc_bytes = [0u8; 15];
        let n = encode(&knc_exp2, 0, &mut knc_bytes).unwrap();
        // MVEX byte 3: bit 7 is E (EH), bits 6:4 are SSS (100b = {sae} when E=1).
        knc_bytes[3] |= 0xc0;
        let (knc_exp2_sae, _) =
            decode(KNIGHTS_CORNER, &knc_bytes[..n], 0, State::default(), true).unwrap();
        assert_eq!(mxcsr(&knc_exp2_sae), None);
        // Remaining KNC floating-point classes (Intel 327364-001).
        let addsets = representative(KNIGHTS_CORNER, 0xd001_85cc, OperandShape::Register).unwrap();
        assert_eq!(
            mxcsr(&addsets),
            Some(Mxcsr {
                rounding: true,
                daz: true,
                ftz: true,
                exceptions: ARITH,
                image: None,
            })
        );
        let mut b = [0u8; 15];
        let n = encode(&addsets, 0, &mut b).unwrap();
        // MVEX {rz} (E=1, SSS=3 -> 0xb0) keeps exceptions and clears rounding;
        // {rz-sae} (E=1, SSS=7 -> 0xf0) clears both while keeping DAZ and FTZ.
        b[3] = (b[3] & 0x0f) | 0xb0;
        let (addsets_rz, _) = decode(KNIGHTS_CORNER, &b[..n], 0, State::default(), true).unwrap();
        assert_eq!(
            mxcsr(&addsets_rz),
            Some(Mxcsr {
                rounding: false,
                daz: true,
                ftz: true,
                exceptions: ARITH,
                image: None,
            })
        );
        b[3] = (b[3] & 0x0f) | 0xf0;
        let (addsets_rz_sae, _) =
            decode(KNIGHTS_CORNER, &b[..n], 0, State::default(), true).unwrap();
        assert_eq!(
            mxcsr(&addsets_rz_sae),
            Some(Mxcsr {
                rounding: false,
                daz: true,
                ftz: true,
                exceptions: 0,
                image: None,
            })
        );
        for (code, expected) in [
            (
                0xd801_81cb,
                Mxcsr {
                    rounding: true,
                    daz: false,
                    ftz: false,
                    exceptions: MXCSR_PE,
                    image: None,
                },
            ),
            (
                0xd801_85cb,
                Mxcsr {
                    rounding: false,
                    daz: true,
                    ftz: false,
                    exceptions: MXCSR_IE | MXCSR_PE,
                    image: None,
                },
            ),
            (
                0xd801_8552,
                Mxcsr {
                    rounding: false,
                    daz: true,
                    ftz: false,
                    exceptions: MXCSR_IE | MXCSR_PE,
                    image: None,
                },
            ),
            (
                0xd001_8555,
                Mxcsr {
                    rounding: false,
                    daz: true,
                    ftz: false,
                    exceptions: MXCSR_IE,
                    image: None,
                },
            ),
            (
                0xd001_85cb,
                Mxcsr {
                    rounding: false,
                    daz: false,
                    ftz: false,
                    exceptions: MXCSR_IE | MXCSR_ZE,
                    image: None,
                },
            ),
        ] {
            let i = representative(KNIGHTS_CORNER, code, OperandShape::Register).unwrap();
            assert_eq!(mxcsr(&i), Some(expected), "{code:08x} {}", i.mnemonic);
        }
    }
}

#[test]
fn interrupt_and_vm_entry_flags() {
    use audit::{Coverage, Source, audit};
    let all = STATUS | IF | DF | AC;
    let int3 = decode64(&[0xcc]);
    let f = flags(&int3, None);
    assert_eq!((f.effects.read, f.effects.cleared), (all, IF));
    assert_eq!((f.may_preserve, f.definitely_overwritten), (IF, 0));
    assert_eq!(audit(&int3).unwrap().flags, Coverage::Known(Source::Flags));
    let p16 = varcha_core::Profile {
        mode: 16,
        ..DEFAULT
    };
    let (int16, _) = decode(p16, &[0xcd, 0x21], 0, State::default(), true).unwrap();
    assert_eq!(flags(&int16, None).may_preserve, IF | AC);
    for bytes in [
        &[0x0f, 0x01, 0xc2][..],
        &[0x0f, 0x01, 0xc3],
        &[0x0f, 0x01, 0xd8],
    ] {
        let i = decode64(bytes);
        assert_eq!(analyze(&i, None).written, all, "{bytes:02x?}");
        assert_eq!(audit(&i).unwrap().flags, Coverage::Known(Source::Flags));
    }
}
