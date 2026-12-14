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
    let op = |rounding, exceptions| {
        Some(Mxcsr {
            rounding,
            daz: true,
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
    let cvt = |rounding, daz, exceptions| {
        Some(Mxcsr {
            rounding,
            daz,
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
    let rz = m(&[0x62, 0xf1, 0x7c, 0x78, 0x58, 0xc1]).unwrap();
    assert_eq!((rz.rounding, rz.exceptions), (false, 0));
    let plain = m(&[0x62, 0xf1, 0x7c, 0x48, 0x58, 0xc1]).unwrap();
    assert_eq!((plain.rounding, plain.exceptions), (true, ARITH));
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
