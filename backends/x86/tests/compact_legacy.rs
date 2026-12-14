//! Legacy-mode values independent of the shared scalar expansion code.
use varcha_core::{Error, Flow, Operand, Profile, Target};
use varcha_x86::{
    ADDR_OVERRIDE, CompactDecoder, EARLY_16, HINT_F2, INVALID_LOCK, LOCK, NO_CMOV, REL_IP_OVERRIDE,
    Register, STRICT_ENCODING, Span, has_bnd_prefix,
};

#[test]
fn historical_map_precedes_packed_sse() {
    use varcha_x86::{HISTORICAL, HistoricalOp, UMOV, historical_op, width};
    for mode in [16, 32] {
        let p = Profile::new(Target::X86, mode);
        let modern = CompactDecoder::new(p).unwrap();
        for dialect in [UMOV, HISTORICAL] {
            let old = CompactDecoder::new(p.with_extensions_hi(dialect)).unwrap();
            for byte in 0x10..=0x13 {
                let b = [0x0f, byte, 0xce];
                let v = old.decode(&b, 0, true).unwrap();
                assert_eq!(v.mnemonic(), "umov");
                assert_eq!(historical_op(&v.expand()), Some(HistoricalOp::Umov));
                assert_eq!(
                    width(&v.expand()),
                    if byte & 1 == 0 { 8 } else { mode as u16 }
                );
                assert_eq!(v.summary(3), old.summary_at(&b, 0, 3, true).unwrap());
                assert_eq!(v.fields().modrm, Some(2));
                if byte <= 0x11 {
                    assert_eq!(modern.decode(&b, 0, true).unwrap().mnemonic(), "movups");
                }
            }
        }
    }
}

fn decoder(bits: u32) -> CompactDecoder {
    CompactDecoder::new(Profile::new(Target::X86, bits)).unwrap()
}

#[test]
fn legacy_addressing_and_field_order() {
    let d = decoder(16);
    let add = d.decode(&[0x01, 0x00], 0, true).unwrap();
    let bx = Register::gpr(3, 16).unwrap().id();
    assert!(
        matches!(add.operands(), [Operand::Mem(m), Operand::Reg(r), ..]
        if (m.base,m.index,m.scale,m.width,r)==(bx,Register::SI.id(),1,16,Register::AX.id()))
    );
    let abs = d.decode(&[0x8b, 6, 0x80, 0xff], 0, true).unwrap();
    assert!(matches!(abs.operands()[1], Operand::Mem(m)
        if (m.base,m.index,m.displacement,m.target)==(0,0,0xff80,None)));
    let raw = [0x67, 0x66, 0x83, 0x04, 0x25, 0xf0, 0xff, 0xff, 0xff, 0x80];
    let x = d.decode(&raw, u64::MAX, true).unwrap();
    assert_eq!(x.modifiers(), ADDR_OVERRIDE);
    assert_eq!(x.fields().prefixes.len, 2);
    assert_eq!(x.fields().modrm, Some(3));
    assert_eq!(x.fields().sib, Some(4));
    assert_eq!(x.fields().displacement, Some(Span { offset: 5, len: 4 }));
    assert_eq!(x.fields().immediate, Some(Span { offset: 9, len: 1 }));
    assert!(
        matches!(x.operands(), [Operand::Mem(m),Operand::Signed(-128),..]
        if m.target.is_none() && m.displacement==0xffff_fff0 && m.width==32)
    );
    for (n, needed) in [(3, 1), (4, 1), (5, 4), (6, 3), (7, 2), (8, 1), (9, 1)] {
        assert_eq!(d.decode(&raw[..n], 0, false), Err(Error::NeedMore(needed)));
        assert_eq!(d.summary(&raw[..n], 0, true), Err(Error::Truncated));
    }
    let d = decoder(32);
    let addr = d.decode(&[0x67, 0x01, 0x84, 0x80, 0xff], 0, true).unwrap();
    assert_eq!(addr.fields().sib, None);
    assert!(matches!(addr.operands()[0], Operand::Mem(m)
        if (m.base,m.index,m.displacement,m.width)==(Register::SI.id(),0,-128,32)));
}

#[test]
fn ip_width_is_independent_of_address_width() {
    for (mode, raw, expected) in [
        (16, &[0x75, 4][..], 4),
        (16, &[0x67, 0x75, 4], 5),
        (16, &[0x66, 0x75, 4], 0x10005),
        (16, &[0x66, 0x67, 0x0f, 0x84, 0, 0, 0, 0], 0x10006),
        (32, &[0x75, 4], 0x10004),
        (32, &[0x66, 0x75, 4], 5),
        (32, &[0x67, 0x66, 0x0f, 0x84, 0, 0], 4),
    ] {
        let d = decoder(mode);
        let x = d.decode(raw, 0xfffe, true).unwrap();
        assert_eq!(x.flow(), Flow::Conditional);
        assert_eq!(x.operands()[0], Operand::Target(expected));
        assert_eq!(
            x.modifiers() & REL_IP_OVERRIDE != 0,
            raw.starts_with(&[0x66, 0x75])
        );
    }
    let d = decoder(32);
    assert_eq!(
        d.decode(&[0xeb, 0xfc], 0, true).unwrap().operands()[0],
        Operand::Target(0xffff_fffe)
    );
    let b = d
        .decode(&[0x66, 0xf2, 0xe9, 0xfb, 0xff], 0xfffe, true)
        .unwrap();
    assert_eq!(b.operands()[0], Operand::Target(0xfffe));
    assert!(has_bnd_prefix(&b.expand()));
}

#[test]
fn mode_changes_prefixes_and_availability() {
    for mode in [16, 32] {
        let p = Profile::new(Target::X86, mode);
        let strict = CompactDecoder::new(p.with_options(STRICT_ENCODING | NO_CMOV)).unwrap();
        let inc = strict.decode(&[0x40, 0x90], 0, true).unwrap();
        assert_eq!((inc.len(), inc.mnemonic()), (1, "inc"));
        assert_eq!(inc.fields().prefixes.len, 0);
        assert_eq!(
            inc.operands()[0],
            Operand::Reg(Register::gpr(0, mode as u16).unwrap().id())
        );
        assert!(
            strict
                .decode(&[0x82, 0xc0, 1], 0, true)
                .unwrap()
                .is_available()
        );
        assert!(
            !strict
                .decode(&[0x0f, 0x44, 0xc0], 0, true)
                .unwrap()
                .is_available()
        );
        let update = strict.decode(&[0xf0, 0xf2, 0x01, 0x01], 0, true).unwrap();
        assert_eq!(update.modifiers(), LOCK | HINT_F2);
        let invalid = [0xf0, 0x01, 0xc0];
        assert_eq!(strict.summary(&invalid, 0, true), Err(Error::Invalid));
        let normal = decoder(mode);
        let x = normal.decode(&invalid, 0, true).unwrap();
        assert_eq!(x.modifiers(), LOCK | INVALID_LOCK);
        assert!(!x.is_available());
    }
    let early =
        CompactDecoder::new(Profile::new(Target::X86, 16).with_extensions_2(EARLY_16)).unwrap();
    assert_eq!(early.decode(&[0x0f], 0, true).unwrap().mnemonic(), "pop");
    assert_eq!(
        early.decode(&[0x66, 0xfe], 0, true).unwrap().flow(),
        Flow::Conditional
    );
    assert_eq!(early.decode(&[0xc1], 0, true).unwrap().mnemonic(), "ret");
}

#[test]
fn x87_environment_size_and_address_size_are_independent() {
    use varcha_x86::{DEFAULT, NO_SSE3, NO_X87, OLD_FPU};
    for mode in [16, 32] {
        let p = Profile { mode, ..DEFAULT };
        let d = CompactDecoder::new(p).unwrap();
        let data = [0x66, 0x67, 0xd9, 0x24, 0x25, 0x11, 0x22, 0x33, 0x44];
        let env = d.decode(&data, 0, true).unwrap();
        assert_eq!(env.mnemonic(), "fldenv");
        assert_eq!(env.modifiers(), ADDR_OVERRIDE);
        assert_eq!(env.opcode_offset(), 2);
        let width = if mode == 16 { 224 } else { 112 };
        assert_eq!(env.len(), if mode == 16 { 9 } else { 4 });
        assert!(matches!(env.operands()[0],Operand::Mem(m) if m.width==width));
        assert_eq!(env.fields().sib, (mode == 16).then_some(4));
        for n in 0..env.len() {
            assert_eq!(d.decode(&data[..n], 0, true), Err(Error::Truncated));
            let need = if n < 5 { 1 } else { 9 - n };
            assert_eq!(d.summary(&data[..n], 0, false), Err(Error::NeedMore(need)));
        }
        let old = d.decode(&[0xdf, 0xe1], 0, true).unwrap();
        assert_eq!(old.mnemonic(), "fnstdw");
        assert!(!old.is_available());
        let enabled = CompactDecoder::new(p.with_extensions_hi(p.extensions_hi | OLD_FPU)).unwrap();
        assert!(enabled.summary(old.bytes(), 0, false).unwrap().available);
        let strict = CompactDecoder::new(p.with_options(p.options | STRICT_ENCODING)).unwrap();
        assert_eq!(strict.summary(old.bytes(), 0, true), Err(Error::Invalid));
        for (blocked, op) in [
            (NO_X87, [0xd8, 0xc0]),
            (NO_CMOV, [0xda, 0xc0]),
            (NO_SSE3, [0xdb, 0x08]),
        ] {
            let restricted = CompactDecoder::new(p.with_options(p.options | blocked)).unwrap();
            assert!(d.summary(&op, 0, true).unwrap().available);
            assert!(!restricted.decode(&op, 0, true).unwrap().is_available());
        }
    }
}
