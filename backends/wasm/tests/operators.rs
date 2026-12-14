#![cfg(feature = "encode")]
use varcha_core::*;
use varcha_wasm::*;
fn one(b: &[u8]) -> Result<Instruction<'_>> {
    Ok(decode(DEFAULT, b, 0, State::default(), true)?.0)
}
#[test]
fn inventory() {
    assert_eq!(
        (0..256)
            .filter(|c| name(*c).is_some()
                && !matches!(
                    *c,
                    8 | 10 | 0x12..=0x15 | 0x1c | 0x1f | 0x25 | 0x26 | 0xc0..
                ))
            .count(),
        172
    );
    assert_eq!(name(0xa6), Some("f64.copysign"));
    assert_eq!(name(0xbf), Some("f64.reinterpret_i64"));
    for c in (0..256).chain(0xfc00..=0xfc11) {
        if name(c).is_none() {
            continue;
        }
        let mut data = [0; 12];
        data[0] = c as u8;
        if c >= 0xfc00 {
            data[0] = 0xfc;
            data[1] = c as u8
        }
        if c == 0xd0 {
            data[1] = 0x70
        }
        let i = one(&data).unwrap();
        assert_eq!(i.code, c);
        for split in 0..i.bytes.len() {
            assert!(matches!(
                decode(DEFAULT, &data[..split], 0, State::default(), false),
                Err(Error::NeedMore(_))
            ));
            assert_eq!(one(&data[..split]), Err(Error::Truncated));
        }
        let mut out = [0xab; 12];
        if matches!(c, 8 | 10 | 0x12..=0x15 | 0x1f | 0xd3..=0xd6) {
            assert!(!i.available);
            assert_eq!(encode(&i, 0, &mut out), Err(Error::Profile));
            continue;
        }
        let n = encode(&i, 0, &mut out).unwrap();
        assert_eq!(i.bytes, &out[..n]);
    }
}
#[test]
fn integers() {
    assert_eq!(one(&[2, 0xff, 0x7f]), Err(Error::Invalid));
    assert_eq!(one(&[2, 0xc0, 0x7f]), Err(Error::Invalid));
    assert_eq!(one(&[2, 0x80, 0]).unwrap().operands[0], Operand::Signed(0));
    for v in [
        i64::MIN,
        i32::MIN as i64,
        -65,
        -64,
        -1,
        0,
        63,
        64,
        i32::MAX as i64,
        i64::MAX,
    ] {
        let mut data = [0; 12];
        let i = instruction(DEFAULT, 0x42, &[Operand::Signed(v)]).unwrap();
        let n = encode(&i, 0, &mut data).unwrap();
        assert_eq!(one(&data[..n]).unwrap().operands[0], Operand::Signed(v))
    }
    let i = one(&[0x41, 0xff, 0x7f]).unwrap();
    assert_eq!(i.operands[0], Operand::Signed(-1));
    let mut b = [0; 2];
    assert_eq!(encode(&i, 0, &mut b), Ok(2));
    assert_eq!(b, [0x41, 0x7f]);
    for last in [8, 0x77, 0x80] {
        assert_eq!(one(&[0x41, 128, 128, 128, 128, last]), Err(Error::Invalid))
    }
    assert_eq!(one(&[0x20, 128, 128, 128, 128, 16]), Err(Error::Invalid));
    assert_eq!(one(&[0xfd]), Err(Error::Truncated));
    assert_eq!(one(&[0xfd, 1]), Err(Error::Truncated));
    assert_eq!(one(&[0xfd, 0x9a, 1]), Err(Error::Unsupported));
}
#[test]
fn expressions() {
    let mut first = [Frame::Block; 1];
    let mut next = [Frame::Block; 2];
    let mut expr = Expression::new(&mut first);
    expr.step(DEFAULT, &[4, 0x40], 0, false).unwrap();
    assert_eq!(expr.step(DEFAULT, &[3], 2, false), Err(Error::NeedMore(1)));
    assert_eq!(
        expr.step(DEFAULT, &[3, 0x40], 2, false),
        Err(Error::Scratch(2))
    );
    assert_eq!(expr.depth(), 1);
    let mut expr = expr.grow(&mut next).ok().unwrap();
    expr.step(DEFAULT, &[3, 0x40], 2, true).unwrap();
    let t = expr.step(DEFAULT, &[14, 2, 1, 2, 0], 4, true).unwrap();
    assert_eq!(t.operands[0], Operand::Bytes(&[1, 2]));
    assert_eq!(expr.step(DEFAULT, &[12, 3], 9, true), Err(Error::Range));
    assert_eq!(expr.step(DEFAULT, &[5], 9, true), Err(Error::Context));
    for op in [11, 5, 11] {
        expr.step(DEFAULT, &[op], 9, true).unwrap();
    }
    assert_eq!(expr.finish(), Err(Error::Truncated));
    expr.step(DEFAULT, &[11], 12, true).unwrap();
    expr.finish().unwrap();
}
#[test]
fn memory() {
    let b = [0x28, 0x42, 1, 128, 128, 128, 128, 16];
    let p = DEFAULT.with_options(MULTI_MEMORY | MEMORY64);
    let i = decode(p, &b, 0, State::default(), true).unwrap().0;
    assert_eq!(
        i.operands(),
        &[Operand::Imm(2), Operand::Index(1), Operand::Imm(1 << 32)]
    );
    assert_eq!(one(&b), Err(Error::Invalid));
    let mut dst = [0; 8];
    encode(&i, 0, &mut dst).unwrap();
    assert_eq!(dst, b)
}
