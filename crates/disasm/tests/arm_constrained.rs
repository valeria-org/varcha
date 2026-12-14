//! Retention is distinct from permission to emit an instruction.
#![cfg(all(feature = "arm", feature = "encode", feature = "format"))]
use varcha::*;

#[test]
fn should_be_fields_preserved_only_on_replay() {
    let p = arm::A64
        .with_options(arm::FLAGM2 | arm::FP16)
        .with_extensions(arm::ext::SB);
    for (code, shift, range, flag) in [
        (0xd500_401fu32, 8, 1..16, arm::SYSTEM_SBZ),
        (0xd500_403f, 8, 1..16, arm::SYSTEM_SBZ),
        (0xd500_405f, 8, 1..16, arm::SYSTEM_SBZ),
        (0xd503_30ff, 8, 1..16, arm::SYSTEM_SBZ),
        (0x9b42_0020, 10, 0..31, arm::INTEGER_SBO),
        (0x9bc2_0020, 10, 0..31, arm::INTEGER_SBO),
        (0x1e20_2068, 16, 1..32, arm::FP_SBZ),
        (0x1e60_2078, 16, 1..32, arm::FP_SBZ),
        (0x1ee0_2078, 16, 1..32, arm::FP_SBZ),
    ] {
        for field in range {
            let bytes = (code | field << shift).to_le_bytes();
            let mut reader = Decoder::with_ip(p, &bytes, 4).unwrap();
            let i = reader.try_decode().unwrap().unwrap();
            assert_eq!(i.modifiers, flag);
            let mut buf = [0xcc; 4];
            assert_eq!(encode(&i, 4, &mut buf), Err(Error::Profile));
            assert_eq!(i.replay(8, &mut buf), Err(Error::Context));
            let mut edit = i.edit();
            edit.available = true;
            assert_eq!(encode(&edit, 4, &mut buf), Err(Error::Operand));
            assert_eq!(buf, [0xcc; 4]);
            assert_eq!(i.replay(4, &mut buf), Ok(4));
            assert_eq!(buf, bytes);
        }
    }
}

#[test]
fn overlapping_transfers_can_be_replayed_but_cannot_be_emitted() {
    let stream = [0, 0, 0xe0, 0xad, 0, 0x0c, 0x20, 0xf8];
    let mut decoder = Decoder::with_ip(arm::A64.with_options(arm::PAUTH), &stream, 0x1000).unwrap();
    for (n, expected) in ["ldp q0, q0, [x0, #-1024]!", "ldraa x0, [x0, #0]!"]
        .iter()
        .enumerate()
    {
        let i = decoder.try_decode().unwrap().unwrap();
        assert_eq!(i.ip, 0x1000 + n as u64 * 4);
        assert!(arm::load::effects(&i).unwrap().constrained);
        let mut text = String::new();
        format(&i, Syntax::default(), &mut text).unwrap();
        assert_eq!(&text, expected);
        let mut buf = [0xcc; 4];
        assert_eq!(encode(&i, i.ip, &mut buf), Err(Error::Profile));
        assert_eq!(i.replay(i.ip + 4, &mut buf), Err(Error::Context));
        assert_eq!(buf, [0xcc; 4]);
        assert_eq!(i.replay(i.ip, &mut buf), Ok(4));
        assert_eq!(buf, stream[4 * n..4 * n + 4]);
        let mut edit = i.edit();
        edit.available = true;
        assert_eq!(encode(&edit, edit.ip, &mut buf), Err(Error::Operand));
    }
    assert!(decoder.try_decode().unwrap().is_none());
}
