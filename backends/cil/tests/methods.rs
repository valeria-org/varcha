#![cfg(feature = "encode")]
use varcha_cil::*;
use varcha_core::*;
#[cfg(feature = "info")]
#[test]
fn variable_input_arity_preserves_known_outputs() {
    for (bytes, pushes) in [
        (&[0x2a][..], Some(0)),
        (&[0x73, 1, 0, 0, 6], Some(1)),
        (&[0xdd, 0, 0, 0, 0], Some(0)),
        (&[0xde, 0], Some(0)),
        (&[0x28, 1, 0, 0, 6], None),
    ] {
        let (i, _) = decode(DEFAULT, bytes, 0, State::default(), true).unwrap();
        assert_eq!((i.effects.pop, i.effects.push), (None, pushes));
    }
}
#[test]
fn mono_profiles() {
    for (profile, expected) in [(DEFAULT, 0), (MONO_612, 31), (MONO, 34)] {
        let mut count = 0;
        for b in 0..=255 {
            let bytes = [0xf0, b, 1, 2, 3, 4];
            let result = decode(profile, &bytes, 0, State::default(), true);
            let valid = profile != DEFAULT
                && b <= if profile == MONO { 35 } else { 32 }
                && !matches!(b, 17 | 18);
            assert_eq!(result.is_ok(), valid);
            if let Ok((i, _)) = result {
                count += 1;
                let mut out = [0; 6];
                let n = encode(&i, 0, &mut out).unwrap();
                assert_eq!(&out[..n], i.bytes);
                assert_eq!(
                    decode(profile, &bytes[..n - 1], 0, State::default(), false),
                    Err(Error::NeedMore(1))
                );
            }
        }
        assert_eq!(count, expected)
    }
}
fn one(b: &[u8]) -> Result<Instruction<'_>> {
    Ok(decode(DEFAULT, b, 0, State::default(), true)?.0)
}
#[test]
fn inventory() {
    let mut count = 0;
    for h in [0, 0xfe00] {
        for l in 0..=255 {
            let c = h + l;
            if name(c).is_none() {
                continue;
            }
            count += 1;
            let mut data = [0u8; 10];
            if h == 0 {
                data[0] = l as u8
            } else {
                data[0] = 0xfe;
                data[1] = l as u8
            }
            if c == 0xfe12 {
                data[2] = 4
            }
            let p = DEFAULT.with_options(RAW_PREFIXES);
            let i = decode(p, &data, 0, State::default(), true).unwrap().0;
            assert_eq!(i.code, c);
            for split in 0..i.bytes.len() {
                assert!(matches!(
                    decode(p, &data[..split], 0, State::default(), false),
                    Err(Error::NeedMore(_))
                ));
                assert_eq!(
                    decode(p, &data[..split], 0, State::default(), true),
                    Err(Error::Truncated)
                );
            }
            let mut out = [0xab; 10];
            let n = encode(&i, 0, &mut out).unwrap();
            assert_eq!(i.bytes, &out[..n]);
        }
    }
    assert_eq!(count, 219)
}
#[test]
fn groups() {
    let bytes = [0xfe, 0x12, 2, 0xfe, 0x13, 0x4a];
    let i = one(&bytes).unwrap();
    assert_eq!(i.opcode_offset, 5);
    assert_eq!(i.mnemonic(), "ldind.i4");
    let mut out = [0; 6];
    encode(&i, 0, &mut out).unwrap();
    assert_eq!(out, bytes);
    assert_eq!(one(&[0xfe, 0x12, 3, 0x4a]), Err(Error::Invalid));
    assert_eq!(one(&[0xfe, 0x13, 0x2a]), Err(Error::Invalid));
    assert_eq!(one(&[0xfe, 0x16, 1]), Err(Error::Truncated));
}
#[test]
fn static_virtual_prefix_is_separate_from_ecma_and_raw_mode() {
    for op in [&[0x28][..], &[0xfe, 0x06]] {
        let b = [&[0xfe, 0x16, 1, 0, 0, 0x1b][..], op, &[5, 0, 0, 0x0a]].concat();
        assert_eq!(one(&b), Err(Error::Invalid));
        let p = DEFAULT.with_options(STATIC_VIRTUAL);
        let (mut i, _) = decode(p, &b, 0, State::default(), true).unwrap();
        assert_eq!(i.opcode_offset, 6);
        assert_eq!(i.bytes, b);
        let mut out = [0; 12];
        let n = encode(&i, 0, &mut out).unwrap();
        assert_eq!(&out[..n], b);
        i.profile = DEFAULT;
        assert_eq!(encode(&i, 0, &mut out), Err(Error::Invalid));
        let raw = p.with_options(STATIC_VIRTUAL | RAW_PREFIXES);
        assert_eq!(
            decode(raw, &b, 0, State::default(), true).unwrap().0.bytes,
            &b[..6]
        );
    }
}

#[test]
fn table() {
    let mut b = [0; 261];
    b[0] = 0x45;
    b[1] = 64;
    b[5..9].copy_from_slice(&(-261i32).to_le_bytes());
    let i = one(&b).unwrap();
    assert_eq!(
        switch_targets(&i).unwrap().collect::<Vec<_>>(),
        [vec![0], vec![261; 63]].concat()
    );
    for split in 1..261 {
        assert_eq!(one(&b[..split]), Err(Error::Truncated))
    }
    let mut out = [0x55; 261];
    assert_eq!(
        encode(&i, 0x100, &mut out[..260]),
        Err(Error::Capacity(261))
    );
    assert_eq!(out, [0x55; 261]);
    encode(&i, 0x100, &mut out).unwrap();
    let j = decode(DEFAULT, &out, 0x100, State::default(), true)
        .unwrap()
        .0;
    assert!(switch_targets(&i).unwrap().eq(switch_targets(&j).unwrap()))
}
#[test]
fn branch() {
    let mut i = one(&[0x2b, 0x7f]).unwrap();
    assert_eq!(i.operands[0], Operand::Target(129));
    assert_eq!(encode(&i, 300, &mut []), Err(Error::Range));
    assert!(promote(&mut i));
    let mut b = [0; 5];
    encode(&i, 300, &mut b).unwrap();
    assert_eq!(b, [0x38, 0x50, 0xff, 0xff, 0xff]);
}
