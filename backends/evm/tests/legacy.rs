use varcha_core::{Error, Flow, State};
use varcha_evm::*;
#[test]
fn legacy_space() {
    // Cross-check by assigned regions and activation epochs, independent of descriptors.
    for version in FORKS {
        let mut assigned = 0;
        for b in 0u8..=255 {
            let since = match b {
                0x00..=0x0b
                | 0x10..=0x1a
                | 0x20
                | 0x30..=0x3c
                | 0x40..=0x45
                | 0x50..=0x5b
                | 0x60..=0x9f
                | 0xa0..=0xa4
                | 0xf0..=0xf3
                | 0xfe
                | 0xff => 0,
                0xf4 => 1,
                0x3d | 0x3e | 0xfa | 0xfd => 2,
                0x1b..=0x1d | 0x3f | 0xf5 => 3,
                0x46 | 0x47 => 4,
                0x48 => 5,
                0x5f => 7,
                0x49 | 0x4a | 0x5c..=0x5e => 8,
                0x1e => 10,
                _ => 11,
            };
            let mut raw = [0; 33];
            raw[0] = b;
            let (i, _) = decode(version.profile(), &raw, 13, State::default(), true).unwrap();
            assert_eq!(i.code, b as u32);
            assert_eq!(i.available, version as u32 >= since, "{version:?} {b:x}");
            if !i.available {
                assert_eq!(i.flow, Flow::Trap)
            }
            if i.available && b != 0xfe {
                assigned += 1;
            }
            #[cfg(feature = "encode")]
            if i.available {
                let mut out = [1; 33];
                let n = encode(&i, 13, &mut out).unwrap();
                assert_eq!(&out[..n], i.bytes);
            }
        }
        if version == Fork::Osaka {
            assert_eq!(assigned, 149);
        }
    }
    assert_eq!(opcode(0x44, Fork::London).unwrap().name, "DIFFICULTY");
    assert_eq!(opcode(0x44, Fork::Paris).unwrap().name, "PREVRANDAO");
    assert_eq!(opcode(0x8f, Fork::Paris).unwrap().depth, 16);
    assert_eq!(opcode(0x9f, Fork::Paris).unwrap().depth, 17);
}
#[test]
fn all_528_short_pushes() {
    let mut raw = [0xa9; 33];
    for width in 1usize..=32 {
        raw[0] = 0x5f + width as u8;
        for available in 0..width {
            let input = &raw[..1 + available];
            assert_eq!(
                decode(DEFAULT, input, 3, State::default(), false),
                Err(Error::NeedMore(width - available))
            );
            let (i, _) = decode(DEFAULT, input, 3, State::default(), true).unwrap();
            assert_eq!(i.bytes, input);
            assert_eq!(i.advance, 1 + width as u64);
            let mut expected = [0; 32];
            expected[32 - width..32 - width + available].fill(0xa9);
            assert_eq!(push_value(&i), Ok(expected));
            #[cfg(feature = "encode")]
            {
                let mut out = [0x55; 33];
                assert_eq!(
                    encode(&i, 3, &mut out[..width]),
                    Err(Error::Capacity(width + 1))
                );
                assert_eq!(out, [0x55; 33]);
                assert_eq!(encode(&i, 3, &mut out), Ok(width + 1));
                assert_eq!(&out[..input.len()], input);
                assert!(out[input.len()..=width].iter().all(|b| *b == 0));
            }
        }
    }
}
#[test]
fn legacy_boundaries_and_movement() {
    let input = [0xef, 0, 0x62, 0x5b, 0x5b, 0x5b, 0x5b];
    let (i, _) = decode(DEFAULT, &input, 0, State::default(), true).unwrap();
    assert_eq!(i.bytes, &[0xef]);
    assert!(!i.available);
    for offset in 0..=input.len() {
        assert_eq!(is_jumpdest(&input, offset), offset == 6);
    }
    for b in [0x38, 0x39, 0x56, 0x57, 0x58] {
        let bytes = [b];
        let (i, _) = decode(DEFAULT, &bytes, 0, State::default(), true).unwrap();
        assert_eq!(check_move(&i), Err(Error::Context));
    }
}
#[cfg(feature = "asm")]
#[test]
fn assemble_and_edit() {
    use varcha_core::Operand;
    let mut out = [0; 33];
    let zero = push_u64(Fork::Paris, 0);
    assert_eq!(encode(&zero, 0, &mut out), Ok(2));
    assert_eq!(&out[..2], &[0x60, 0]);
    assert_eq!(push_u64(Fork::Shanghai, 0).code, 0x5f);
    let mut i = push(Fork::Osaka, &[0xde, 0xad]).unwrap();
    i.operands[0] = Operand::Target(0x1234);
    assert_eq!(encode(&i, 0, &mut out), Ok(3));
    assert_eq!(&out[..3], &[0x61, 0x12, 0x34]);
    i.operands[0] = Operand::Imm(0x10000);
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Range));
}
#[cfg(feature = "format")]
#[test]
fn renders_semantic_push() {
    let mut s = String::new();
    let (i, _) = decode(DEFAULT, &[0x62, 0xab], 0, State::default(), true).unwrap();
    format(&i, varcha_core::Syntax::Default, &mut s).unwrap();
    assert_eq!(s, "PUSH3 0xab0000");
}

#[test]
#[ignore = "set VARCHA_EVM_FIXTURES to the Architectura EVM fixture directory"]
fn published_contracts() {
    use std::{fs, path::PathBuf};
    let root = PathBuf::from(std::env::var_os("VARCHA_EVM_FIXTURES").unwrap());
    for (name, len) in [
        ("weth9", 3124),
        ("usdc_proxy", 2186),
        ("zeroex_proxy", 1229),
        ("uniswap_v3_router", 12070),
        ("seaport_1_1", 24446),
    ] {
        let input = fs::read_to_string(root.join(format!("{name}.hex"))).unwrap();
        let data = input.trim().trim_start_matches("0x");
        let bytes: Vec<_> = (0..data.len())
            .step_by(2)
            .map(|p| u8::from_str_radix(&data[p..p + 2], 16).unwrap())
            .collect();
        assert_eq!(bytes.len(), len);
        let mut skip = 0;
        let mut cursor = 0;
        for (pos, &byte) in bytes.iter().enumerate() {
            if byte == 0x5b {
                assert_eq!(is_jumpdest(&bytes, pos), skip == 0);
            }
            if skip > 0 {
                skip -= 1;
                continue;
            }
            assert_eq!(cursor, pos);
            if (0x60..=0x7f).contains(&byte) {
                skip = usize::from(byte - 0x5f)
            }
            let (op, _) = decode(
                DEFAULT,
                &bytes[cursor..],
                cursor as u64,
                State::default(),
                true,
            )
            .unwrap();
            assert_eq!(op.code, u32::from(byte));
            cursor += op.bytes.len();
        }
        assert_eq!(cursor, len);
    }
}
