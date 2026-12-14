//! Operand storage, source spans and structural label depths.
use varcha_core::{Error, Instruction, Operand, State};
use varcha_wasm::{DEFAULT, EXCEPTIONS, FUNCTION_REFERENCES, GC, branch_depths, decode};
const P: varcha_core::Profile = DEFAULT.with_options(FUNCTION_REFERENCES | GC | EXCEPTIONS);
fn read(wire: &[u8]) -> Instruction<'_> {
    decode(P, wire, 4096, State::default(), true).unwrap().0
}

#[test]
fn labels_are_independent_of_types_and_tags() {
    let cases: &[(&[u8], &[u32])] = &[
        (&[12, 3], &[3]),
        (&[13, 128, 1], &[128]),
        (&[0xd5, 1], &[1]),
        (&[0xd6, 2], &[2]),
        (&[0xfb, 24, 1, 7, 0x6e, 0xc0, 0], &[7]),
        (&[0xfb, 25, 1, 8, 0x6e, 0xc0, 0], &[8]),
        (&[14, 0, 9], &[9]),
        (&[14, 3, 0x80, 0, 0x81, 1, 9, 10], &[0, 129, 9, 10]),
        (&[31, 64, 0], &[]),
        (&[31, 64, 4, 0, 6, 1, 1, 7, 2, 2, 3, 3, 4], &[1, 2, 3, 4]),
    ];
    for &(wire, expected) in cases {
        let i = read(wire);
        let values = branch_depths(&i).unwrap();
        assert_eq!(values.len(), expected.len());
        assert!(values.eq(expected.iter().copied()));
        #[cfg(feature = "relocate")]
        {
            let new = vec![u32::MAX; expected.len()];
            let mut storage = [0; 32];
            let j = varcha_wasm::with_depths(&i, &new, &mut storage).unwrap();
            assert!(branch_depths(&j).unwrap().eq(new));
            assert_eq!(j.bytes, wire);
            assert_eq!(j.ip, 4096);
            let mut out = [0; 64];
            let len = varcha_wasm::encode(&j, 0, &mut out).unwrap();
            assert_eq!(j.advance, len as u64);
            assert_eq!(j.operands(), read(&out[..len]).operands());
        }
    }
    assert!(matches!(
        branch_depths(&read(&[0x10, 0])),
        Err(Error::Operand)
    ));
    let mut malformed_try = read(&[31, 64, 0]);
    malformed_try.operands[0] = Operand::Index(42);
    assert!(matches!(branch_depths(&malformed_try), Err(Error::Operand)));
    let mut broken = read(&[14, 0, 0]);
    broken.operands[0] = Operand::Bytes(&[0x80]);
    assert!(matches!(branch_depths(&broken), Err(Error::Truncated)));
    broken.operands[0] = Operand::Bytes(&[0xff; 5]);
    assert!(branch_depths(&broken).is_err());
    broken.operands[0] = Operand::Bytes(&[]);
    broken.operands[4] = Operand::Depth(1);
    assert!(matches!(branch_depths(&broken), Err(Error::Operand)));
}

#[test]
#[cfg(feature = "asm")]
fn templates_have_no_source_or_replay_span() {
    use varcha_wasm::{MVP, checked, encode, from_encoding};
    for (wire, compact) in [
        (&[0xfb, 0x9c, 0][..], &[0xfb, 28][..]),
        (&[0xd3], &[0xd3]),
        (&[8, 0x80, 0], &[8, 0]),
        (&[10], &[10]),
        (&[0x1f, 64, 1, 2, 0], &[0x1f, 64, 1, 2, 0]),
        (&[0x0e, 1, 0x80, 0, 0x81, 0], &[0x0e, 1, 0x80, 0, 1]),
        (&[0xfd, 0x8e, 0], &[0xfd, 14]),
    ] {
        let i = from_encoding(P, wire).unwrap();
        let source = read(wire);
        assert!(i.bytes.is_empty());
        assert_eq!((i.ip, i.advance), (0, compact.len() as u64));
        assert_eq!(source.bytes, wire);
        assert_eq!(source.advance, wire.len() as u64);
        assert_eq!(source.operands(), i.operands());
        assert_eq!(
            (i.mnemonic, i.flow, i.effects),
            (source.mnemonic, source.flow, source.effects)
        );
        let mut out = [0; 16];
        let n = encode(&i, 0, &mut out).unwrap();
        assert_eq!(&out[..n], compact);
        let edit = checked(&source).unwrap();
        assert_eq!((edit.ip, edit.bytes, edit.advance), (4096, wire, i.advance));
    }
    assert_eq!(from_encoding(P, &[1, 1]), Err(Error::Invalid));
    assert_eq!(from_encoding(MVP, &[0xd3]), Err(Error::Profile));
    assert!(from_encoding(P, &[14, 1, 0x80]).is_err());
    let mut broken = from_encoding(P, &[8, 0]).unwrap();
    broken.operands[0] = Operand::Depth(1);
    assert_eq!(checked(&broken), Err(Error::Operand));
}

#[test]
#[cfg(feature = "asm")]
fn arm_buffer_excludes_default_and_count() {
    use varcha_wasm::{br_table, encode};
    let mut buf = [0xcc; 8];
    let arms = [0, 128, u32::MAX];
    assert_eq!(
        br_table(P, &arms, 2, &mut buf[..7]),
        Err(Error::Capacity(8))
    );
    assert_eq!(buf, [0xcc; 8]);
    let i = br_table(P, &arms, 2, &mut buf).unwrap();
    assert!(i.bytes.is_empty());
    assert_eq!(i.advance, 11);
    assert!(branch_depths(&i).unwrap().eq([0, 128, u32::MAX, 2]));
    let mut out = [0; 11];
    assert_eq!(encode(&i, 0, &mut out), Ok(11));
    assert_eq!(out, [14, 3, 0, 128, 1, 255, 255, 255, 255, 15, 2]);
    assert_eq!(br_table(P, &[], 0, &mut []).unwrap().advance, 3);
}

#[test]
#[cfg(feature = "relocate")]
fn edits_keep_sources_and_refuse_incomplete_tables() {
    use varcha_wasm::{
        exception::{Catch, catches},
        module::{Space, remap_with_storage},
        with_depths,
    };
    let original = read(&[14, 1, 0, 1]);
    let mut buf = [0xcc; 2];
    assert_eq!(with_depths(&original, &[], &mut buf), Err(Error::Operand));
    assert_eq!(
        with_depths(&original, &[0, 128, 3], &mut buf),
        Err(Error::Capacity(3))
    );
    assert_eq!(buf, [0xcc; 2]);
    let revised = with_depths(&original, &[10], &mut buf).unwrap();
    assert_eq!(
        (revised.bytes, revised.ip, revised.advance),
        (original.bytes, 4096, 3)
    );
    assert!(branch_depths(&revised).unwrap().eq([10]));
    let mut i = read(&[31, 99, 0, 1, 1, 1, 1]);
    let mut storage = [0; 16];
    remap_with_storage(
        &mut i,
        |space, n| {
            Ok(match space {
                Space::Tag => 128,
                Space::Type => 64,
                _ => n,
            })
        },
        &mut storage,
    )
    .unwrap();
    let mut dst = [0xcc; 4];
    assert_eq!(with_depths(&i, &[255], &mut dst), Err(Error::Capacity(5)));
    assert_eq!(with_depths(&i, &[], &mut dst), Err(Error::Operand));
    assert_eq!(dst, [0xcc; 4]);
    let mut dst = [0; 5];
    let j = with_depths(&i, &[255], &mut dst).unwrap();
    assert_eq!(j.operands[0], Operand::Bytes(&[99, 192, 0]));
    assert!(catches(&j).unwrap().eq([Catch::TagRef {
        tag: 128,
        depth: 255
    }]));
    assert_eq!(j.advance, 10);
    assert_eq!(j.bytes, i.bytes);
}
