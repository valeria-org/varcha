//! Public assembler contracts. The external differential comparison is in
//! tools/check_wasm_operators.py and uses no product table to choose inputs.
#![cfg(all(feature = "asm", feature = "info", feature = "relocate"))]
use varcha_core::{Error, Operand, Profile, State};
use varcha_wasm::{Argument as A, *};

fn full() -> Profile {
    DEFAULT.with_options(511)
}

fn example(op: Operator) -> Vec<Operand<'static>> {
    op.arguments
        .iter()
        .map(|role| match role {
            A::Depth => Operand::Depth(1),
            A::Depths => Operand::Bytes(&[2, 0]),
            A::Catches => Operand::Bytes(&[2, 0, 3, 1]),
            A::Block => Operand::Signed(-64),
            A::ValueType => Operand::Bytes(&[127]),
            A::Alignment => Operand::Imm(op.max_align.unwrap().into()),
            A::Integer => Operand::Signed(-77),
            A::Shuffle | A::Vector => Operand::Bytes(&[1; 16]),
            A::Heap => Operand::Imm(0x70),
            A::FloatBits | A::Lane | A::CastFlags | A::Offset | A::Count => Operand::Imm(1),
            A::Type
            | A::Function
            | A::Global
            | A::Local
            | A::Table
            | A::Memory
            | A::Element
            | A::Data
            | A::Tag
            | A::Field => Operand::Index(3),
        })
        .collect()
}

#[test]
fn assigned_forms_and_checked_selection() {
    for (p, n) in [
        (MVP, 172),
        (DEFAULT, 437),
        (DEFAULT.with_options(503), 499),
        (full(), 566),
    ] {
        let ops: Vec<_> = operators(p).unwrap().collect();
        assert_eq!(ops.len(), 566);
        assert!(ops.windows(2).all(|pair| pair[0].code < pair[1].code));
        assert_eq!(ops.iter().filter(|o| o.available).count(), n);
    }
    for op in operators(full()).unwrap() {
        let operands = example(op);
        assert_eq!(operator(full(), op.code).unwrap(), op);
        let i = select(full(), op.mnemonic, &operands, Some(op.code)).unwrap();
        let inferred = select(full(), op.mnemonic, &operands, None);
        if matches!(op.mnemonic, "ref.test" | "ref.cast") {
            assert_eq!(inferred, Err(Error::Context));
        } else {
            assert_eq!(inferred.unwrap(), i);
        }
        let mut buf = [0xcc; 40];
        assert!(i.bytes.is_empty());
        assert_eq!(i.effects.reads, (1 << operands.len()) - 1);
        assert_eq!(
            encode(&i, 0, &mut []),
            Err(Error::Capacity(i.advance as usize))
        );
        let len = encode(&i, 0, &mut buf).unwrap();
        assert_eq!(len, i.advance as usize);
        let original = decode(full(), &buf[..len], 77, State::default(), true)
            .unwrap()
            .0;
        assert_eq!(original.operands(), operands, "{op:?}");
        assert_eq!(original.effects, i.effects);
        assert_eq!(original.flow, i.flow);
        for n in 0..len {
            assert!(matches!(
                decode(full(), &buf[..n], 0, State::default(), false),
                Err(Error::NeedMore(_))
            ));
            assert_eq!(
                decode(full(), &buf[..n], 0, State::default(), true),
                Err(Error::Truncated)
            );
        }
        let mut bad = operands;
        bad.push(Operand::None);
        assert_eq!(
            select(full(), op.mnemonic, &bad, Some(op.code)),
            Err(Error::Operand)
        );
        for n in 0..op.arguments.len() {
            let mut corrupted = i.operands().to_vec();
            corrupted[n] = Operand::Reg(0);
            assert!(
                select(full(), op.mnemonic, &corrupted, Some(op.code)).is_err(),
                "{op:?}"
            );
        }
    }
}

#[test]
fn no_fallback_for_unavailable_or_malformed_arguments() {
    use Operand::*;
    assert_eq!(operator(MVP, 0xfb1f), Err(Error::Unsupported));
    assert_eq!(operator(DEFAULT.with_options(GC), 1), Err(Error::Profile));
    assert_eq!(select(MVP, "", &[], Option::None), Err(Error::Unsupported));
    assert_eq!(
        select(DEFAULT, "select", &[], Some(0x1c)),
        Err(Error::Operand)
    );
    assert_eq!(
        select(MVP, "select", &[Bytes(&[0x7f])], Option::None),
        Err(Error::Profile)
    );
    assert_eq!(
        select(DEFAULT, "select", &[Bytes(&[0x7f, 0x7e])], Option::None),
        Err(Error::Operand)
    );
    assert_eq!(
        select(DEFAULT, "select", &[Bytes(&[])], Option::None),
        Err(Error::Operand)
    );
    assert_eq!(
        select(DEFAULT, "ref.null", &[Index(0)], Option::None),
        Err(Error::Profile)
    );
    assert_eq!(
        select(MVP, "i32.load", &[Imm(3), Index(0), Imm(0)], Option::None),
        Err(Error::Alignment)
    );
    assert_eq!(
        select(MVP, "i32.const", &[Signed(1 << 32)], Option::None),
        Err(Error::Range)
    );
    assert_eq!(
        select(MVP, "f32.const", &[Imm(1 << 32)], Option::None),
        Err(Error::Range)
    );
    assert_eq!(
        select(MVP, "i64.const", &[Signed(0)], Some(0x41)),
        Err(Error::Operand)
    );
    // Keep structural inspection available even when typed assembly rejects a witness.
    for wire in [&[0x28, 3, 0][..], &[0x1c, 0], &[0x1c, 2, 127, 126]] {
        let i = decode(DEFAULT, wire, 0, State::default(), true).unwrap().0;
        assert!(select(DEFAULT, i.mnemonic, i.operands(), Option::None).is_err());
        assert_eq!(i.bytes, wire);
    }
}

#[test]
fn lexical_resolution_storage_and_depth_growth() {
    let source = [14, 1, 128, 0, 0];
    let i = decode(MVP, &source, 99, State::default(), true).unwrap().0;
    let active: Vec<_> = (0..=128).collect();
    let mut tmp = [0; 3];
    let mut out = [0xcc; 3];
    assert_eq!(
        with_labels(&i, &[], &[0], &mut tmp, &mut out),
        Err(Error::Context)
    );
    assert_eq!(
        with_labels(&i, &active, &[0, 129], &mut tmp, &mut out),
        Err(Error::Unbound)
    );
    assert_eq!(
        with_labels(&i, &active, &[0, 1, 2], &mut tmp[..2], &mut out),
        Err(Error::Scratch(3))
    );
    assert_eq!(
        with_labels(&i, &active, &[0, 1, 2], &mut tmp, &mut out[..2]),
        Err(Error::Capacity(3))
    );
    assert_eq!(out, [0xcc; 3]);
    let grouped = with_labels(&i, &active, &[0, 1, 128], &mut tmp, &mut out).unwrap();
    assert_eq!(
        grouped.operands(),
        &[Operand::Bytes(&[128, 1, 127]), Operand::Depth(0)]
    );
    assert_eq!(
        (grouped.ip, grouped.bytes, grouped.advance),
        (99, &source[..], 6)
    );
    let shadowed = label_depths(&[1, 2, 1], &[1, 2, 1], &mut tmp).unwrap();
    assert_eq!(shadowed, [0, 1, 0]);
    let mut catches = [0; 6];
    let raw = [0x1f, 0x40, 2, 0, 1, 1, 3, 0];
    let t = decode(full(), &raw, 71, State::default(), true).unwrap().0;
    let moved = with_labels(&t, &[9, 8], &[8, 9], &mut tmp, &mut catches).unwrap();
    assert_eq!(moved.operands()[1], Operand::Bytes(&[0, 1, 0, 3, 1]));
    assert_eq!(
        with_labels(&t, &[9, 8], &[8], &mut tmp, &mut []),
        Err(Error::Operand)
    );
    let empty = select(MVP, "nop", &[], None).unwrap();
    assert_eq!(
        with_labels(&empty, &[9], &[9], &mut tmp, &mut []),
        Err(Error::Operand)
    );
}
