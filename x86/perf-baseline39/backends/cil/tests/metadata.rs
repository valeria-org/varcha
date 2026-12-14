use varcha_cil::*;
use varcha_core::{Error, Operand, State};

fn decoded(bytes: &[u8]) -> varcha_core::Instruction<'_> {
    decode(DEFAULT, bytes, 0, State::default(), true).unwrap().0
}

#[test]
fn uses_and_raw_rows_are_distinct() {
    use TokenKind::*;
    let tags: &[(TokenKind, &[u8])] = &[
        (Type, &[1, 2, 0x1b]),
        (Method, &[6, 10, 0x2b]),
        (Field, &[4, 10]),
        (String, &[0x70]),
        (Handle, &[1, 2, 4, 6, 10, 0x1b, 0x2b]),
        (Signature, &[0x11]),
        (LocalSignature, &[0x11]),
    ];
    for &(kind, allowed) in tags {
        for tag in 0..=u8::MAX {
            let value = u32::from(tag) << 24;
            assert_eq!(Token::new(kind, value | 1).is_ok(), allowed.contains(&tag));
            assert_eq!(
                Token::new(kind, value).is_ok(),
                kind == String && tag == 0x70
            );
        }
    }
    let i = decoded(&[0xfe, 0x16, 1, 0, 0, 0x1b, 0x6f, 2, 0, 0, 10]);
    let expected = [
        Token::new(Type, 0x1b000001).unwrap(),
        Token::new(Method, 0x0a000002).unwrap(),
    ];
    assert_eq!(tokens(&i).unwrap().collect::<Vec<_>>(), expected);
    let mut broken = i;
    broken.operands[0] = Operand::Index(0x04000002);
    assert_eq!(tokens(&broken).err(), Some(Error::Invalid));
    broken.operands[0] = Operand::None;
    assert_eq!(tokens(&broken).err(), Some(Error::Operand));
    // A structural decoder can still inspect an unresolvable token.
    let nil = decoded(&[0xfe, 0x16, 0, 0, 0, 0, 0x6f, 1, 0, 0, 6]);
    assert_eq!(tokens(&nil).err(), Some(Error::Invalid));
    let raw = decode(
        DEFAULT.with_options(RAW_PREFIXES),
        i.bytes,
        0,
        State::default(),
        true,
    )
    .unwrap()
    .0;
    assert_eq!(tokens(&raw).unwrap().collect::<Vec<_>>(), &expected[..1]);
    let variable = decoded(&[0xfe, 9, 0xfe, 0xff]);
    assert_eq!(tokens(&variable).unwrap().count(), 0);
}

#[test]
fn parse_method_sig_shapes() {
    let a = Signature {
        has_this: true,
        parameters: 2,
        returns_value: true,
        explicit_this: false,
    };
    // Instance generic method M<T>(ByRef T, List<T[]>) -> T.
    let generic = [
        0x30, 1, 2, 0x1e, 0, 0x10, 0x1e, 0, 0x15, 0x12, 5, 1, 0x1d, 0x1e, 0,
    ];
    assert_eq!(Signature::parse(&generic), Ok(a));
    for n in 0..generic.len() {
        assert_eq!(
            Signature::parse(&generic[..n]),
            Err(Error::Truncated),
            "{n}"
        );
    }
    // Function pointer parameter, multidimensional array with positive
    // sizes and a compressed signed -8192 lower bound.
    let args = [
        0x20, 2, 0x08, 0x1b, 0x09, 1, 0x20, 5, 1, 0x0f, 1, 0x14, 0x12, 9, 2, 1, 3, 1, 0x80, 1,
    ];
    assert_eq!(Signature::parse(&args), Ok(a));
    let void = Signature {
        parameters: 2,
        ..Signature::default()
    };
    // System.Private.CoreLib 10.0.13, MethodDef 06000256, pointer to TypedReference.
    assert_eq!(
        Signature::parse(&[0, 2, 1, 0x0f, 0x11, 0x81, 0xc8, 0x0f, 0x16]),
        Ok(void)
    );
    // A C++-style custom modifier following BYREF.
    assert_eq!(
        Signature::parse(&[0, 2, 1, 0x10, 0x20, 5, 8, 0x16]),
        Ok(void)
    );
    for c in [1, 5] {
        assert_eq!(Signature::parse(&[c, 2, 1, 8, 0x41, 0x0e]), Ok(void));
    }
    let mut many = vec![0, 0x80, 0x80, 1];
    many.extend([8; 128]);
    assert_eq!(Signature::parse(&many).unwrap().parameters, 128);
    let mut deep = vec![0, 0];
    deep.extend([0x1d; 64]);
    deep.push(8);
    assert_eq!(Signature::parse(&deep), Err(Error::Unsupported));
}

#[test]
fn reject_invalid_signature_encodings() {
    for blob in [
        &[6, 0, 8][..],
        &[7, 0, 8],
        &[0x40, 1, 1, 8],
        &[0x60, 0, 1],
        &[0x10, 0, 0, 1],
        &[0, 1, 1, 1],
        &[0, 1, 1, 0x10, 1],
        &[0, 1, 1, 0x12, 0],
        &[0, 1, 1, 0x11, 7],
        &[0, 0, 8, 1],
        &[0, 1, 8, 0x41, 8],
        &[5, 1, 8, 8, 0x41],
        &[5, 2, 8, 0x41, 8, 0x41, 8],
        &[0, 0x80, 0, 1],
        &[0, 0xe0, 1],
        &[0, 0, 0x14, 8, 0, 0, 0],
        &[0, 0, 0x14, 8, 1, 0, 1, 0xbf, 0xff],
        &[0, 0, 0x14, 8, 1, 2, 1, 2, 0],
        &[0, 0, 0x15, 0x11, 4, 0],
    ] {
        assert_eq!(Signature::parse(blob), Err(Error::Invalid), "{blob:?}");
    }
    assert_eq!(
        Signature::parse(&[0, 0xc0, 1, 0, 0, 1]),
        Err(Error::Overflow)
    );
}

#[cfg(feature = "info")]
#[test]
fn context_resolves_only_relevant_operands() {
    let static_sig = Signature::parse(&[0, 2, 8, 8, 8]).unwrap();
    let method = Signature {
        has_this: true,
        ..static_sig
    };
    let explicit = Signature {
        explicit_this: true,
        ..method
    };
    let ctor = Signature {
        returns_value: false,
        ..method
    };
    for (code, sig, pop, push) in [
        (0x28, static_sig, 2, 1),
        (0x28, method, 3, 1),
        (0x6f, method, 3, 1),
        (0x29, static_sig, 3, 1),
        (0x29, method, 4, 1),
        (0x29, explicit, 3, 1),
        (0x73, ctor, 2, 1),
        (0x28, ctor, 3, 0),
    ] {
        let value = if code == 0x29 { 0x11000001 } else { 0x0a000001 };
        let i = instruction(code, Operand::Index(value)).unwrap();
        let e = effects_with(&i, None, None, |token| {
            assert_eq!(token.value, value);
            Ok(Some(sig))
        })
        .unwrap();
        assert_eq!((e.pop, e.push), (Some(pop), Some(push)));
        assert_eq!(effects_with(&i, None, None, |_| Ok(None)), Ok(i.effects));
        assert_eq!(
            effects_with(&i, None, None, |_| Err(Error::Unbound)),
            Err(Error::Unbound)
        );
    }
    for (code, sig) in [
        (0x28, explicit),
        (0x6f, static_sig),
        (0x73, method),
        (0x73, static_sig),
    ] {
        let i = instruction(code, Operand::Index(0x06000001)).unwrap();
        assert_eq!(
            effects_with(&i, None, None, |_| Ok(Some(sig))),
            Err(Error::Invalid)
        );
    }
    let calli = decoded(&[0x29, 1, 0, 0, 17]);
    assert_eq!(
        effects_with(&calli, None, None, |_| Ok(Some(Signature {
            parameters: u16::MAX,
            ..method
        }))),
        Err(Error::Overflow)
    );
    let ret = decoded(&[0x2a]);
    let leave = decoded(&[0xde, 0]);
    assert_eq!(
        effects_with(&ret, Some(static_sig), None, |_| unreachable!())
            .unwrap()
            .pop,
        Some(1)
    );
    assert_eq!(
        effects_with(&leave, None, Some(24), |_| unreachable!())
            .unwrap()
            .pop,
        Some(24)
    );
}

#[cfg(feature = "format")]
#[test]
fn optional_names_are_distinct_from_addresses() {
    use varcha_core::{Syntax, printing::Printer};
    let i = decoded(&[0xfe, 0x16, 1, 0, 0, 2, 0x6f, 1, 0, 0, 10]);
    let mut text = String::new();
    render_with_tokens(
        &i,
        &mut Printer::plain(&mut text, Syntax::Default),
        |t| match t.kind {
            TokenKind::Type => Some("Enumerator"),
            TokenKind::Method => Some("MoveNext"),
            _ => unreachable!(),
        },
    )
    .unwrap();
    assert_eq!(text, "constrained. Enumerator callvirt MoveNext");
    text.clear();
    render_with_tokens(&i, &mut Printer::plain(&mut text, Syntax::Default), |_| {
        None
    })
    .unwrap();
    assert_eq!(text, "constrained. 0x02000001 callvirt 0x0a000001");
}
