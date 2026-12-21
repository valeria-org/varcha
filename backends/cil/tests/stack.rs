#![cfg(feature = "info")]
use varcha_cil::{DEFAULT, MONO, RAW_PREFIXES, Signature, TokenKind, method::MethodBody};
use varcha_core::{Error, Result};

fn fat(code: &[u8], limit: u16) -> Vec<u8> {
    let mut method = vec![3, 0x30];
    method.extend(limit.to_le_bytes());
    method.extend((code.len() as u32).to_le_bytes());
    method.extend([0; 4]);
    method.extend(code);
    method
}

fn result(code: &[u8], limit: u16) -> Result<u16> {
    let bytes = fat(code, limit);
    let body = MethodBody::parse(&bytes)?;
    let mut storage = vec![0; body.stack_scratch()?];
    body.analyze_stack(DEFAULT, Signature::default(), |_| Ok(None), &mut storage)
        .map(|m| m.maximum)
}

#[test]
fn joins_loops_and_dead_bytes() {
    // ldarg.0, brtrue.s 6, ldc.i4.1, br.s 7, ldc.i4.2, ret
    let bytes = fat(&[2, 0x2d, 3, 0x17, 0x2b, 1, 0x18, 0x2a], 1);
    let body = MethodBody::parse(&bytes).unwrap();
    let owner = Signature::parse(&[0, 1, 8, 2]).unwrap();
    let n = body.stack_scratch().unwrap();
    assert_eq!(n, 49);
    let mut scratch = vec![0xa5; n];
    assert_eq!(
        body.analyze_stack(DEFAULT, owner, |_| Ok(None), &mut scratch[..n - 1])
            .unwrap_err(),
        Error::Scratch(n)
    );
    for p in [
        DEFAULT.with_options(RAW_PREFIXES),
        MONO.with_options(RAW_PREFIXES),
    ] {
        assert_eq!(
            body.analyze_stack(p, owner, |_| Ok(None), &mut scratch)
                .unwrap_err(),
            Error::Profile
        );
    }
    let map = body
        .analyze_stack(DEFAULT, owner, |_| unreachable!(), &mut scratch)
        .unwrap();
    assert_eq!((map.maximum, map.reachable), (1, 6));
    let heights: Vec<_> = (0..=8).map(|n| map.height(n)).collect();
    assert_eq!(
        heights,
        [
            Some(0),
            Some(1),
            None,
            Some(0),
            Some(1),
            None,
            Some(0),
            Some(1),
            None
        ]
    );
    assert_eq!(map.height(u32::MAX), None);
    assert_eq!(result(&[0x16, 0x2d, 0xfd, 0x2a], 1), Ok(1)); // cyclic, zero at entry
    assert_eq!(result(&[0x16, 0x2b, 0xfd], 1), Err(Error::Invalid)); // cyclic, grows
    assert_eq!(result(&[0x16, 0x16, 0xde, 0, 0x2a], 2), Ok(2)); // leave clears both
    assert_eq!(result(&[0x2b, 1, 0x26, 0x2a], 0), Ok(0)); // dead pop
    assert_eq!(result(&[0x2a, 0x28, 1, 0, 0, 6], 0), Ok(0)); // no signature needed
    assert_eq!(result(&[0x2a, 0x28, 1, 0, 0, 4], 0), Err(Error::Invalid)); // still check tag
    assert_eq!(
        result(&[0x16, 0x45, 1, 0, 0, 0, 0xf6, 0xff, 0xff, 0xff, 0x2a], 1),
        Ok(1)
    );
}

#[test]
fn bad_transfers_consumption_limits_and_context() {
    assert_eq!(result(&[0], 0), Err(Error::Range)); // falls off the method
    assert_eq!(result(&[0x26, 0x2a], 0), Err(Error::Invalid));
    assert_eq!(result(&[0x16, 0x2a], 1), Err(Error::Invalid)); // extra item at void return
    assert_eq!(result(&[0x16, 0x27, 1, 0, 0, 6], 1), Err(Error::Invalid));
    assert_eq!(result(&[0x16, 0x25, 0xfe, 0x11], 2), Err(Error::Invalid));
    assert_eq!(result(&[2, 0x26, 0x2a], 1), Err(Error::Range)); // no parameter 0
    assert_eq!(result(&[0x16, 0x26, 0x2a], 0), Err(Error::Range)); // maxstack
    assert_eq!(result(&[0x28, 1, 0, 0, 6, 0x2a], 1), Err(Error::Context));
    assert_eq!(result(&[0x2b, 0xff, 0x2a], 1), Err(Error::Alignment));
    let mut tiny = vec![0x4e];
    tiny.extend([0x16; 9]);
    tiny.extend([0x26; 9]);
    tiny.push(0x2a);
    let body = MethodBody::parse(&tiny).unwrap();
    assert_eq!(
        body.analyze_stack(
            DEFAULT,
            Signature::default(),
            |_| unreachable!(),
            &mut [0; 120]
        )
        .unwrap_err(),
        Error::Range
    );
}

#[test]
fn tail_call_requires_a_bare_return_and_exact_inputs() {
    let owner = Signature::default();
    let callee = Signature {
        has_this: true,
        ..owner
    };
    let run = |code: &[u8]| {
        let bytes = fat(code, 3);
        MethodBody::parse(&bytes)?
            .analyze_stack(
                DEFAULT,
                owner,
                |t| {
                    assert_eq!(t.value, 0x06000001);
                    Ok(Some(callee))
                },
                &mut [0; 200],
            )
            .map(|m| m.maximum)
    };
    let mut prefix = vec![
        0x14, 0xfe, 0x14, 0xfe, 0x16, 0x14, 0, 0, 2, 0x6f, 1, 0, 0, 6, 0x2a,
    ];
    assert_eq!(run(&prefix), Ok(1));
    prefix.insert(prefix.len() - 1, 0);
    assert_eq!(run(&prefix), Err(Error::Invalid));
    prefix.remove(prefix.len() - 2);
    prefix.insert(0, 0x14);
    assert_eq!(run(&prefix), Err(Error::Invalid));
    // The bytes of the constrained type token may contain FE 14.
    assert_eq!(
        run(&[
            0x14, 0xfe, 0x16, 0xfe, 0x14, 0, 2, 0x6f, 1, 0, 0, 6, 0, 0x2a
        ]),
        Ok(1)
    );
}

fn eh(code: &[u8], entry: u8, length: u8, kind: u8, payload: u32) -> Vec<u8> {
    let mut b = fat(code, 1);
    b[0] |= 8;
    b[8..12].copy_from_slice(&0x11000001u32.to_le_bytes());
    b.resize(b.len().next_multiple_of(4), 0);
    b.extend([1, 16, 0, 0, kind, 0, 0, 0, 2, entry, 0, length]);
    b.extend(payload.to_le_bytes());
    b
}

#[test]
fn catch_finally_and_filter_entries() {
    let catch = eh(&[0xde, 3, 0x26, 0xde, 0, 0x2a], 2, 3, 0, 0x01000003);
    let filter = eh(
        &[0xde, 7, 0x26, 0x17, 0xfe, 0x11, 0x26, 0xde, 0, 0x2a],
        6,
        3,
        1,
        2,
    );
    let finally = eh(&[0xde, 1, 0xdc, 0x2a], 2, 1, 2, 0);
    let fault = eh(&[0xde, 1, 0xdc, 0x2a], 2, 1, 4, 0);
    for (bytes, entry, height) in [
        (&catch, 2, 1),
        (&filter, 6, 1),
        (&finally, 2, 0),
        (&fault, 2, 0),
    ] {
        let body = MethodBody::parse(bytes).unwrap();
        let mut scratch = [0; 128];
        let map = body
            .analyze_stack(
                DEFAULT,
                Signature::default(),
                |_| unreachable!(),
                &mut scratch,
            )
            .unwrap();
        assert_eq!(map.height(entry), Some(height));
        assert_eq!(map.height(2), Some(height));
    }
    let body = MethodBody::parse(&catch).unwrap();
    let mut refs = vec![];
    assert_eq!(
        body.visit_tokens(DEFAULT, |t| {
            refs.push(t.kind);
            Ok(())
        }),
        Ok(2)
    );
    assert_eq!(refs, [TokenKind::LocalSignature, TokenKind::Type]);
    assert_eq!(
        body.visit_tokens(DEFAULT, |_| Err(Error::Unbound)),
        Err(Error::Unbound)
    );
    let mut bad = catch.clone();
    bad[11] = 6;
    assert_eq!(
        MethodBody::parse(&bad)
            .unwrap()
            .visit_tokens(DEFAULT, |_| Ok(())),
        Err(Error::Invalid)
    );
    let mut bad = catch;
    *bad.last_mut().unwrap() = 4;
    assert_eq!(
        MethodBody::parse(&bad)
            .unwrap()
            .visit_tokens(DEFAULT, |_| Ok(())),
        Err(Error::Invalid)
    );
}

#[test]
fn local_slot_bounds_and_header_consistency() {
    // Tiny header forbids all local accesses even when locals is None.
    for code in [
        &[0x06, 0x26, 0x2a][..],             // ldloc.0
        &[0x16, 0x0a, 0x2a][..],             // stloc.0
        &[0x11, 0x00, 0x26, 0x2a][..],       // ldloc.s 0
        &[0x16, 0x13, 0x00, 0x2a][..],       // stloc.s 0
        &[0xfe, 0x0c, 0, 0, 0x26, 0x2a][..], // ldloc 0
    ] {
        let mut tiny = vec![((code.len() as u8) << 2) | 2];
        tiny.extend_from_slice(code);
        let body = MethodBody::parse(&tiny).unwrap();
        let mut scratch = vec![0; body.stack_scratch().unwrap()];
        assert_eq!(
            body.analyze_stack(DEFAULT, Signature::default(), |_| Ok(None), &mut scratch)
                .unwrap_err(),
            Error::Range
        );
        assert_eq!(
            body.analyze_stack_with_locals(
                DEFAULT,
                Signature::default(),
                Some(1),
                |_| Ok(None),
                &mut scratch,
            )
            .unwrap_err(),
            Error::Invalid
        );
    }

    // Fat header with local_signature == 0 also enforces zero locals.
    let no_locals = fat(&[0x06, 0x26, 0x2a], 2);
    let body = MethodBody::parse(&no_locals).unwrap();
    let mut scratch = vec![0; body.stack_scratch().unwrap()];
    assert_eq!(
        body.analyze_stack_with_locals(
            DEFAULT,
            Signature::default(),
            None,
            |_| Ok(None),
            &mut scratch,
        )
        .unwrap_err(),
        Error::Range
    );
    assert_eq!(
        body.analyze_stack_with_locals(
            DEFAULT,
            Signature::default(),
            Some(2),
            |_| Ok(None),
            &mut scratch,
        )
        .unwrap_err(),
        Error::Invalid
    );

    // Fat header with nonzero local_signature enforces provided count.
    let with_locals = |code: &[u8]| {
        let mut bytes = fat(code, 2);
        bytes[8..12].copy_from_slice(&0x1100_0001u32.to_le_bytes());
        bytes
    };
    let ok_bytes = with_locals(&[0x16, 0x0b, 0x07, 0x26, 0x16, 0x13, 0x01, 0x2a]);
    let ok_body = MethodBody::parse(&ok_bytes).unwrap();
    let mut scratch = vec![0; ok_body.stack_scratch().unwrap()];
    let map = ok_body
        .analyze_stack_with_locals(
            DEFAULT,
            Signature::default(),
            Some(2),
            |_| Ok(None),
            &mut scratch,
        )
        .unwrap();
    assert_eq!(map.maximum, 1);

    for bad_code in [
        &[0x08, 0x26, 0x2a][..],             // ldloc.2
        &[0x16, 0x0c, 0x2a][..],             // stloc.2
        &[0x11, 0x02, 0x26, 0x2a][..],       // ldloc.s 2
        &[0x16, 0x13, 0x02, 0x2a][..],       // stloc.s 2
        &[0xfe, 0x0c, 2, 0, 0x26, 0x2a][..], // ldloc 2
        &[0x12, 0x02, 0x26, 0x2a][..],       // ldloca.s 2
    ] {
        let bad_bytes = with_locals(bad_code);
        let bad_body = MethodBody::parse(&bad_bytes).unwrap();
        let mut scratch = vec![0; bad_body.stack_scratch().unwrap()];
        assert_eq!(
            bad_body
                .analyze_stack_with_locals(
                    DEFAULT,
                    Signature::default(),
                    Some(2),
                    |_| Ok(None),
                    &mut scratch,
                )
                .unwrap_err(),
            Error::Range
        );
    }
}

#[test]
fn mono_runtime_stack_analysis() {
    use varcha_cil::MONO_RUNTIME;
    // mono_get_sp (0xf0 0x20: 0->1), pop (0x26: 1->0), mono_save_lmf (0xf0 0x09: 0->0), ret.
    let fixed = fat(&[0xf0, 0x20, 0x26, 0xf0, 0x09, 0x2a], 2);
    let body = MethodBody::parse(&fixed).unwrap();
    let mut scratch = vec![0; body.stack_scratch().unwrap()];
    let map = body
        .analyze_stack(
            MONO_RUNTIME,
            Signature::default(),
            |_| Ok(None),
            &mut scratch,
        )
        .unwrap();
    assert_eq!((map.maximum, map.reachable), (1, 4));
    assert_eq!(map.height(2), Some(1));

    // Reachable mono_icall (0xf0 0x00 idx32) has unknown stack arity -> Error::Context.
    let reachable_icall = fat(&[0xf0, 0x00, 1, 0, 0, 0, 0x2a], 2);
    let body = MethodBody::parse(&reachable_icall).unwrap();
    let mut scratch = vec![0; body.stack_scratch().unwrap()];
    assert_eq!(
        body.analyze_stack(
            MONO_RUNTIME,
            Signature::default(),
            |_| Ok(None),
            &mut scratch
        )
        .unwrap_err(),
        Error::Context
    );

    // Unreachable mono_icall after unconditional br.s succeeds.
    let dead_icall = fat(&[0x2b, 6, 0xf0, 0x00, 1, 0, 0, 0, 0x2a], 2);
    let body = MethodBody::parse(&dead_icall).unwrap();
    let mut scratch = vec![0; body.stack_scratch().unwrap()];
    let map = body
        .analyze_stack(
            MONO_RUNTIME,
            Signature::default(),
            |_| Ok(None),
            &mut scratch,
        )
        .unwrap();
    assert_eq!((map.maximum, map.reachable), (0, 2));
}
