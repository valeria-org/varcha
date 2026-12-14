use varcha_cil::method::{Clause, Handler, Header, MethodBody};
use varcha_core::Error;

// Two chained sections after 7 code bytes. Offsets are measured in CIL bytes.
fn chained() -> Vec<u8> {
    let mut bytes = vec![
        0x1b, 0x30, 2, 0, 7, 0, 0, 0, 1, 0, 0, 0x11, 0xde, 4, 0x16, 0xfe, 0x11, 0xdc, 0x2a, 0,
        0x81, 16, 0, 0, 1, 0, 0, 0, 2, 5, 0, 1, 2, 0, 0, 0, 0x41, 28, 0, 0,
    ];
    for field in [0u32, 0, 2, 5, 2, 0x01000007] {
        bytes.extend(field.to_le_bytes());
    }
    bytes
}

#[test]
fn borrowed_spans() {
    let tiny = MethodBody::parse(&[6, 0x2a, 0xff]).unwrap();
    assert_eq!(tiny.header(), Header::Tiny);
    assert_eq!(tiny.bytes(), [6, 0x2a]);
    assert_eq!(tiny.code(), [0x2a]);
    assert_eq!(tiny.clauses().count(), 0);

    let mut b = chained();
    for n in 0..b.len() {
        assert_eq!(MethodBody::parse(&b[..n]).unwrap_err(), Error::Truncated);
    }
    b.push(0xcc);
    let body = MethodBody::parse(&b).unwrap();
    assert_eq!(body.bytes(), &b[..64]);
    assert_eq!(
        body.header(),
        Header::Fat {
            max_stack: 2,
            init_locals: true,
            local_signature: 0x11000001
        }
    );
    assert_eq!(body.code(), &b[12..19]);
    assert_eq!(
        body.sections()
            .map(|s| (s.bytes().len(), s.is_fat()))
            .collect::<Vec<_>>(),
        [(16, false), (28, true)]
    );
    assert_eq!(
        body.clauses().collect::<Vec<_>>(),
        [
            Clause {
                protected: 0..2,
                handler: 5..6,
                kind: Handler::Filter(2)
            },
            Clause {
                protected: 0..2,
                handler: 5..7,
                kind: Handler::Catch(0x01000007)
            },
        ]
    );
}

#[test]
fn logical_instruction_boundaries() {
    use varcha_cil::{DEFAULT, RAW_PREFIXES};
    let b = chained();
    let body = MethodBody::parse(&b).unwrap();
    assert_eq!(body.validate(DEFAULT, &mut []), Err(Error::Scratch(1)));
    assert_eq!(body.validate(DEFAULT, &mut [0]), Ok(5));
    assert_eq!(
        body.validate(DEFAULT.with_options(RAW_PREFIXES), &mut [0]),
        Err(Error::Profile)
    );
    for (field, new) in [(28, 1), (29, 4), (32, 4), (13, 2)] {
        let mut bad = b.clone();
        bad[field] = new;
        assert_eq!(
            MethodBody::parse(&bad).unwrap().validate(DEFAULT, &mut [0]),
            Err(Error::Alignment)
        );
    }
    for (delta, result) in [
        (0, Ok(3)),
        (1, Err(Error::Alignment)),
        (2, Err(Error::Alignment)),
        (3, Ok(3)),
        (4, Err(Error::Range)),
    ] {
        let data = [26, 0x2b, delta, 0xfe, 0x13, 0x4a, 0x2a];
        assert_eq!(
            MethodBody::parse(&data)
                .unwrap()
                .validate(DEFAULT, &mut [0]),
            result
        );
    }
}

#[test]
#[cfg(feature = "encode")]
fn checked_editing_checks_inserted_branches_and_full_maps() {
    use varcha_cil::{
        DEFAULT, MONO,
        method::{BranchHandling::*, Offset},
    };
    let old = MethodBody::parse(&[14, 0x2b, 0, 0x2a]).unwrap();
    let at = |old, new| Offset { old, new };
    let mut out = [0xaa; 16];
    let mut scratch = [0; 4];
    let mut edit = |bytes: &[u8], map: &[Offset], mode| {
        old.replace_checked(DEFAULT, bytes, map, mode, &mut scratch, &mut out)
    };
    let code = [0x2b, 127, 0x1f, 0, 0x2a];
    assert_eq!(
        edit(&code, &[at(0, 0), at(2, 3)], Remap),
        Err(Error::Alignment)
    );
    assert_eq!(
        edit(&code, &[at(0, 0), at(1, 2), at(2, 4)], Remap),
        Err(Error::Alignment)
    );
    assert_eq!(
        edit(&code, &[at(2, 4), at(0, 0)], Remap),
        Err(Error::Overlap)
    );
    assert_eq!(edit(&code, &[at(0, 0)], Remap), Err(Error::Context));
    assert_eq!(edit(&code, &[], Placed), Err(Error::Range));
    assert_eq!(
        edit(&[0x2b, 0, 0x2b, 255, 0x2a], &[at(0, 0), at(2, 4)], Remap),
        Err(Error::Alignment)
    );
    assert_eq!(
        edit(&[0x2b, 0, 0x2a, 0xfe], &[at(0, 0), at(2, 2)], Remap),
        Err(Error::Truncated)
    );
    assert_eq!(out, [0xaa; 16]);
    let map = [at(0, 0), at(2, 4)];
    assert_eq!(
        old.replace_checked(DEFAULT, &code, &map, Remap, &mut [0], &mut out),
        Err(Error::Scratch(2))
    );
    assert_eq!(
        old.replace_checked(DEFAULT, &code, &map, Remap, &mut scratch, &mut out[..5]),
        Err(Error::Capacity(6))
    );
    assert_eq!(out, [0xaa; 16]);
    assert_eq!(
        old.replace_checked(DEFAULT, &code, &map, Remap, &mut scratch, &mut out),
        Ok(6)
    );
    assert_eq!(&out[..6], &[22, 0x2b, 2, 0x1f, 0, 0x2a]);
    let b = [38, 0xf0, 0x23, 1, 2, 3, 4, 0x2b, 0, 0x2a];
    let mono = MethodBody::parse(&b).unwrap();
    assert!(mono.validate(DEFAULT, &mut scratch).is_err());
    assert_eq!(
        mono.replace_checked(
            MONO,
            &b[1..],
            &[at(6, 6), at(8, 8)],
            Remap,
            &mut scratch,
            &mut out
        ),
        Ok(10)
    );
    assert_eq!(&out[..10], b);
}

#[test]
fn invalid_headers_clauses_and_lengths() {
    for (offset, value, error) in [
        (0, 1, Error::Invalid),
        (1, 0x20, Error::Invalid),
        (1, 0x40, Error::Unsupported),
        (20, 2, Error::Unsupported),
        (21, 2, Error::Invalid),
        (21, 17, Error::Invalid),
        (22, 1, Error::Invalid),
        (24, 3, Error::Invalid),
        (28, 0, Error::Range),
        (32, 5, Error::Range),
        (56, 3, Error::Range),
    ] {
        let mut b = chained();
        b[offset] = value;
        assert_eq!(MethodBody::parse(&b).unwrap_err(), error, "at {offset}");
    }
    for (flag, kind) in [(2, Handler::Finally), (4, Handler::Fault)] {
        let mut b = chained();
        b[24] = flag;
        b[32] = 0;
        assert_eq!(
            MethodBody::parse(&b)
                .unwrap()
                .clauses()
                .next()
                .unwrap()
                .kind,
            kind
        );
    }
}

#[cfg(feature = "encode")]
#[test]
fn branches_move_and_widen() {
    let tiny = MethodBody::parse(&[14, 0x2b, 0, 0x2a]).unwrap();
    let mut code = [0; 140];
    code[0] = 0x2b;
    code[139] = 0x2a;
    let map = |off| Ok(if off == 2 { 139 } else { off });
    let mut out = [0xcc; 152];
    assert_eq!(tiny.rewrite(&code, map, &mut out), Err(Error::Range));
    code[0] = 0x38;
    assert_eq!(
        tiny.rewrite(&code, map, &mut out[..151]),
        Err(Error::Capacity(152))
    );
    assert_eq!(out, [0xcc; 152]);
    assert_eq!(tiny.rewrite(&code, map, &mut out), Ok(152));
    let moved = MethodBody::parse(&out).unwrap();
    assert_eq!(
        moved.header(),
        Header::Fat {
            max_stack: 8,
            init_locals: false,
            local_signature: 0
        }
    );
    assert_eq!(&moved.code()[..5], [0x38, 134, 0, 0, 0]);
    assert_eq!(moved.code()[139], 0x2a);
}

#[cfg(feature = "encode")]
#[test]
fn protected_ranges_filters_and_leave_move_together() {
    let b = chained();
    let body = MethodBody::parse(&b).unwrap();
    let mut out = [0xcc; 348];
    assert_eq!(body.rewrite(body.code(), Ok, &mut out), Ok(64));
    assert_eq!(&out[..64], &b);

    // Widen leave.s and grow the protected region beyond a byte in length.
    let mut code = [0; 278];
    code[0] = 0xdd;
    code[273..].copy_from_slice(&body.code()[2..]);
    let map = |off| Ok(if off == 0 { 0 } else { off + 271 });
    assert_eq!(body.rewrite(&code, map, &mut []), Err(Error::Capacity(348)));
    assert_eq!(body.rewrite(&code, map, &mut out), Ok(348));
    assert_eq!(&out[290..292], [0, 0]);
    let moved = MethodBody::parse(&out).unwrap();
    assert_eq!(moved.header(), body.header());
    assert_eq!(&moved.code()[..5], [0xdd, 16, 1, 0, 0]);
    assert!(moved.sections().all(|s| s.is_fat()));
    assert_eq!(
        moved.clauses().collect::<Vec<_>>(),
        [
            Clause {
                protected: 0..273,
                handler: 276..277,
                kind: Handler::Filter(273)
            },
            Clause {
                protected: 0..273,
                handler: 276..278,
                kind: Handler::Catch(0x01000007)
            },
        ]
    );
}

#[cfg(feature = "encode")]
#[test]
fn switch_backward_and_forward() {
    let b = [
        62, 0, 0x45, 2, 0, 0, 0, 0xf2, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0x2a,
    ];
    let body = MethodBody::parse(&b).unwrap();
    let mut code = vec![0, 0];
    code.extend_from_slice(&body.code()[1..14]);
    code.extend_from_slice(&[0, 0, 0x2a]);
    let map = |at| {
        Ok(match at {
            0 => 0,
            1 => 2,
            14 => 17,
            _ => return Err(Error::Unbound),
        })
    };
    let mut out = [0; 19];
    assert_eq!(body.rewrite(&code, map, &mut out), Ok(19));
    assert_eq!(&out[8..16], &[0xf1, 0xff, 0xff, 0xff, 2, 0, 0, 0]);
    code[3] = 1;
    assert_eq!(body.rewrite(&code, map, &mut out), Err(Error::Context));
    assert_eq!(body.replace_code(&code, map, &mut out), Ok(19));
    assert_eq!(&out[1..], code);
}

#[cfg(feature = "encode")]
#[test]
fn incomplete_or_invalid_map_rejected_before_emission() {
    let b = chained();
    let body = MethodBody::parse(&b).unwrap();
    let mut out = [0xcc; 64];
    assert_eq!(
        body.rewrite(body.code(), |_| Err(Error::Unbound), &mut out),
        Err(Error::Unbound)
    );
    assert_eq!(
        body.replace_code(body.code(), |_| Ok(0), &mut out),
        Err(Error::Range)
    );
    assert_eq!(body.rewrite(&[0; 7], Ok, &mut out), Err(Error::Context));
    assert_eq!(out, [0xcc; 64]);
}
