//! Core wg-3.0 exceptions. Independent expectations and optional Node validation.
//! The byte strings are never instantiated or executed.
use std::{
    io::Write,
    process::{Command, Stdio},
};
use varcha_core::{Error, Flow, Instruction, Operand, Profile, Result, State};
use varcha_wasm::{
    DEFAULT, EXCEPTIONS, Expression, Frame, MVP, decode,
    exception::{self, Catch},
    module::Module,
};
const P: Profile = DEFAULT.with_options(EXCEPTIONS);
const E: u8 = 0x69;
const N: u8 = 0x74;
const I: u8 = 0x7f;
const L: u8 = 0x7e;

fn read(p: Profile, bytes: &[u8]) -> Result<Instruction<'_>> {
    Ok(decode(p, bytes, 0, State::default(), true)?.0)
}
fn len(mut n: usize) -> Vec<u8> {
    let mut b = Vec::new();
    while n >= 128 {
        b.push(n as u8 | 128);
        n >>= 7;
    }
    b.push(n as u8);
    b
}
fn section(m: &mut Vec<u8>, id: u8, body: &[u8]) {
    m.push(id);
    m.extend(len(body.len()));
    m.extend(body);
}
fn module(types: &[u8], extras: &[(u8, &[u8])], locals: &[u8], expr: &[u8]) -> Vec<u8> {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    section(&mut m, 1, types);
    for &(id, b) in extras.iter().filter(|(id, _)| *id == 2) {
        section(&mut m, id, b);
    }
    section(&mut m, 3, &[1, 0]);
    for &(id, b) in extras.iter().filter(|(id, _)| *id != 2) {
        section(&mut m, id, b);
    }
    let mut body = vec![1];
    body.extend(len(locals.len() + expr.len()));
    body.extend(locals);
    body.extend(expr);
    section(&mut m, 10, &body);
    m
}
fn check(bytes: &[u8]) -> Result<()> {
    let m = Module::parse(bytes, P)?;
    let mut work = vec![0xa5; m.validation_scratch(0)?];
    let result = m.validate(&mut work).map_err(|d| d.error);
    assert!(
        !matches!(result, Err(Error::Scratch(_))),
        "{result:?} {bytes:02x?}"
    );
    result
}
fn simple(params: &[u8], result: &[u8], expr: &[u8]) -> Vec<u8> {
    let mut types = vec![2, 0x60, 0, result.len() as u8];
    types.extend(result);
    types.extend([0x60, params.len() as u8]);
    types.extend(params);
    types.push(0);
    module(&types, &[(13, &[1, 0, 1])], &[0], expr)
}

#[test]
fn framing_and_every_partial_split() {
    let wire = [0x1f, 0x40, 4, 0, 0x81, 1, 0, 1, 0, 1, 2, 0, 3, 7];
    for raw in [
        &wire[..],
        &[8, 0x80, 2],
        &[10],
        &[0x1f, 0x64, E, 0],
        &[0x1f, 0x80, 0, 0],
    ] {
        for k in 0..raw.len() {
            assert_eq!(read(P, &raw[..k]), Err(Error::Truncated));
            assert!(matches!(
                decode(P, &raw[..k], 0, State::default(), false),
                Err(Error::NeedMore(_))
            ));
        }
        let i = read(P, raw).unwrap();
        assert_eq!(i.bytes, raw);
        assert!(i.available);
        for p in [MVP, DEFAULT] {
            let item = read(p, raw).unwrap();
            assert!(!item.available);
            #[cfg(feature = "encode")]
            assert_eq!(varcha_wasm::encode(&item, 0, &mut []), Err(Error::Profile));
        }
    }
    let i = read(P, &wire).unwrap();
    assert!(exception::catches(&i).unwrap().eq([
        Catch::Tag { tag: 129, depth: 0 },
        Catch::TagRef { tag: 0, depth: 1 },
        Catch::All { depth: 0 },
        Catch::AllRef { depth: 7 }
    ]));
    assert_eq!(
        i.operands(),
        [Operand::Signed(-64), Operand::Bytes(&wire[3..])]
    );
    for raw in [
        &[0x1f, 0x40, 1, 4][..],
        &[0x1f, 0xc0, 0x7f, 0],
        &[8, 128, 128, 128, 128, 16],
        &[0x1f, 0x40, 1, 0, 128, 128, 128, 128, 16],
    ] {
        assert_eq!(read(P, raw), Err(Error::Invalid));
    }
    for op in [6, 7, 9, 0x18, 0x19] {
        assert_eq!(read(P, &[op]), Err(Error::Unsupported));
    }
    assert_eq!(
        read(MVP.with_options(EXCEPTIONS), &wire),
        Err(Error::Profile)
    );
    let mut stack = [Frame::Block; 1];
    let mut expression = Expression::new(&mut stack);
    assert_eq!(expression.step(P, &wire, 0, true), Err(Error::Range));
    assert_eq!(expression.depth(), 0);
    expression.step(P, &[0x1f, 0x40, 1, 2, 0], 0, true).unwrap();
    assert_eq!(expression.step(P, &[5], 0, true), Err(Error::Context));
    expression.step(P, &[12, 1], 0, true).unwrap();
    expression.step(P, &[11], 0, true).unwrap();
    expression.step(P, &[11], 0, true).unwrap();
    expression.finish().unwrap();
    assert_eq!(read(P, &[8, 0]).unwrap().flow, Flow::Indirect);
    assert_eq!(read(P, &[10]).unwrap().flow, Flow::Indirect);
    #[cfg(feature = "info")]
    {
        assert_eq!(
            (i.effects.reads, i.effects.pop, i.effects.push),
            (3, Some(0), Some(0))
        );
        assert_eq!(read(P, &[8, 0]).unwrap().effects.pop, None);
        assert_eq!(read(P, &[10]).unwrap().effects.pop, Some(1));
    }
    #[cfg(feature = "format")]
    {
        let mut text = String::new();
        varcha_wasm::format(&i, Default::default(), &mut text).unwrap();
        assert_eq!(
            text,
            "try_table -64 (catch 129 0) (catch_ref 0 1) (catch_all 0) (catch_all_ref 7)"
        );
    }
}

#[cfg(all(feature = "asm", feature = "relocate"))]
#[test]
fn typed_selection_relocation_and_source_ownership() {
    use varcha_wasm::{
        encode,
        module::{Space, remap, remap_with_catches},
    };
    let mut buf = [0xaa; 7];
    let arms = [
        Catch::Tag { tag: 0, depth: 127 },
        Catch::TagRef { tag: 1, depth: 128 },
    ];
    assert_eq!(
        exception::try_table(P, Operand::Signed(1), &arms, &mut buf[..6]),
        Err(Error::Capacity(7))
    );
    assert_eq!(buf, [0xaa; 7]);
    let mut i = exception::try_table(P, Operand::Signed(1), &arms, &mut buf).unwrap();
    let mut bytes = [0xaa; 24];
    let n = encode(&i, 0, &mut bytes).unwrap();
    assert_eq!(&bytes[..n], &[0x1f, 1, 2, 0, 0, 127, 1, 1, 128, 1]);
    let mapper = |space, idx| {
        Ok(match space {
            Space::Type => idx + 300,
            Space::Tag => idx + 128,
            _ => panic!(),
        })
    };
    let original = i;
    assert_eq!(remap(&mut i, mapper), Err(Error::Context));
    assert_eq!(i, original);
    let mut resized = [0xab; 9];
    assert_eq!(
        remap_with_catches(&mut i, mapper, &mut []),
        Err(Error::Capacity(9))
    );
    assert_eq!(i, original);
    remap_with_catches(&mut i, mapper, &mut resized).unwrap();
    assert_eq!(i.operands[0], Operand::Signed(301));
    assert_eq!(i.advance, 13);
    assert!(exception::catches(&i).unwrap().eq([
        Catch::Tag {
            tag: 128,
            depth: 127
        },
        Catch::TagRef {
            tag: 129,
            depth: 128
        }
    ]));
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Capacity(13)));
    let mut j = exception::throw(P, 127).unwrap();
    remap(&mut j, mapper).unwrap();
    assert_eq!(j.operands(), [Operand::Index(255)]);
    assert_eq!(exception::throw_ref(P).unwrap().advance, 1);
    assert_eq!(exception::throw(DEFAULT, 0), Err(Error::Profile));
    let bad = [0x1f, 0x40, 1, 2, 0x80, 0];
    let mut i = read(P, &bad).unwrap();
    assert_eq!(encode(&i, 0, &mut bytes).unwrap(), 6);
    assert_eq!(&bytes[..6], &bad);
    i.operands[1] = Operand::Bytes(&[2, 0x80]);
    assert_eq!(encode(&i, 0, &mut bytes), Err(Error::Truncated));
    assert_eq!(&bytes[..6], &bad);
}

fn cases(mut emit: impl FnMut(Vec<u8>, bool)) {
    let signatures: &[&[u8]] = &[
        &[],
        &[I],
        &[L],
        &[E],
        &[N],
        &[I, E],
        &[E, I],
        &[I, L],
        &[I, L, E],
        &[E, E],
        &[N, E],
    ];
    for &params in signatures {
        for &result in signatures {
            for kind in 0..4 {
                for depth in 0..=1 {
                    for tag in 0..=u8::from(kind < 2) {
                        let mut expr = vec![0x1f, 0x40, 1, kind];
                        let mut sent = Vec::new();
                        if kind < 2 {
                            expr.push(tag);
                            sent.extend(params);
                        }
                        if kind & 1 != 0 {
                            sent.push(E);
                        }
                        expr.extend([depth, 0, 11, 0, 11]);
                        let matches = sent.len() == result.len()
                            && sent
                                .iter()
                                .zip(result)
                                .all(|(&x, &y)| x == y || x == N && y == E);
                        emit(
                            simple(params, result, &expr),
                            matches && depth == 0 && tag == 0,
                        );
                    }
                }
            }
        }
        for &stack in signatures {
            for tag in 0..2 {
                let mut expr = vec![];
                for &ty in stack {
                    expr.extend(match ty {
                        I => [0x41, 0],
                        L => [0x42, 0],
                        _ => [0xd0, ty],
                    });
                }
                expr.extend([8, tag, 11]);
                let ok = tag == 0
                    && stack.len() >= params.len()
                    && stack
                        .iter()
                        .rev()
                        .zip(params.iter().rev())
                        .all(|(&x, &y)| x == y || x == N && y == E);
                emit(simple(params, &[], &expr), ok);
            }
        }
    }
    for ty in [0x6f, 0x70, E, N] {
        emit(simple(&[], &[], &[0xd0, ty, 10, 11]), matches!(ty, E | N));
        emit(simple(&[], &[], &[0xd0, ty, 0xd1, 0x1a, 11]), true);
    }
    for (sig, ok) in [
        (&[0x64, E][..], true),
        (&[0x63, E], true),
        (&[0x64, N], false),
        (&[0x63, N], false),
    ] {
        let mut types = vec![1, 0x60, 0, 1];
        types.extend(sig);
        emit(
            module(&types, &[], &[0], &[0x1f, 0x40, 1, 3, 0, 11, 0, 11]),
            ok,
        );
        emit(module(&types, &[], &[0], &[0xd0, N, 11]), sig[0] == 0x63);
    }
}

#[test]
fn catches_obey_outer_labels_tags_and_payloads() {
    cases(|m, valid| assert_eq!(check(&m).is_ok(), valid, "{m:02x?}"));
    // Depth zero inside the catch list targets the enclosing loop's
    // parameter list. A branch in the body instead sees the try label.
    let types = [2, 0x60, 0, 0, 0x60, 1, I, 0];
    let body = [
        0x41, 1, 3, 1, 0x1a, 0x1f, 0x40, 1, 0, 0, 0, 12, 0, 11, 11, 11,
    ];
    let m = module(&types, &[(13, &[1, 0, 1])], &[0], &body);
    check(&m).unwrap();
    let mut bad = body;
    bad[10] = 1;
    assert_eq!(
        check(&module(&types, &[(13, &[1, 0, 1])], &[0], &bad)),
        Err(Error::Operand)
    );
    // The try body consumes its parameter and yields a value normally.
    check(&module(
        &types,
        &[],
        &[0],
        &[0x41, 1, 0x1f, 1, 0, 0x1a, 11, 11],
    ))
    .unwrap();
}

#[test]
fn tags_sections_imports_and_references() {
    let types = [3, 0x60, 0, 0, 0x60, 1, I, 0, 0x60, 0, 1, I];
    let import = [1, 0, 0, 4, 0, 1];
    let base = [
        (2, &import[..]),
        (5, &[1, 0, 0]),
        (13, &[1, 0, 0]),
        (6, &[1, E, 0, 0xd0, N, 11]),
        (7, &[1, 1, b't', 4, 1]),
    ];
    let m = module(&types, &base, &[0], &[0x41, 0, 8, 0, 8, 1, 11]);
    check(&m).unwrap();
    assert_eq!(Module::parse(&m, DEFAULT).unwrap_err(), Error::Profile);
    assert!(Module::parse(&m, P).unwrap().tag_types().unwrap().eq([0]));
    for payload in [&[1, 1, 0][..], &[1, 0, 3], &[1, 0, 2], &[1, 0], &[0, 0]] {
        assert!(check(&module(&types, &[(13, payload)], &[0], &[11])).is_err());
    }
    for extras in [
        &[(13, &[0][..]), (13, &[0])][..],
        &[(13, &[0]), (5, &[0])],
        &[(6, &[0]), (13, &[0])],
        &[(2, &[1, 0, 0, 4, 1, 0])],
        &[(2, &[1, 0, 0, 4, 0, 2])],
        &[(7, &[1, 0, 4, 0])],
    ] {
        assert!(check(&module(&types, extras, &[0], &[11])).is_err());
    }
    let typed = [1, 0x60, 1, 0x64, E, 0];
    let decl = [1, 1, 0x64, E];
    check(&module(
        &typed,
        &[],
        &decl,
        &[0x20, 0, 0x21, 1, 0x20, 1, 10, 11],
    ))
    .unwrap();
    for expr in [
        &[0x20, 1, 10, 11][..],
        &[2, 0x40, 0x20, 0, 0x21, 1, 11, 0x20, 1, 10, 11],
    ] {
        assert_eq!(
            check(&module(&typed, &[], &decl, expr)),
            Err(Error::Context)
        );
    }
    let attrs = [
        (4, &[1, E, 0, 1][..]),
        (6, &[1, 0x63, E, 0, 0xd0, N, 11]),
        (9, &[1, 5, N, 1, 0xd0, N, 11]),
    ];
    check(&module(
        &types,
        &attrs,
        &[0],
        &[
            0x41, 0, 0xd0, N, 0x26, 0, 0x23, 0, 0xd0, E, 0x41, 0, 0x1c, 1, 0x63, E, 10, 11,
        ],
    ))
    .unwrap();
}

#[cfg(feature = "encode")]
#[test]
fn edits_check_affected_code_and_commit_once() {
    let types = [3, 0x60, 0, 0, 0x60, 1, I, 0, 0x60, 0, 1, I];
    let m = module(
        &types,
        &[(13, &[1, 0, 0]), (0, &[1, b'q', 8])],
        &[0],
        &[8, 0, 11],
    );
    let view = Module::parse(&m, P).unwrap();
    let mut work = vec![0; view.validation_scratch(128).unwrap() + 512];
    let mut out = [0xaa; 512];
    let err = view
        .replace_tags_checked(&[2], &mut work, &mut out)
        .unwrap_err();
    assert_eq!((err.section, err.offset, err.replacement), (13, 1, true));
    let err = view
        .replace_tags_checked(&[1], &mut work, &mut out)
        .unwrap_err();
    assert_eq!(
        (err.section, err.function, err.replacement),
        (10, Some(0), false)
    );
    let err = view
        .replace_checked(0, &[1, 8, 1, 11], &mut work, &mut out)
        .unwrap_err();
    assert_eq!((err.section, err.offset, err.replacement), (10, 1, true));
    let want = view
        .replace_tags_checked(&[0; 128], &mut work, &mut [])
        .unwrap_err()
        .error;
    assert_eq!(want, Error::Capacity(m.len() + 256));
    assert_eq!(out, [0xaa; 512]);
    let n = view
        .replace_tags_checked(&[0; 128], &mut work, &mut out)
        .unwrap();
    assert_eq!(n, m.len() + 256);
    let revised = Module::parse(&out[..n], P).unwrap();
    assert_eq!(revised.tag_types().unwrap().len(), 128);
    assert_eq!(view.body(0).unwrap().bytes, revised.body(0).unwrap().bytes);
    let replacement = [0x1f, 0x40, 1, 0, 127, 0, 8, 127, 11, 11];
    let mut out2 = [0; 512];
    let n = revised
        .replace_checked(0, &replacement, &mut work, &mut out2)
        .unwrap();
    check(&out2[..n]).unwrap();
}

#[test]
#[ignore = "Requires Node 24 WebAssembly.validate. No fixture execution."]
fn node_exceptions() {
    let script = r#"const rows=require('node:fs').readFileSync(0,'utf8').trim().split('\n');
    let wrong=0;
    for(const row of rows) {
      const [ok,bytes]=row.split(' ');
      if(WebAssembly.validate(Buffer.from(bytes,'hex'))!==(ok==='true')&&++wrong<=8)console.error(row);
    }
    if(wrong)throw Error(wrong+' mismatches');"#;
    let mut child = Command::new("node")
        .args(["-e", script])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = std::io::BufWriter::new(child.stdin.take().unwrap());
    let mut counts = [0usize; 2];
    cases(|m, expected| {
        let valid = check(&m).is_ok();
        assert_eq!(valid, expected);
        counts[usize::from(valid)] += 1;
        write!(input, "{valid} ").unwrap();
        for b in m {
            write!(input, "{b:02x}").unwrap();
        }
        writeln!(input).unwrap();
    });
    drop(input);
    assert!(child.wait().unwrap().success());
    assert_eq!(counts, [1630, 80]);
    eprintln!("{} valid {} invalid", counts[1], counts[0]);
}
