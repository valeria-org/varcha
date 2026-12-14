//! Core 3.0 function references. Wire examples and optional V8 comparison.
//! These modules are never instantiated or executed.
use varcha_core::{Error, Flow, Instruction, Operand, Profile, Result, State};
use varcha_wasm::{
    DEFAULT, EXCEPTIONS, Expression, FUNCTION_REFERENCES, Frame, MVP, TAIL_CALL, decode,
    module::Module,
    reference::{HeapType, RefType},
};
const P: Profile = DEFAULT.with_options(FUNCTION_REFERENCES);
const ALL: Profile = DEFAULT.with_options(FUNCTION_REFERENCES | TAIL_CALL | EXCEPTIONS);

fn read(p: Profile, bytes: &[u8]) -> Result<Instruction<'_>> {
    Ok(decode(p, bytes, 0, State::default(), true)?.0)
}

#[test]
fn assignments_availability_and_splits() {
    let rows: &[(&[u8], &str, Flow, &[Operand<'_>])] = &[
        (
            &[0x14, 0x80, 1],
            "call_ref 128",
            Flow::Call,
            &[Operand::Index(128)],
        ),
        (
            &[0x15, 0x80, 1],
            "return_call_ref 128",
            Flow::Return,
            &[Operand::Index(128)],
        ),
        (&[0xd4], "ref.as_non_null", Flow::Next, &[]),
        (
            &[0xd5, 0x80, 1],
            "br_on_null 128",
            Flow::Conditional,
            &[Operand::Depth(128)],
        ),
        (
            &[0xd6, 0x80, 1],
            "br_on_non_null 128",
            Flow::Conditional,
            &[Operand::Depth(128)],
        ),
        (
            &[0xd0, 0x73],
            "ref.null nofunc",
            Flow::Next,
            &[Operand::Imm(0x73)],
        ),
        (
            &[0xd0, 0x72],
            "ref.null noextern",
            Flow::Next,
            &[Operand::Imm(0x72)],
        ),
        (
            &[0xd0, 0xc0, 0],
            "ref.null 64",
            Flow::Next,
            &[Operand::Index(64)],
        ),
        (
            &[0xd0, 0xff, 0xff, 0xff, 0xff, 15],
            "ref.null 4294967295",
            Flow::Next,
            &[Operand::Index(u32::MAX)],
        ),
    ];
    for &(bytes, text, flow, operands) in rows {
        for end in 0..bytes.len() {
            assert_eq!(read(ALL, &bytes[..end]), Err(Error::Truncated));
            assert!(matches!(
                decode(ALL, &bytes[..end], 0, State::default(), false),
                Err(Error::NeedMore(_))
            ));
        }
        let i = read(ALL, bytes).unwrap();
        assert_eq!(i.mnemonic, text.split_whitespace().next().unwrap());
        assert_eq!(
            (i.available, i.flow, i.operands(), i.bytes),
            (true, flow, operands, bytes)
        );
        assert_eq!(read(P, bytes).unwrap().available, bytes[0] != 0x15);
        for p in [MVP, DEFAULT, DEFAULT.with_options(TAIL_CALL | EXCEPTIONS)] {
            let disabled = read(p, bytes).unwrap();
            assert!(!disabled.available);
            #[cfg(feature = "encode")]
            assert_eq!(
                varcha_wasm::encode(&disabled, 0, &mut []),
                Err(Error::Profile)
            );
        }
        #[cfg(feature = "format")]
        {
            let mut s = String::new();
            varcha_wasm::format(&i, Default::default(), &mut s).unwrap();
            assert_eq!(s, text);
        }
        #[cfg(feature = "info")]
        {
            let signature = match i.code {
                0xd4 => (Some(1), Some(1)),
                0xd5 | 0xd6 => (Some(1), None),
                0xd0 => (Some(0), Some(1)),
                _ => (None, None),
            };
            assert_eq!((i.effects.pop, i.effects.push), signature);
        }
        #[cfg(feature = "encode")]
        encoded(&i, bytes);
    }
    for bytes in [
        &[0xd0, 0xf0, 0x7f][..],
        &[0xd0, 0xff, 0xff, 0xff, 0xff, 16],
        &[0xd0, 0x68],
        &[2, 0x64, 0x7f],
        &[0x1c, 1, 0x63, 0x7f],
        &[0xd6, 0x80, 0x80, 0x80, 0x80, 16],
    ] {
        assert_eq!(read(P, bytes), Err(Error::Invalid));
    }
    assert_eq!(
        read(MVP.with_options(FUNCTION_REFERENCES), &[1]),
        Err(Error::Profile)
    );
    for op in [0xd5, 0xd6] {
        let mut frames = [Frame::Block; 1];
        let mut e = Expression::new(&mut frames);
        assert_eq!(e.step(P, &[op, 1], 0, true), Err(Error::Range));
        e.step(P, &[2, 0x40], 0, true).unwrap();
        e.step(P, &[op, 1], 0, true).unwrap();
        assert_eq!(e.step(P, &[op, 2], 0, true), Err(Error::Range));
        assert_eq!(e.depth(), 1);
    }
}

#[cfg(feature = "encode")]
fn encoded(i: &Instruction<'_>, bytes: &[u8]) {
    let mut dst = [0xcc; 32];
    assert_eq!(
        varcha_wasm::encode(i, 0, &mut dst[..bytes.len() - 1]),
        Err(Error::Capacity(bytes.len()))
    );
    assert_eq!(dst, [0xcc; 32]);
    let n = varcha_wasm::encode(i, 0, &mut dst).unwrap();
    assert_eq!(&dst[..n], bytes);
}

#[test]
fn indexed_and_explicit_references() {
    for (n, b) in [
        (0, &[0][..]),
        (63, &[63]),
        (64, &[0xc0, 0]),
        (127, &[0xff, 0]),
        (128, &[0x80, 1]),
        (u32::MAX, &[255, 255, 255, 255, 15]),
    ] {
        for nullable in [true, false] {
            let ty = RefType {
                nullable,
                heap: HeapType::Type(n),
            };
            let mut raw = vec![if nullable { 0x63 } else { 0x64 }];
            raw.extend(b);
            assert_eq!(RefType::parse(P, &raw), Ok(ty));
            assert!(RefType::parse(DEFAULT, &raw).is_err());
            #[cfg(feature = "encode")]
            {
                let mut storage = [0; 6];
                assert_eq!(ty.operand(P, &mut storage), Ok(Operand::Bytes(&raw)));
            }
            for head in [&[2][..], &[3], &[4], &[0x1c, 1]] {
                let bytes = [head, &raw].concat();
                let i = read(P, &bytes).unwrap();
                assert_eq!(i.operands(), [Operand::Bytes(&raw)]);
                for end in 0..bytes.len() {
                    assert_eq!(read(P, &bytes[..end]), Err(Error::Truncated));
                }
                #[cfg(feature = "encode")]
                encoded(&i, &bytes);
                #[cfg(feature = "format")]
                {
                    let mut text = String::new();
                    varcha_wasm::format(&i, Default::default(), &mut text).unwrap();
                    assert_eq!(
                        text,
                        format!(
                            "{} (ref {}{n})",
                            i.mnemonic,
                            if nullable { "null " } else { "" }
                        )
                    );
                }
            }
        }
    }
    #[cfg(feature = "encode")]
    for (raw, canonical) in [
        (&[0x14, 0x80, 0][..], &[0x14, 0][..]),
        (&[0xd0, 0x81, 0], &[0xd0, 1]),
        (&[2, 0x63, 0x81, 0], &[2, 0x63, 1]),
        (&[0x1c, 1, 0x64, 0x81, 0], &[0x1c, 1, 0x64, 1]),
        (&[0x1f, 0x64, 0x81, 0, 0], &[0x1f, 0x64, 1, 0]),
    ] {
        let i = read(ALL, raw).unwrap();
        assert_eq!(i.bytes, raw);
        encoded(&i, canonical);
    }
}

#[cfg(feature = "asm")]
#[test]
fn typed_selection() {
    use varcha_wasm::reference::{Operator::*, assemble};
    for (op, bytes) in [
        (Null(HeapType::Type(64)), &[0xd0, 0xc0, 0][..]),
        (IsNull, &[0xd1]),
        (Func(64), &[0xd2, 64]),
        (Call(64), &[0x14, 64]),
        (ReturnCall(64), &[0x15, 64]),
        (AsNonNull, &[0xd4]),
        (BrOnNull(64), &[0xd5, 64]),
        (BrOnNonNull(64), &[0xd6, 64]),
    ] {
        let i = assemble(ALL, op).unwrap();
        assert_eq!(i.advance, bytes.len() as u64);
        encoded(&i, bytes);
    }
    assert_eq!(assemble(P, ReturnCall(1)), Err(Error::Profile));
    assert_eq!(assemble(DEFAULT, Call(1)), Err(Error::Profile));
    assert_eq!(assemble(P, Null(HeapType::Exn)), Err(Error::Profile));
}

#[cfg(feature = "relocate")]
#[test]
fn remap_direct_and_borrowed_types() {
    use varcha_wasm::module::{Space, remap, remap_with_storage};
    let translate = |space, n| match (space, n) {
        (Space::Type, 0) => Ok(64),
        (Space::Tag, 1) => Ok(128),
        _ => Err(Error::Range),
    };
    for (raw, expected) in [
        (&[0x14, 0][..], &[0x14, 64][..]),
        (&[0x15, 0], &[0x15, 64]),
        (&[0xd0, 0], &[0xd0, 0xc0, 0]),
        (&[0xd6, 0], &[0xd6, 0]),
        (&[2, 0], &[2, 0xc0, 0]),
    ] {
        let mut i = read(ALL, raw).unwrap();
        remap(&mut i, translate).unwrap();
        assert_eq!(i.advance, expected.len() as u64);
        encoded(&i, expected);
    }
    for (raw, expected, capacity) in [
        (&[2, 0x64, 0][..], &[2, 0x64, 0xc0, 0][..], 3),
        (&[0x1c, 1, 0x63, 0], &[0x1c, 1, 0x63, 0xc0, 0], 3),
        (
            &[0x1f, 0x64, 0, 1, 0, 1, 0],
            &[0x1f, 0x64, 0xc0, 0, 1, 0, 0x80, 1, 0],
            7,
        ),
    ] {
        let original = read(ALL, raw).unwrap();
        let mut i = original;
        assert_eq!(remap(&mut i, translate), Err(Error::Context));
        assert_eq!(i, original);
        for n in 0..capacity {
            let mut scratch = [0xcd; 7];
            let mut i = original;
            assert_eq!(
                remap_with_storage(&mut i, translate, &mut scratch[..n]),
                Err(Error::Capacity(capacity))
            );
            assert_eq!(i, original);
            assert_eq!(scratch, [0xcd; 7]);
        }
        let mut scratch = [0xcd; 7];
        remap_with_storage(&mut i, translate, &mut scratch).unwrap();
        assert_eq!(i.advance, expected.len() as u64);
        assert_eq!(i.bytes, raw);
        encoded(&i, expected);
    }
}

// Small modules have single-byte lengths. Type 0 is () -> (), type 1 is
// () -> i32 and type 2 aliases type 0. Type 3 describes the sole local body.
fn module(
    types: &[u8],
    function: u8,
    extra: &[(u8, &[u8])],
    locals: &[u8],
    expr: &[u8],
) -> Vec<u8> {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    let mut add = |id: u8, body: &[u8]| {
        assert!(body.len() < 128);
        m.extend([id, body.len() as u8]);
        m.extend(body);
    };
    add(1, types);
    for &(id, b) in extra.iter().filter(|(id, _)| *id == 2) {
        add(id, b)
    }
    add(3, &[1, function]);
    for &(id, b) in extra.iter().filter(|(id, _)| *id != 2) {
        add(id, b)
    }
    let mut code = vec![1, (locals.len() + expr.len()) as u8];
    code.extend(locals);
    code.extend(expr);
    add(10, &code);
    m
}

fn unary(param: &[u8], result: &[u8], expr: &[u8]) -> Vec<u8> {
    let mut types = vec![4, 0x60, 0, 0, 0x60, 0, 1, 0x7f, 0x60, 0, 0, 0x60, 1];
    types.extend(param);
    types.push(u8::from(!result.is_empty()));
    types.extend(result);
    module(&types, 3, &[], &[0], expr)
}

fn check(bytes: &[u8]) -> Result<()> {
    let m = Module::parse(bytes, ALL)?;
    let mut scratch = vec![0xa5; m.validation_scratch(0)?];
    let result = m.validate(&mut scratch).map_err(|d| d.error);
    assert!(
        !matches!(result, Err(Error::Scratch(_))),
        "{result:?} {bytes:02x?}"
    );
    result
}

#[test]
fn structural_type_equivalence_and_null_refinement() {
    for (param, result, expr, expected) in [
        (&[0x63, 0][..], &[][..], &[0x20, 0, 0x14, 2, 11][..], true),
        (&[0x63, 0], &[], &[0x20, 0, 0x14, 1, 11], false),
        (&[0x70], &[], &[0x20, 0, 0x14, 0, 11], false),
        (&[0x73], &[], &[0x20, 0, 0x15, 0, 11], true),
        (&[0x72], &[], &[0x20, 0, 0x15, 0, 11], false),
        (&[0x63, 1], &[0x7f], &[0x20, 0, 0x15, 1, 11], true),
        (&[0x63, 1], &[], &[0x20, 0, 0x15, 1, 11], false),
        (&[0x63, 0], &[0x64, 2], &[0x20, 0, 0xd4, 11], true),
        (&[0x63, 0], &[0x64, 2], &[0x20, 0, 11], false),
        (&[0x63, 0], &[0x64, 2], &[0x20, 0, 0xd6, 0, 0, 11], true),
        (&[0x63, 0], &[0x64, 1], &[0x20, 0, 0xd6, 0, 0, 11], false),
        (&[0x63, 0], &[], &[0x20, 0, 0xd5, 0, 0x14, 0, 11], true),
        (&[0x63, 0], &[], &[0x20, 0, 0xd6, 0, 11], false),
        (&[0x7f], &[], &[0x20, 0, 0xd5, 0, 0x1a, 11], false),
        (&[0x63, 8], &[], &[11], false),
        (&[0x63, 0], &[], &[0, 0x14, 7, 11], false),
    ] {
        let m = unary(param, result, expr);
        assert_eq!(check(&m).is_ok(), expected, "{m:02x?}");
    }
    // Two structurally identical implicit recursive groups normalize to one
    // canonical ID. Referencing an earlier group is distinct from recursion.
    for (id, ok) in [(0, false), (1, true), (2, false)] {
        let types = [
            3, 0x60, 1, 0x63, 0, 0, 0x60, 1, 0x63, id, 0, 0x60, 1, 0x63, 0, 1, 0x63, 1,
        ];
        let m = module(&types, 2, &[], &[0], &[0x20, 0, 11]);
        assert_eq!(check(&m).is_ok(), ok);
    }
    // Distinct outer definitions may name equal prior signatures.
    let types = [
        5, 0x60, 0, 0, 0x60, 0, 0, 0x60, 1, 0x63, 0, 0, 0x60, 1, 0x63, 1, 0, 0x60, 1, 0x64, 2, 1,
        0x63, 3,
    ];
    assert!(check(&module(&types, 4, &[], &[0], &[0x20, 0, 11])).is_ok());
}

#[test]
fn large_type_vectors_and_scratch_retries() {
    let mut types = vec![1, 0x60, 0, 41];
    for _ in 0..41 {
        types.extend([0x63, 0]);
    }
    // Missing parameters in unreachable code still materialize the full
    // multi-result signature. Non-zero scratch contents must be harmless.
    let m = module(&types, 0, &[], &[0], &[0, 0x14, 0, 11]);
    check(&m).unwrap();
    let view = Module::parse(&m, P).unwrap();
    let mut work = vec![0x99; view.validation_scratch(0).unwrap()];
    let mut size = 0;
    while let Err(d) = view.validate(&mut work[..size]) {
        let Error::Scratch(next) = d.error else {
            panic!("{d:?}")
        };
        assert!(next > size && next <= work.len());
        size = next;
    }
    for n in 1..types.len() {
        let malformed = module(&types[..n], 0, &[], &[0], &[11]);
        assert!(check(&malformed).is_err());
    }
}

const VOID: &[u8] = &[1, 0x60, 0, 0];
const DECLARE: &[u8] = &[1, 3, 0, 1, 0];

#[test]
fn initialization_declared_functions_and_tables() {
    let locals = [1, 1, 0x64, 0];
    for (extra, expr, ok) in [
        (
            &[(9, DECLARE)][..],
            &[0xd2, 0, 0x21, 0, 0x20, 0, 0x14, 0, 11][..],
            true,
        ),
        (&[(9, DECLARE)], &[0x20, 0, 0x14, 0, 11], false),
        (
            &[(9, DECLARE)],
            &[2, 0x40, 0xd2, 0, 0x21, 0, 11, 0x20, 0, 0x14, 0, 11],
            false,
        ),
        (&[(9, DECLARE)], &[0xd0, 0, 0x21, 0, 11], false),
        (&[], &[0xd2, 0, 0x14, 0, 11], false),
        (
            &[(6, &[1, 0x64, 0, 0, 0xd2, 0, 11])],
            &[0x23, 0, 0x14, 0, 11],
            true,
        ),
        (
            &[(4, &[1, 0x40, 0, 0x64, 0, 0, 1, 0xd2, 0, 11])],
            &[0x41, 0, 0x25, 0, 0x14, 0, 11],
            true,
        ),
        (&[(4, &[1, 0x64, 0, 0, 1])], &[11], false),
        (
            &[(4, &[1, 0x63, 0, 0, 1])],
            &[0x41, 0, 0x11, 0, 0, 11],
            true,
        ),
        (&[(4, &[1, 0x6f, 0, 1])], &[0x41, 0, 0x11, 0, 0, 11], false),
        (
            &[(2, &[1, 0, 0, 1, 0x64, 0, 0, 1])],
            &[0x41, 0, 0x25, 0, 0x14, 0, 11],
            true,
        ),
    ] {
        let m = module(VOID, 0, extra, &locals, expr);
        assert_eq!(check(&m).is_ok(), ok, "{m:02x?}");
    }
}

#[cfg(feature = "encode")]
#[test]
fn checked_replacement_and_diagnostics() {
    let m = unary(&[0x63, 0], &[], &[11]);
    let view = Module::parse(&m, P).unwrap();
    let mut work = vec![0; view.validation_scratch(8).unwrap()];
    let mut output = [0xab; 80];
    let err = view
        .replace_checked(0, &[0x20, 0, 0x14, 1, 11], &mut work, &mut output)
        .unwrap_err();
    assert_eq!(
        (err.offset, err.function, err.replacement, err.error),
        (2, Some(0), true, Error::Operand)
    );
    assert_eq!(output, [0xab; 80]);
    let expr = [0x20, 0, 0xd5, 0, 0x14, 2, 11];
    let n = view
        .replace_checked(0, &expr, &mut work, &mut output)
        .unwrap();
    assert_eq!(output[..n], unary(&[0x63, 0], &[], &expr));
    assert!(check(&output[..n]).is_ok());
}

#[test]
#[ignore = "Requires Node 24 WebAssembly.validate. No fixture execution."]
fn node_function_references() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let script = r#"const rows=require('node:fs').readFileSync(0,'utf8').trim().split('\n');
    let wrong=0;
    for(const row of rows) {
      const [ok,bytes]=row.split(' ');
      if(WebAssembly.validate(Buffer.from(bytes,'hex'))!==(ok==='true')&&++wrong<=10)console.error(row);
    }
    if(wrong)throw Error(wrong+' mismatches');"#;
    let mut child = Command::new("node")
        .args(["-e", script])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = std::io::BufWriter::new(child.stdin.take().unwrap());
    let mut counts = [0usize; 2];
    let mut compare = |m: Vec<u8>| {
        let valid = check(&m).is_ok();
        counts[usize::from(valid)] += 1;
        write!(input, "{valid} ").unwrap();
        for b in m {
            write!(input, "{b:02x}").unwrap();
        }
        writeln!(input).unwrap();
    };
    let types: &[&[u8]] = &[
        &[0x70],
        &[0x6f],
        &[0x72],
        &[0x73],
        &[0x69],
        &[0x74],
        &[0x7f],
        &[0x64, 0],
        &[0x63, 0],
        &[0x64, 1],
        &[0x63, 1],
        &[0x64, 2],
        &[0x63, 2],
        &[0x64, 0x70],
        &[0x64, 0x6f],
        &[0x64, 0x72],
        &[0x64, 0x73],
        &[0x64, 0x69],
        &[0x64, 0x74],
    ];
    for &param in types {
        for &result in types {
            for expr in [
                &[0x20, 0, 11][..],
                &[0x20, 0, 0xd4, 11],
                &[0x20, 0, 0xd6, 0, 0, 11],
                &[0x20, 0, 0x20, 0, 0xd5, 0, 0x1a, 11],
            ] {
                compare(unary(param, result, expr));
            }
            let select = [&[0x20, 0, 0x20, 0, 0x41, 0, 0x1c, 1][..], result, &[11]].concat();
            compare(unary(param, result, &select));
            let block = [&[2][..], result, &[0x20, 0, 11, 11]].concat();
            compare(unary(param, result, &block));
        }
        for &result in &[&[][..], &[0x7f], &[0x70]] {
            for op in [0x14, 0x15] {
                for n in 0..5 {
                    compare(unary(param, result, &[0x20, 0, op, n, 11]));
                }
            }
        }
        for d in 0..3 {
            compare(unary(
                param,
                &[],
                &[2, 0x40, 0x20, 0, 0xd5, d, 0x1a, 11, 11],
            ));
        }
        for init in [
            &[][..],
            &[0xd2, 0],
            &[0xd0, 0],
            &[0xd0, 0x73],
            &[0xd0, 0x6f],
        ] {
            let table = if init.is_empty() {
                [&[1][..], param, &[0, 1]].concat()
            } else {
                [&[1, 0x40, 0][..], param, &[0, 1], init, &[11]].concat()
            };
            for expr in [
                &[11][..],
                &[0x41, 0, 0x25, 0, 0x14, 0, 11],
                &[0x41, 0, 0x11, 0, 0, 11],
            ] {
                compare(module(VOID, 0, &[(4, &table)], &[0], expr));
            }
            let locals = [&[1, 1][..], param].concat();
            let expr = if init.is_empty() {
                vec![0x20, 0, 0x1a, 11]
            } else {
                [init, &[0x21, 0, 0x20, 0, 0x1a, 11]].concat()
            };
            compare(module(VOID, 0, &[(9, DECLARE)], &locals, &expr));
        }
    }
    for id in 0..3 {
        let types = [
            3, 0x60, 1, 0x63, 0, 0, 0x60, 1, 0x63, id, 0, 0x60, 1, 0x63, 0, 1, 0x63, 1,
        ];
        compare(module(&types, 2, &[], &[0], &[0x20, 0, 11]));
    }
    drop(input);
    eprintln!("{} valid {} invalid", counts[1], counts[0]);
    assert!(child.wait().unwrap().success());
    assert_eq!(counts, [2650, 526]);
}
