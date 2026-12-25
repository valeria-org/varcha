//! Core 1.0 examples and malformed modules. No instantiation or execution.
use varcha_core::{Error, Result};
use varcha_wasm::{DEFAULT, MVP, module::*};

const HEADER: &[u8] = b"\0asm\x01\0\0\0";
const END: u8 = 11;
const I32: u8 = 0x7f;
const I64: u8 = 0x7e;
const F32: u8 = 0x7d;

fn length(mut n: usize) -> Vec<u8> {
    let mut bytes = vec![];
    while n >= 128 {
        bytes.push(n as u8 | 128);
        n >>= 7;
    }
    bytes.push(n as u8);
    bytes
}

fn section(m: &mut Vec<u8>, id: u8, payload: &[u8]) {
    m.push(id);
    m.extend(length(payload.len()));
    m.extend(payload);
}

fn module(sections: &[(u8, &[u8])]) -> Vec<u8> {
    let mut bytes = HEADER.to_vec();
    for &(id, payload) in sections {
        section(&mut bytes, id, payload);
    }
    bytes
}

fn code(m: &mut Vec<u8>, bodies: &[(&[u8], &[u8])]) {
    let mut list = length(bodies.len());
    for (locals, expr) in bodies {
        list.extend(length(locals.len() + expr.len()));
        list.extend(*locals);
        list.extend(*expr);
    }
    section(m, 10, &list);
}

fn simple(expr: &[u8], result: &[u8], memory: bool) -> Vec<u8> {
    let ty = [&[1, 0x60, 0, result.len() as u8][..], result].concat();
    let mut m = module(&[(1, &ty), (3, &[1, 0])]);
    if memory {
        section(&mut m, 5, &[1, 1, 1, 2]);
    }
    code(&mut m, &[(&[0], expr)]);
    m
}

// Type 0: (i32,i64) -> i32. Type 1: () -> (). Imported mutable i64,
// imported func 0, an immutable i32 import, and defined func 1.
// Includes exported table, function, memory and global, start and both
// active segment kinds. Nothing from this example is instantiated.
fn imported(expr: &[u8]) -> Vec<u8> {
    let mut m = module(&[
        (1, &[2, 0x60, 2, I32, I64, 1, I32, 0x60, 0, 0]),
        (
            2,
            &[3, 0, 0, 3, I64, 1, 0, 1, b'f', 0, 0, 0, 1, b'g', 3, I32, 0],
        ),
        (3, &[1, 1]),
        (4, &[1, 0x70, 1, 1, 2]),
        (5, &[1, 0, 1]),
        (6, &[1, I32, 1, 0x23, 1, END]),
        (
            7,
            &[
                4, 1, b'f', 0, 1, 1, b'm', 2, 0, 1, b't', 1, 0, 1, b'g', 3, 2,
            ],
        ),
        (8, &[1]),
        (9, &[1, 0, 0x23, 1, END, 1, 0]),
    ]);
    code(&mut m, &[(&[3, 1, I32, 0, F32, 2, I64], expr)]);
    section(&mut m, 11, &[1, 0, 0x41, 0, END, 3, 0, 255, 0]);
    m
}

const CALLS: &[u8] = &[
    0x20, 0, 0x20, 2, 0x10, 0, 0x22, 0, 0x24, 2, // global.set 2 (local.tee 0 (call 0 ...))
    0x23, 1, 0x23, 0, 0x41, 0, 0x11, 0, 0, 0x1a, // call_indirect and drop
    0x42, 0, 0x21, 1, 0x20, 1, 0x24, 0, END,
];

fn validate(bytes: &[u8]) -> Result<()> {
    let m = Module::parse(bytes, MVP)?;
    let size = m.validation_scratch(0)?;
    m.validate(&mut vec![0xa5; size]).map_err(|d| d.error)
}

#[test]
fn spec_start_and_inline_modules() {
    // wg-1.0 test/core/inline-module.wast and start.wast lines 1–17.
    let mut m = module(&[
        (1, &[1, 0x60, 0, 0]),
        (3, &[2, 0, 0]),
        (5, &[1, 0, 0]),
        (7, &[1, 1, b'f', 0, 1]),
    ]);
    code(&mut m, &[(&[0], &[END]), (&[0], &[END])]);
    assert_eq!(validate(&m), Ok(()));
    let frame = Module::parse(&m, MVP).unwrap();
    let bodies: Vec<_> = frame.bodies().collect();
    assert_eq!(bodies, [frame.body(0).unwrap(), frame.body(1).unwrap()]);
    assert_eq!(Module::parse(HEADER, MVP).unwrap().bodies().count(), 0);

    for (ty, start, expr, error) in [
        (&[1, 0x60, 0, 0][..], 1, &[END][..], Error::Range),
        (
            &[1, 0x60, 0, 1, I32],
            0,
            &[0x41, 0, 15, END],
            Error::Operand,
        ),
        (&[1, 0x60, 1, I32, 0], 0, &[END], Error::Operand),
    ] {
        let mut m = module(&[(1, ty), (3, &[1, 0]), (8, &[start])]);
        code(&mut m, &[(&[0], expr)]);
        let diag = Module::parse(&m, MVP)
            .unwrap()
            .validate(&mut [0; 32])
            .unwrap_err();
        assert_eq!((diag.error, diag.section, diag.function), (error, 8, None));
        assert_eq!(m[diag.offset], start);
    }
}

fn examples() -> Vec<(bool, Vec<u8>)> {
    let mut cases = vec![
        (true, HEADER.to_vec()),
        (true, imported(CALLS)),
        (true, module(&[(0, &[0, 0xff]), (0, &[2, 0xc3, 0xa9])])),
        (true, module(&[(5, &[1, 1, 0, 0x80, 0x80, 4])])),
        (true, module(&[(4, &[1, 0x70, 0, 0])])),
        (true, module(&[(6, &[1, I64, 0, 0x42, 1, END])])),
        (
            true,
            simple(
                &[0x41, 1, 4, I32, 0x41, 2, 5, 0x41, 3, END, END],
                &[I32],
                false,
            ),
        ),
        (
            true,
            simple(&[3, I32, 0x41, 1, 13, 0, 0x41, 3, END, END], &[I32], false),
        ),
        (
            true,
            simple(
                &[2, I32, 0x41, 7, 0x41, 1, 14, 2, 0, 1, 0, END, END],
                &[I32],
                false,
            ),
        ),
        (true, simple(&[0x41, 5, 0x41, 0, 13, 0, END], &[I32], false)),
        (true, simple(&[0x41, 1, 15, 0x1a, END], &[I32], false)),
        (true, simple(&[0, 0x1b, END], &[I64], false)),
        (true, simple(&[0x41, 0, 0x29, 3, 0, END], &[I64], true)),
        (true, simple(&[0x3f, 0, 0x40, 0, 0x1a, END], &[], true)),
        (
            true,
            simple(&[0x41, 0, 0x42, 1, 0x3e, 2, 0, END], &[], true),
        ),
        (true, simple(&[0x42, 0, 0xbf, 0xbd, END], &[I64], false)),
    ];
    // These are also invalid on engines supporting post-MVP proposals.
    for expr in [
        &[END][..],
        &[0x42, 0, END],
        &[0x41, 0, 0x41, 0, END],
        &[0x41, 1, 4, I32, 0x41, 2, END, END],
        &[0x41, 1, 4, I32, 0x41, 2, 5, 0x42, 3, END, END],
        &[0x41, 1, 4, I32, 0x41, 2, 5, 5, END, END],
        &[2, I32, 0x41, 0, 14, 1, 0, 1, END, END],
        &[3, I32, 0, 14, 1, 0, 1, END, END],
        &[0, 14, 1, 2, 0, END],
        &[0, 12, 1, END],
        &[13, 0, END],
        &[0x41, 0, 2, I32, 0x1a, 0x41, 1, END, END],
        &[0, 0x41, 0, 0x7c, 0x1a, END],
        &[0, 0x42, 0, END],
        &[0, 0x42, 0, 0x41, 1, 0x1b, END],
        &[0x41, 0, 0x42, 0, 0x41, 0, 0x1b, END],
        &[0x10, 1, END],
        &[0, 0x11, 0, 0, END],
        &[0, 0x3f, 0, END],
        &[0, 0x28, 2, 0, END],
        &[0, 0x23, 0, END],
        &[0, 0x20, 0, END],
        &[0x41, 0, END, END],
        &[0x41, 0, 5, END],
    ] {
        cases.push((false, simple(expr, &[I32], false)));
    }
    for expr in [
        &[0x42, 0, 0x41, 0, 0x10, 0, 0x1a, END][..],
        &[0, 0x11, 2, 0, END],
        &[0, 0x10, 2, END],
        &[0, 0x24, 1, END],
        &[0, 0x24, 3, END],
        &[0, 0x21, 3, END],
        &[0x41, 1, 0x21, 1, END],
    ] {
        cases.push((false, imported(expr)));
    }
    for expr in [
        &[0x41, 0, 0x28, 3, 0, 0x1a, END][..],
        &[0, 0x30, 1, 0, 0x1a, END],
        &[0, 0x3e, 3, 0, END],
        &[0x42, 0, 0x29, 0, 0, 0x1a, END],
        &[0x41, 0, 0x41, 0, 0x37, 3, 0, END],
    ] {
        cases.push((false, simple(expr, &[], true)));
    }
    for (id, payload) in [
        (0, &[2, 0xc0, 0x80][..]),
        (1, &[1, 0x60, 1, 0x01, 0]),
        (1, &[0, 1]),
        (2, &[1, 1, 0xff, 0, 0, 0]),
        (2, &[1, 0, 0, 0, 0]),
        (4, &[1, 0x70, 1, 2, 1]),
        (5, &[1, 0, 0x81, 0x80, 4]),
        (6, &[1, I32, 0, 0x42, 0, END]),
        (6, &[1, I32, 2, 0x41, 0, END]),
        (6, &[1, I32, 0, 0x23, 0, END]),
        (7, &[1, 0, 0, 0]),
        (8, &[0]),
        (9, &[1, 0, 0x41, 0, END, 0]),
        (11, &[1, 0, 0x41, 0, END, 0]),
    ] {
        cases.push((false, module(&[(id, payload)])));
    }
    for m in [
        module(&[(5, &[1, 0, 0]), (7, &[2, 0, 2, 0, 0, 2, 0])]),
        module(&[(5, &[1, 0, 0]), (11, &[1, 0, 0x41, 0, END, 2, 1])]),
        module(&[(4, &[1, 0x70, 0, 0]), (9, &[1, 0, 0x41, 0, END, 1, 0])]),
        module(&[(2, &[1, 0, 0, 3, I32, 1]), (6, &[1, I32, 0, 0x23, 0, END])]),
    ] {
        cases.push((false, m));
    }
    cases
}

#[test]
fn typed_control_and_index_spaces() {
    for (n, (expected, bytes)) in examples().iter().enumerate() {
        let result = validate(bytes);
        assert!(
            result.is_ok() == *expected,
            "case {n} {result:?} {bytes:02x?}"
        );
        assert!(!matches!(result, Err(Error::Scratch(_))));
    }
}

#[test]
fn diagnostic_offsets_preserved_after_fast_path() {
    let check_diag = |bytes: &[u8], expected_err: Error, rel_expr_off: usize| {
        let parsed = varcha_wasm::module::Module::parse(bytes, MVP).unwrap();
        let body = parsed.body(0).unwrap();
        let expr_start = body.offset + (body.bytes.len() - body.expression.len());
        let mut scratch = vec![0u8; parsed.validation_scratch(0).unwrap().max(256)];
        let diag = parsed.validate(&mut scratch).unwrap_err();
        assert_eq!(diag.error, expected_err, "bytes={bytes:02x?} diag={diag:?}");
        assert_eq!(diag.section, 10);
        assert_eq!(diag.function, Some(0));
        assert!(!diag.replacement);
        assert_eq!(diag.offset, expr_start + rel_expr_off, "diag={diag:?}");
    };
    // Mid-body type mismatch: i32.const 1, i64.const 2, i32.add (at offset 4), end
    check_diag(
        &simple(&[0x41, 1, 0x42, 2, 0x6a, END], &[I32], false),
        Error::Operand,
        4,
    );
    // Out-of-range local.get 3 (at offset 2)
    check_diag(
        &simple(&[0x41, 0, 0x20, 3, END], &[I32], false),
        Error::Range,
        2,
    );
    // Unclosed block reports Truncated at end of expression
    check_diag(&simple(&[0x02, 0x40, END], &[], false), Error::Truncated, 3);
    // Trailing op after function end reports Context at trailing byte offset 3
    check_diag(
        &simple(&[0x41, 0, END, 0x01, END], &[I32], false),
        Error::Context,
        3,
    );
}

#[test]
fn post_mvp_and_immutable_global_restrictions() {
    for bytes in [
        module(&[(1, &[1, 0x60, 0, 2, I32, I64])]),
        module(&[(5, &[2, 0, 0, 0, 0])]),
        module(&[(4, &[2, 0x70, 0, 0, 0x70, 0, 0])]),
        module(&[(5, &[1, 3, 0, 1])]),
        module(&[(5, &[1, 0, 1]), (11, &[1, 1, 0])]),
        module(&[(6, &[2, I32, 0, 0x41, 0, END, I32, 0, 0x23, 0, END])]),
        module(&[
            (5, &[1, 0, 1]),
            (6, &[1, I32, 0, 0x41, 0, END]),
            (11, &[1, 0, 0x23, 0, END, 0]),
        ]),
        simple(&[0x41, 1, 0xc0, END], &[I32], false),
        simple(&[2, 0, END, END], &[], false),
        simple(&[0, 0xfd, 0x4d, 0x1a, END], &[], false),
    ] {
        assert!(validate(&bytes).is_err(), "{bytes:02x?}");
    }
    let newer = Module::parse(HEADER, DEFAULT).unwrap();
    assert_eq!(newer.validation_scratch(0), Ok(0));
    newer.validate(&mut []).unwrap();
}

#[test]
fn malformed_counts_have_small_bounds_and_section_diagnostics() {
    for id in [1, 2, 4, 5, 6, 7, 9, 11] {
        for payload in [&[0x80][..], &[0xff, 0xff, 0xff, 0xff, 0x0f]] {
            let bytes = module(&[(id, payload)]);
            let frame = Module::parse(&bytes, MVP).unwrap();
            assert_eq!(frame.validation_scratch(0), Ok(0));
            let d = frame.validate(&mut []).unwrap_err();
            assert_eq!(d.section, id);
            assert!(!d.replacement && d.function.is_none());
            assert!(d.offset >= 10 && d.offset <= bytes.len());
            assert!(!matches!(d.error, Error::Scratch(_)));
        }
    }
}

#[test]
fn each_scalar_memory_operator_respects_its_natural_alignment() {
    // Access widths from the Core 1.0 numeric memory instruction table.
    let widths = [
        4u8, 8, 4, 8, 1, 1, 2, 2, 1, 1, 2, 2, 4, 4, 4, 8, 4, 8, 1, 2, 1, 2, 4,
    ];
    for (op, width) in (0x28..=0x3e).zip(widths) {
        let max = width.ilog2() as u8;
        // Even in dead code the memory reference and alignment must be valid.
        let mut expr = vec![0, op, max, 0];
        if op < 0x36 {
            expr.push(0x1a);
        }
        expr.push(END);
        assert_eq!(validate(&simple(&expr, &[], true)), Ok(()), "{op:#x}");
        expr[2] += 1;
        assert_eq!(
            validate(&simple(&expr, &[], true)),
            Err(Error::Invalid),
            "{op:#x}"
        );
    }
}

#[test]
fn scratch_retries_reuse_and_compact_locals() {
    let bytes = imported(CALLS);
    let frame = Module::parse(&bytes, MVP).unwrap();
    let bound = frame.validation_scratch(0).unwrap();
    let mut n = 0;
    loop {
        match frame.validate(&mut vec![0x55; n]) {
            Ok(()) => break,
            Err(Diagnostic {
                error: Error::Scratch(next),
                ..
            }) => {
                assert!(next > n && next <= bound);
                n = next;
            }
            Err(other) => panic!("{other}"),
        }
    }
    assert!(n > 0);
    let mut bytes = module(&[(1, &[1, 0x60, 0, 0]), (3, &[1, 0])]);
    // 2^32 - 1 locals, then get and drop the final one. No expansion.
    code(
        &mut bytes,
        &[(
            &[1, 255, 255, 255, 255, 15, I64],
            &[0x20, 254, 255, 255, 255, 15, 0x1a, END],
        )],
    );
    section(&mut bytes, 0, &vec![0; 50_000]);
    let frame = Module::parse(&bytes, MVP).unwrap();
    assert!(frame.validation_scratch(0).unwrap() < 64);
    frame.validate(&mut [0; 64]).unwrap();

    let mut nested = [2, 0x40].repeat(5000);
    nested.extend([END; 5001]);
    let bytes = simple(&nested, &[], false);
    let frame = Module::parse(&bytes, MVP).unwrap();
    assert_eq!(
        frame.validate(&mut [0; 14]).unwrap_err().error,
        Error::Scratch(20)
    );
    assert_eq!(validate(&bytes), Ok(()));
}

#[cfg(feature = "encode")]
#[test]
fn checked_rewrite_diagnostics_and_atomicity() {
    let mut bytes = module(&[(1, &[1, 0x60, 0, 1, I32]), (3, &[2, 0, 0])]);
    code(
        &mut bytes,
        &[(&[0], &[0x41, 0, END]), (&[1, 1, I32], &[0x20, 0, END])],
    );
    section(&mut bytes, 0, &[2, b'x', b'y', 0xff]);
    let m = Module::parse(&bytes, MVP).unwrap();
    let mut out = [0x55; 512];
    let mut expr = [1; 130];
    expr[127..].copy_from_slice(&[0x20, 0, END]);
    let mut work = vec![0; m.validation_scratch(expr.len()).unwrap()];
    let err = m
        .replace_checked(1, &[1, 0x42, 1, END], &mut work, &mut out)
        .unwrap_err();
    assert_eq!(
        err,
        Diagnostic {
            error: Error::Operand,
            offset: 3,
            section: 10,
            function: Some(1),
            replacement: true
        }
    );
    assert_eq!(
        m.replace_checked(1, &[], &mut work, &mut out)
            .unwrap_err()
            .error,
        Error::Truncated
    );
    assert_eq!(
        m.replace_checked(0, &expr, &mut work, &mut out)
            .unwrap_err()
            .error,
        Error::Range
    );
    assert_eq!(
        m.replace_checked(2, &expr, &mut work, &mut out)
            .unwrap_err()
            .error,
        Error::Range
    );
    assert!(matches!(
        m.replace_checked(1, &expr, &mut [], &mut out)
            .unwrap_err()
            .error,
        Error::Scratch(_)
    ));
    let size = bytes.len() + expr.len() - 3 + 2;
    assert_eq!(
        m.replace_checked(1, &expr, &mut work, &mut out[..size - 1])
            .unwrap_err()
            .error,
        Error::Capacity(size)
    );
    assert_eq!(out, [0x55; 512]);
    assert_eq!(m.replace_checked(1, &expr, &mut work, &mut out), Ok(size));
    let changed = Module::parse(&out[..size], MVP).unwrap();
    changed.validate(&mut work).unwrap();
    assert_eq!(changed.body(1).unwrap().expression, expr);
    // The widened code-section length also shifts preceding bodies by one.
    let unchanged = changed.body(0).unwrap();
    assert_eq!(unchanged.bytes, m.body(0).unwrap().bytes);
    assert_eq!(unchanged.offset, m.body(0).unwrap().offset + 1);
    assert_eq!(changed.body(1).unwrap().locals, m.body(1).unwrap().locals);
    assert_eq!(
        changed.sections().last().unwrap().bytes,
        m.sections().last().unwrap().bytes
    );

    let first = m.body(0).unwrap();
    let wrong = first.offset + first.bytes.len() - 3;
    bytes[wrong] = 0x42;
    let broken = Module::parse(&bytes, MVP).unwrap();
    let err = broken
        .replace_checked(1, &expr, &mut work, &mut out)
        .unwrap_err();
    assert_eq!(
        err,
        Diagnostic {
            error: Error::Operand,
            offset: wrong + 2,
            section: 10,
            function: Some(0),
            replacement: false
        }
    );
    assert_eq!(
        broken.replace_checked(0, &[0x41, 1, END], &mut work, &mut out),
        Ok(bytes.len())
    );
    validate(&out[..bytes.len()]).unwrap();
}

#[test]
#[ignore = "optional Node.js WebAssembly.validate check"]
fn independent_node_mvp() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let cases = examples();
    #[cfg(feature = "encode")]
    let cases = {
        let mut cases = cases;
        let original = imported(CALLS);
        let m = Module::parse(&original, MVP).unwrap();
        let mut expr = vec![1; 134];
        expr.extend(CALLS);
        let mut dest = vec![0; original.len() + expr.len() + 10];
        let count = m
            .replace_checked(0, &expr, &mut [0; 768], &mut dest)
            .unwrap();
        dest.truncate(count);
        cases.push((true, dest));
        cases
    };
    let mut node = Command::new("node").args(["-e",
        "const cases=JSON.parse(require('node:fs').readFileSync(0,'utf8')); \
         for(const bytes of cases) console.log(Number(WebAssembly.validate(Uint8Array.from(bytes))))"
    ]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let bytes = cases.iter().map(|(_, m)| m).collect::<Vec<_>>();
    write!(node.stdin.take().unwrap(), "{bytes:?}").unwrap();
    let result = node.wait_with_output().unwrap();
    assert!(result.status.success());
    let verdict = String::from_utf8(result.stdout).unwrap();
    assert_eq!(verdict.lines().count(), cases.len());
    let mut positive = 0;
    for (n, ((expected, bytes), actual)) in cases.iter().zip(verdict.lines()).enumerate() {
        assert_eq!(actual == "1", *expected, "Node case {n} {bytes:02x?}");
        assert_eq!(validate(bytes).is_ok(), *expected, "Rust case {n}");
        positive += usize::from(*expected);
    }
    eprintln!(
        "Node MVP comparison: {positive} accepted, {} rejected",
        cases.len() - positive
    );
}
