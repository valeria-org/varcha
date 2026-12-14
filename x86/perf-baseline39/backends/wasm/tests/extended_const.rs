//! Core 3.0 constant expressions and visibility of immutable globals.
//! No module is instantiated or executed.
use varcha_core::{Error, Profile, Result};
use varcha_wasm::{DEFAULT, EXTENDED_CONST, FUNCTION_REFERENCES, MEMORY64, MVP, module::Module};
const P: Profile = DEFAULT.with_options(EXTENDED_CONST);
const REFS: Profile = DEFAULT.with_options(FUNCTION_REFERENCES);
const ALL: Profile = DEFAULT.with_options(EXTENDED_CONST | FUNCTION_REFERENCES | MEMORY64);
const I: u8 = 0x7f;
const L: u8 = 0x7e;

fn module(sections: &[(u8, &[u8])]) -> Vec<u8> {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    for &(id, b) in sections {
        m.push(id);
        let mut n = b.len();
        while n >= 128 {
            m.push(n as u8 | 0x80);
            n >>= 7;
        }
        m.push(n as u8);
        m.extend(b);
    }
    m
}
fn check(m: &[u8], p: Profile) -> Result<()> {
    let view = Module::parse(m, p)?;
    let mut work = vec![0xcc; view.validation_scratch(0)?];
    let result = view.validate(&mut work).map_err(|d| d.error);
    assert!(
        !matches!(result, Err(Error::Scratch(_))),
        "{result:?} {m:02x?}"
    );
    result
}
fn global(ty: u8, expr: &[u8]) -> Vec<u8> {
    module(&[(6, &[&[1, ty, 0][..], expr].concat())])
}

#[test]
fn gates_and_failing_operator_offsets() {
    let old = global(I, &[0x41, 1, 11]);
    let new = global(I, &[0x41, 1, 0x41, 2, 0x6a, 11]);
    for p in [MVP, DEFAULT, REFS] {
        check(&old, p).unwrap();
        assert_eq!(check(&new, p), Err(Error::Context));
    }
    check(&new, P).unwrap();
    assert_eq!(
        check(&old, MVP.with_options(EXTENDED_CONST)),
        Err(Error::Profile)
    );
    assert_eq!(check(&old, DEFAULT.with_options(256)), Err(Error::Profile));
    for (expr, pos, error) in [
        (&[11][..], 0, Error::Operand),
        (&[0x41, 0, 0x6a, 11], 2, Error::Operand),
        (&[0x41, 0, 0x41, 0, 11], 4, Error::Operand),
        (&[0x41, 0, 0x42, 0, 0x6a, 11], 2, Error::Operand),
        (&[0x41, 0, 0x41, 0, 0x7c, 11], 4, Error::Operand),
        (&[0x41, 0, 0x41, 0, 0x6d, 11], 4, Error::Context),
        (&[0x41, 0, 1, 11], 2, Error::Context),
        (&[0x41, 0, 0x23, 0, 0x6a, 11], 2, Error::Range),
        (&[0x41, 0], 2, Error::Truncated),
        (&[0x41, 0, 0x41, 128], 2, Error::Truncated),
    ] {
        let bytes = global(I, expr);
        let view = Module::parse(&bytes, P).unwrap();
        let err = view.validate(&mut [0; 16]).unwrap_err();
        assert_eq!(
            (err.error, err.section, err.offset),
            (error, 6, bytes.len() - expr.len() + pos)
        );
        assert_eq!((err.function, err.replacement), (None, false));
    }
}

#[test]
fn declaration_order_and_mutability() {
    let prior = module(&[(
        6,
        &[3, I, 0, 0x41, 1, 11, I, 0, 0x23, 0, 11, I, 1, 0x23, 1, 11],
    )]);
    check(&prior, P).unwrap();
    assert_eq!(check(&prior, DEFAULT), Err(Error::Range));
    for (first, idx, err) in [
        (0, 1, Error::Range),
        (0, 2, Error::Range),
        (1, 0, Error::Context),
    ] {
        let m = module(&[(
            6,
            &[
                3, I, first, 0x41, 0, 11, I, 0, 0x23, idx, 11, I, 0, 0x41, 0, 11,
            ],
        )]);
        assert_eq!(check(&m, P), Err(err));
    }
    for mutable in 0..=1 {
        let imports = [1, 0, 0, 3, I, mutable];
        let m = module(&[(2, &imports), (6, &[1, I, 1, 0x23, 0, 11])]);
        for p in [MVP, DEFAULT, P] {
            assert_eq!(check(&m, p).is_ok(), mutable == 0);
        }
    }
    // A table precedes all defined globals. Earlier immutable imports can
    // initialize it. The same index in the later global section is invisible.
    let table = [1, 0x40, 0, 0x70, 0, 1, 0x23, 0, 11];
    check(&module(&[(2, &[1, 0, 0, 3, 0x70, 0]), (4, &table)]), ALL).unwrap();
    let m = module(&[(4, &table), (6, &[1, 0x70, 0, 0xd0, 0x70, 11])]);
    assert_eq!(check(&m, ALL), Err(Error::Range));
    let m = module(&[
        (4, &[1, 0x70, 0, 1]),
        (6, &[1, 0x70, 0, 0xd0, 0x70, 11]),
        (9, &[1, 4, 0x41, 0, 11, 1, 0x23, 0, 11]),
    ]);
    check(&m, P).unwrap();
    assert_eq!(check(&m, DEFAULT), Err(Error::Range));
}

#[test]
fn constant_depth_needs_no_additional_scratch() {
    let mut expr = [0x41, 1].repeat(65537);
    expr.extend(std::iter::repeat_n(0x6b, 65536));
    expr.push(11);
    let bytes = global(I, &expr);
    let view = Module::parse(&bytes, P).unwrap();
    assert_eq!(view.validation_scratch(0).unwrap(), 1);
    view.validate(&mut [0; 1]).unwrap();
}

#[cfg(feature = "encode")]
#[test]
fn checked_replacement_keeps_initializers_and_reports_module_errors() {
    let make = |op| {
        module(&[
            (1, &[1, 0x60, 0, 0]),
            (3, &[1, 0]),
            (6, &[1, L, 0, 0x42, 0, 0x42, 1, op, 11]),
            (10, &[1, 2, 0, 11]),
        ])
    };
    let mut output = [0xab; 80];
    let mut work = [0; 160];
    let bad = make(0x6c);
    let old = Module::parse(&bad, P).unwrap();
    let err = old
        .replace_checked(0, &[1, 11], &mut work, &mut output)
        .unwrap_err();
    assert_eq!(
        (err.error, err.section, err.replacement),
        (Error::Operand, 6, false)
    );
    assert_eq!(bad[err.offset], 0x6c);
    assert_eq!(output, [0xab; 80]);
    let good = make(0x7e);
    let old = Module::parse(&good, P).unwrap();
    let n = old
        .replace_checked(0, &[1, 11], &mut work, &mut output)
        .unwrap();
    let edited = Module::parse(&output[..n], P).unwrap();
    edited.validate(&mut work).unwrap();
    assert_eq!(edited.body(0).unwrap().expression, &[1, 11]);
    assert_eq!(
        edited.sections().find(|s| s.id == 6).unwrap().bytes,
        old.sections().find(|s| s.id == 6).unwrap().bytes
    );
}

// Build both valid and deliberately ill-typed expressions. The expected
// result depends on the explicit source declarations and result width.
fn cases(mut visit: impl FnMut(Vec<u8>, bool)) {
    let imports = [2, 0, 0, 3, I, 0, 0, 0, 3, I, 1];
    let values: &[(&[u8], u8)] = &[
        (&[0x41, 1], I),
        (&[0x42, 2], L),
        (&[0x43, 0, 0, 0, 0], 0x7d),
        (&[0x44, 0, 0, 0, 0, 0, 0, 0, 0], 0x7c),
        (&[0xd0, 0x70], 0x70),
        (
            &[0xfd, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            0x7b,
        ),
        (&[0x23, 0], I),
        (&[0x23, 1], 0),
        (&[0x23, 2], L),
        (&[0x23, 3], 0),
    ];
    let ops = [
        (0x6a, I),
        (0x6b, I),
        (0x6c, I),
        (0x7c, L),
        (0x7d, L),
        (0x7e, L),
        (0x6d, 0),
        (0x71, 0),
        (0x7f, 0),
        (0x83, 0),
        (0x92, 0),
        (0xa0, 0),
    ];
    for ty in [I, L] {
        for &(a, left) in values {
            for &(b, right) in values {
                for (op, width) in ops {
                    let mut globals = vec![2, L, 0, 0x42, 0, 11, ty, 0];
                    globals.extend(a);
                    globals.extend(b);
                    globals.extend([op, 11]);
                    visit(
                        module(&[(2, &imports), (6, &globals)]),
                        width == ty && left == ty && right == ty,
                    );
                }
            }
        }
        let limits = [1, u8::from(ty == L) * 4, 1];
        let table = [1, 0x70, limits[1], 1];
        for source in [I, L] {
            for mutable in [0, 1] {
                let constant = if source == I { 0x41 } else { 0x42 };
                let globals = [1, source, mutable, constant, 1, 11];
                for (op, width) in ops {
                    let offset = [0x23, 0, constant, 1, op, 11];
                    let valid = source == ty && width == ty && mutable == 0;
                    let segment = [&[1, 0][..], &offset, &[0]].concat();
                    visit(
                        module(&[(5, &limits), (6, &globals), (11, &segment)]),
                        valid,
                    );
                    visit(module(&[(4, &table), (6, &globals), (9, &segment)]), valid);
                }
            }
        }
        // Test a valid expression containing all three binary operators.
        let (c, add) = if ty == I { (0x41, 0x6a) } else { (0x42, 0x7c) };
        visit(
            global(ty, &[c, 1, c, 2, add, c, 3, c, 4, add + 1, add + 2, 11]),
            true,
        );
    }
    // Implicit index-mode elements are non-null abstract functions.
    // Even an expression list containing just ref.func stays nullable
    // when it uses the implicit expression-mode abbreviation.
    for (heap, accepts) in [(0x70, true), (0, false)] {
        let table = [1, 0x40, 0, 0x64, heap, 0, 1, 0xd2, 0, 11];
        for mode in 0u8..=7 {
            let mut elem = vec![1, mode];
            if mode & 1 == 0 {
                if mode & 2 != 0 {
                    elem.push(0)
                }
                elem.extend([0x41, 0, 11]);
            }
            if mode < 4 {
                if mode != 0 {
                    elem.push(0)
                }
                elem.extend([1, 0]);
            } else {
                if mode != 4 {
                    elem.extend([0x64, 0x70]);
                }
                elem.extend([1, 0xd2, 0, 11]);
            }
            // table.init uses the segment's declared type even when
            // instantiation would have dropped its contents.
            let code = [1, 12, 0, 0x41, 0, 0x41, 0, 0x41, 1, 0xfc, 12, 0, 0, 11];
            visit(
                module(&[
                    (1, &[1, 0x60, 0, 0]),
                    (3, &[1, 0]),
                    (4, &table),
                    (9, &elem),
                    (10, &code),
                ]),
                accepts && mode != 4,
            );
        }
    }
}

#[test]
fn initializer_matrix() {
    cases(|m, valid| {
        let result = check(&m, ALL);
        assert_eq!(result.is_ok(), valid, "{m:02x?} {result:?}");
    });
}

#[test]
#[ignore = "Requires Node 24 WebAssembly.validate. No fixture execution."]
fn node_extended_const() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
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
    cases(|m, valid| {
        assert_eq!(check(&m, ALL).is_ok(), valid);
        counts[usize::from(valid)] += 1;
        write!(input, "{valid} ").unwrap();
        for b in m {
            write!(input, "{b:02x}").unwrap();
        }
        writeln!(input).unwrap();
    });
    drop(input);
    eprintln!("{} valid {} invalid", counts[1], counts[0]);
    assert!(child.wait().unwrap().success());
    assert_eq!(counts, [2565, 45]);
}
