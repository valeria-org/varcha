//! Handwritten module records for features beyond Core 1.0.
use varcha_core::{Error, Profile, Result};
use varcha_wasm::{
    DEFAULT, MEMORY64, MULTI_MEMORY, MVP, RELAXED_SIMD,
    module::{Diagnostic, Module},
};

const I: u8 = 0x7f;
const L: u8 = 0x7e;
const V: u8 = 0x7b;
const F: u8 = 0x70;
const E: u8 = 0x6f;
const BOTH: Profile = DEFAULT.with_options(MULTI_MEMORY | MEMORY64);
const EMPTY: &[u8] = &[1, 0x60, 0, 0];

fn length(mut size: usize) -> Vec<u8> {
    let mut result = Vec::new();
    while size >= 128 {
        result.push(size as u8 | 128);
        size >>= 7;
    }
    result.push(size as u8);
    result
}
fn section(m: &mut Vec<u8>, id: u8, data: &[u8]) {
    m.push(id);
    m.extend(length(data.len()));
    m.extend(data);
}
fn module(types: &[u8], extra: &[(u8, &[u8])], expression: &[u8]) -> Vec<u8> {
    let mut bytes = b"\0asm\x01\0\0\0".to_vec();
    section(&mut bytes, 1, types);
    for &(id, data) in extra.iter().filter(|(id, _)| *id < 3) {
        section(&mut bytes, id, data);
    }
    section(&mut bytes, 3, &[1, 0]);
    for &(id, data) in extra.iter().filter(|(id, _)| *id > 3) {
        section(&mut bytes, id, data);
    }
    let mut code = vec![1];
    code.extend(length(expression.len() + 1));
    code.push(0);
    code.extend(expression);
    section(&mut bytes, 10, &code);
    bytes
}
fn validate(bytes: &[u8], profile: Profile) -> Result<()> {
    let m = Module::parse(bytes, profile)?;
    let size = m.validation_scratch(0)?;
    let mut scratch = vec![0xff; size];
    let result = m.validate(&mut scratch);
    assert!(
        !matches!(
            result,
            Err(Diagnostic {
                error: Error::Scratch(_),
                ..
            })
        ),
        "{result:?}"
    );
    result.map_err(|d| d.error)
}

#[test]
fn multi_value_labels_and_stack_polymorphism() {
    // Function (v128,i32) -> (v128,i32). Block type 1 is its identity,
    // type 2 instead returns i64. Each loop targets the parameter tuple.
    let types = [
        3, 0x60, 2, V, I, 2, V, I, 0x60, 2, V, I, 2, V, I, 0x60, 2, V, I, 1, L,
    ];
    for tail in [
        &[2, 1, 11, 11][..],
        &[0x41, 0, 4, 1, 11, 11],
        &[0x41, 0, 4, 1, 5, 11, 11],
        &[3, 1, 0x41, 0, 13, 0, 11, 11],
        &[3, 2, 12, 0, 11, 0, 11],
        &[2, 1, 0x41, 0, 14, 2, 0, 1, 0, 11, 11],
        &[0x10, 0, 15, 11],
    ] {
        let expr = [&[0x20, 0, 0x20, 1][..], tail].concat();
        let m = module(&types, &[], &expr);
        assert_eq!(validate(&m, DEFAULT), Ok(()), "{tail:02x?}");
        assert!(validate(&m, MVP).is_err());
    }
    for tail in [
        &[2, 3, 11, 11][..],                // undeclared type
        &[2, 1, 0x1a, 11, 11],              // missing result
        &[0x41, 0, 4, 2, 0, 11, 0, 11],     // implicit else changes signature
        &[3, 2, 0x1a, 12, 0, 11, 0, 11],    // missing loop parameter
        &[2, 2, 0, 14, 1, 1, 0, 11, 0, 11], // target arity mismatch even when unreachable
    ] {
        let expr = [&[0x20, 0, 0x20, 1][..], tail].concat();
        assert!(
            validate(&module(&types, &[], &expr), DEFAULT).is_err(),
            "{tail:02x?}"
        );
    }
    // Equal arity labels in dead code may consume the polymorphic stack.
    let dead = module(&[1, 0x60, 0, 1, I], &[], &[2, L, 0, 14, 1, 1, 0, 11, 0, 11]);
    assert_eq!(validate(&dead, DEFAULT), Ok(()));
    assert_eq!(validate(&dead, MVP), Err(Error::Operand));
}

#[test]
fn large_signatures_and_reused_scratch() {
    let mut types = vec![1, 0x60, 0];
    types.extend(length(300));
    types.extend([V; 300]);
    let mut expr = [16, 0].repeat(5);
    expr.extend([0x1a; 1200]);
    expr.push(11);
    let bytes = module(&types, &[], &expr);
    let m = Module::parse(&bytes, DEFAULT).unwrap();
    let mut n = 0;
    let bound = m.validation_scratch(0).unwrap();
    loop {
        match m.validate(&mut vec![0xdb; n]) {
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
    assert!(n > 1500);
    assert_eq!(validate(&bytes, DEFAULT), Ok(()));
}

#[test]
fn ref_func_declarations_and_typed_select() {
    let expr = [0xd2, 0, 0xd0, F, 0x41, 1, 0x1c, 1, F, 0xd1, 0x1a, 11];
    let mut bytes = module(EMPTY, &[], &expr);
    assert_eq!(validate(&bytes, DEFAULT), Err(Error::Context));
    for (id, source) in [
        (6, &[1, F, 0, 0xd2, 0, 11][..]),
        (7, &[1, 1, b'f', 0, 0]),
        (9, &[1, 3, 0, 1, 0]),
        (9, &[1, 5, F, 1, 0xd2, 0, 11]),
    ] {
        bytes = module(EMPTY, &[(id, source)], &expr);
        assert_eq!(validate(&bytes, DEFAULT), Ok(()));
        assert!(validate(&bytes, MVP).is_err());
    }
    for arm in [&[0x1b][..], &[0x1c, 0], &[0x1c, 2, E, E], &[0x1c, 1, F]] {
        let expr = [&[0xd0, E, 0xd0, E, 0x41, 1][..], arm, &[0x1a, 11]].concat();
        assert_eq!(
            validate(&module(EMPTY, &[], &expr), DEFAULT),
            Err(Error::Operand)
        );
    }
}

fn indexed(expr: &[u8], data_count: Option<u8>) -> Vec<u8> {
    // Import table32 (externref), memory32, function, mutable vector global.
    // Define table64 (funcref), memory64 and one passive segment of each sort.
    let mut bytes = module(
        EMPTY,
        &[
            (
                2,
                &[
                    4, 0, 0, 1, E, 0, 1, 0, 0, 2, 0, 1, 0, 0, 0, 0, 0, 0, 3, V, 1,
                ],
            ),
            (4, &[1, F, 4, 1]),
            (5, &[1, 4, 1]),
            (9, &[1, 1, 0, 1, 0]),
        ],
        expr,
    );
    if let Some(count) = data_count {
        let code = Module::parse(&bytes, BOTH)
            .unwrap()
            .sections()
            .last()
            .unwrap()
            .offset;
        bytes.splice(code..code, [12, 1, count]);
    }
    section(&mut bytes, 11, &[1, 1, 1, 42]);
    bytes
}

#[test]
fn imported_and_defined_index_spaces() {
    let good = [
        0x23, 0, 0x24, 0, // v128 global
        0x41, 0, 0x25, 0, 0xd1, 0x1a, // table32.get
        0x42, 0, 0xd2, 0, 0x26, 1, // table64.set
        0x42, 0, 0x11, 0, 1, // indirect call through table64
        0x42, 0, 0x41, 0, 0x41, 1, 0xfc, 12, 0, 1, // table.init
        0x42, 0, 0x41, 0, 0x41, 1, 0xfc, 8, 0, 1, // memory.init
        0x41, 0, 0x42, 0, 0x41, 1, 0xfc, 10, 0, 1, // memory.copy
        0x42, 0, 0x41, 0, 0x42, 1, 0xfc, 11, 1, // memory.fill
        0xfc, 13, 0, 0xfc, 9, 0, 11,
    ];
    let bytes = indexed(&good, Some(1));
    assert_eq!(validate(&bytes, BOTH), Ok(()));
    for options in [0, MEMORY64, MULTI_MEMORY] {
        assert!(validate(&bytes, DEFAULT.with_options(options)).is_err());
    }
    assert_eq!(validate(&indexed(&good, None), BOTH), Err(Error::Range));
    for tail in [
        &[0x42, 0, 0x11, 0, 0, 11][..], // indirect through externref
        &[0, 0xfc, 14, 0, 1, 11],       // incompatible tables
        &[0, 0xfc, 12, 0, 0, 11],       // incompatible element
        &[0, 0xfc, 8, 1, 1, 11],        // non-existing data
        &[0x41, 0, 0x42, 0, 0x42, 1, 0xfc, 10, 0, 1, 11], // copy needs i32 length
        &[0, 0x28, 0x40, 0, 128, 128, 128, 128, 16, 0x1a, 11], // >32-bit memory32 offset
        &[0, 0xfd, 0, 0x40, 2, 0, 0x1a, 11], // missing memory in dead code
    ] {
        assert!(
            validate(&indexed(tail, Some(1)), BOTH).is_err(),
            "{tail:02x?}"
        );
    }
    for count in [0, 2] {
        let bytes = indexed(&[11], Some(count));
        let m = Module::parse(&bytes, BOTH).unwrap();
        let d = m.validate(&mut [0; 96]).unwrap_err();
        assert_eq!((d.section, d.function, d.error), (12, None, Error::Context));
    }
}

#[test]
fn vector_initializer_and_profile() {
    let mut global = vec![1, V, 0, 0xfd, 12];
    global.extend(0..16);
    global.push(11);
    let expr = [0x23, 0, 0x23, 0, 0xfd, 128, 2, 0x1a, 11];
    let bytes = module(EMPTY, &[(6, &global)], &expr);
    let p = DEFAULT.with_options(RELAXED_SIMD);
    assert_eq!(validate(&bytes, p), Ok(()));
    assert_eq!(validate(&bytes, DEFAULT), Err(Error::Profile));
    global[1] = I;
    assert_eq!(
        validate(&module(EMPTY, &[(6, &global)], &expr), p),
        Err(Error::Operand)
    );
}

#[test]
#[cfg(feature = "encode")]
fn typed_vector_replacement_is_atomic() {
    let ty = [1, 0x60, 2, V, V, 1, V];
    let bytes = module(&ty, &[], &[0x20, 0, 11]);
    let m = Module::parse(&bytes, DEFAULT).unwrap();
    let mut out = [0x33; 256];
    let mut scratch = [0; 160];
    let err = m
        .replace_checked(
            0,
            &[0x20, 0, 0x41, 1, 0xfd, 0xae, 1, 11],
            &mut scratch,
            &mut out,
        )
        .unwrap_err();
    assert_eq!(
        (
            err.error,
            err.section,
            err.function,
            err.offset,
            err.replacement
        ),
        (Error::Operand, 10, Some(0), 4, true)
    );
    assert_eq!(out, [0x33; 256]);
    let expr = [0x20, 0, 0x20, 1, 0xfd, 0xae, 1, 11];
    let size = m.replace_checked(0, &expr, &mut scratch, &mut out).unwrap();
    assert_eq!(validate(&out[..size], DEFAULT), Ok(()));
    assert_eq!(
        Module::parse(&out[..size], DEFAULT)
            .unwrap()
            .body(0)
            .unwrap()
            .expression,
        expr
    );
}
