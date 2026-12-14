//! Small independent Wasm modules. The optional Node reference only validates bytes.
use std::{
    io::Write,
    process::{Command, Stdio},
};
use varcha_core::{Error, Profile, Result};
use varcha_wasm::{DEFAULT, MEMORY64, MULTI_MEMORY, MVP, TAIL_CALL, THREADS, module::Module};

const I: u8 = 0x7f;
const L: u8 = 0x7e;
const F: u8 = 0x7d;
const FULL: Profile = DEFAULT.with_options(THREADS | MULTI_MEMORY | MEMORY64 | TAIL_CALL);
const THREAD: Profile = DEFAULT.with_options(THREADS);
const TAIL: Profile = DEFAULT.with_options(TAIL_CALL);

fn section(module: &mut Vec<u8>, id: u8, payload: &[u8]) {
    assert!(payload.len() < 128);
    module.extend([id, payload.len() as u8]);
    module.extend(payload);
}

// One defined function with type 0, optional imports, tables and memories.
fn one(types: &[u8], imports: &[u8], tables: &[u8], memories: &[u8], expr: &[u8]) -> Vec<u8> {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    section(&mut m, 1, types);
    if !imports.is_empty() {
        section(&mut m, 2, imports);
    }
    section(&mut m, 3, &[1, 0]);
    if !tables.is_empty() {
        section(&mut m, 4, tables);
    }
    if !memories.is_empty() {
        section(&mut m, 5, memories);
    }
    let mut body = vec![1, expr.len() as u8 + 1, 0];
    body.extend(expr);
    section(&mut m, 10, &body);
    m
}
fn validate(bytes: &[u8], profile: Profile) -> Result<()> {
    let m = Module::parse(bytes, profile)?;
    let mut work = vec![0; m.validation_scratch(0)?];
    let result = m.validate(&mut work).map_err(|d| d.error);
    assert!(!matches!(result, Err(Error::Scratch(_))));
    result
}

fn memory_module(
    params: &[u8],
    result: Option<u8>,
    memories: &[u8],
    instruction: &[u8],
) -> Vec<u8> {
    let mut types = vec![1, 0x60, params.len() as u8];
    types.extend(params);
    types.push(u8::from(result.is_some()));
    types.extend(result);
    let mut expr = Vec::new();
    for index in 0..params.len() {
        expr.extend([0x20, index as u8]);
    }
    expr.extend(instruction);
    expr.push(11);
    one(&types, &[], &[], memories, &expr)
}

// Wire forms use each of the 7 widths in order within an operation row.
// The WABT comparison in examples/verify_threads.rs checks these signatures
// independently of the test-case materialization below.
fn memory_cases(check: &mut dyn FnMut(Vec<u8>, bool)) {
    for addr in [I, L] {
        let other = if addr == I { L } else { I };
        let wide = if addr == I { 0 } else { 4 };
        for shared in [0, 2] {
            let limits = 1 | wide | shared;
            for index in 0..=1 {
                let single = [1, limits, 1, 2];
                let pair = [2, 1 | (wide ^ 4), 1, 2, limits, 1, 2];
                let memories = if index == 0 { &single[..] } else { &pair[..] };
                for sub in (0u8..=2).chain(0x10..=0x4e) {
                    let mut inputs = vec![addr];
                    let (align, result) = match sub {
                        0 => {
                            inputs.push(I);
                            (2, Some(I))
                        }
                        1 => {
                            inputs.extend([I, L]);
                            (2, Some(I))
                        }
                        2 => {
                            inputs.extend([L, L]);
                            (3, Some(I))
                        }
                        _ => {
                            let col = (sub - 16) % 7;
                            let ty = if matches!(col, 1 | 4..=6) { L } else { I };
                            if sub >= 0x17 {
                                inputs.push(ty);
                            }
                            if sub >= 0x48 {
                                inputs.push(ty);
                            }
                            let align = [2, 3, 0, 1, 0, 1, 2][usize::from(col)];
                            (align, (!(0x17..0x1e).contains(&sub)).then_some(ty))
                        }
                    };
                    let case = |args: &[u8], result, align, index: u8, off: &[u8]| {
                        let mut ins = vec![0xfe, sub, align];
                        if index != 0 {
                            ins[2] |= 64;
                            ins.push(index);
                        }
                        ins.extend(off);
                        memory_module(args, result, memories, &ins)
                    };
                    // Unaligned offsets are legal. Natural alignment is checked
                    // against the immediate exponent, not the dynamic address.
                    check(case(&inputs, result, align, index, &[1]), true);
                    check(
                        case(&inputs, result, align, index, &[0x80, 0x80, 0x80, 0x80, 16]),
                        addr == L,
                    );
                    check(case(&inputs, result, align + 1, index, &[0]), false);
                    if align != 0 {
                        check(case(&inputs, result, align - 1, index, &[0]), false);
                    }
                    check(case(&inputs, result, align, 2, &[0]), false);
                    check(case(&inputs, Some(F), align, index, &[0]), false);
                    let mut wrong = inputs.clone();
                    wrong[0] = other;
                    check(case(&wrong, result, align, index, &[0]), false);
                    for k in 1..inputs.len() {
                        let mut wrong = inputs.clone();
                        wrong[k] = if inputs[k] == I { L } else { I };
                        check(case(&wrong, result, align, index, &[0]), false);
                    }
                }
            }
        }
    }
    for (bytes, ok) in [
        (&[0xfe, 3, 0][..], true),
        (&[0xfe, 3, 1], false),
        (&[0xfe, 3, 0x80, 0], false),
        (&[0xfe, 0x83, 0, 0], true),
        (&[0xfe, 4, 0], false),
        (&[0xfe, 0x4f, 0], false),
    ] {
        check(memory_module(&[], None, &[], bytes), ok);
    }
    for (memories, ok) in [
        (&[1, 3, 0, 1][..], true),
        (&[1, 7, 0, 1], true),
        (&[1, 2, 0], false),
        (&[1, 6, 0], false),
        (&[1, 3, 2, 1], false),
        (&[1, 3, 0, 0x81, 0x80, 4], false),
        (&[1, 11, 0, 1], false),
    ] {
        check(memory_module(&[], None, memories, &[]), ok);
    }
    // A shared import and an unshared definition occupy successive indices.
    for (memory, opcode, ok) in [
        (0, 0x41, true),
        (0, 0x42, false),
        (1, 0x41, false),
        (1, 0x42, true),
    ] {
        check(
            one(
                &[1, 0x60, 0, 1, I],
                &[1, 1, b'm', 1, b'a', 2, 3, 0, 2],
                &[],
                &[1, 4, 0],
                &[opcode, 0, 0xfe, 0x10, 66, memory, 0, 11],
            ),
            ok,
        );
    }
    check(
        one(&[1, 0x60, 0, 0], &[], &[1, 0x70, 3, 0, 1], &[], &[11]),
        false,
    );
    check(
        one(
            &[1, 0x60, 0, 0],
            &[],
            &[],
            &[],
            &[0, 0xfe, 0x10, 2, 0, 0x1a, 11],
        ),
        false,
    );
}

// Caller takes i32 and returns i64. Imported function 0 takes one argument.
// Type 1 is its signature and also the target type for the indirect tests.
fn tail_cases(check: &mut dyn FnMut(Vec<u8>, bool)) {
    for arg in [I, L] {
        for result in [I, L] {
            let types = [2, 0x60, 1, I, 1, L, 0x60, 1, arg, 1, result];
            let imported = [1, 1, b'm', 1, b'f', 0, 1];
            let direct = |expr: &[u8]| one(&types, &imported, &[], &[], expr);
            check(direct(&[0x20, 0, 0x12, 0, 11]), arg == I && result == L);
            check(direct(&[0x12, 0, 11]), false);
            check(direct(&[0, 0x12, 0, 11]), result == L);
            check(direct(&[0, 0x12, 2, 11]), false);
            // After a tail call the current frame is unreachable. The callee
            // result signature must still match the function, even inside a block.
            check(
                direct(&[2, I, 0x20, 0, 0x12, 0, 11, 0x1a, 0x42, 0, 11]),
                arg == I && result == L,
            );
            check(direct(&[0x20, 0, 0x12, 0, 0x41, 0, 11]), false);
            for table in [0, 4] {
                for element in [0x70, 0x6f] {
                    let tables = [1, element, table, 1];
                    for selector in [0x41, 0x42] {
                        let indirect = |ty, idx| {
                            one(
                                &types,
                                &[],
                                &tables,
                                &[],
                                &[0x20, 0, selector, 0, 0x13, ty, idx, 11],
                            )
                        };
                        let valid = arg == I
                            && result == L
                            && element == 0x70
                            && (table == 4) == (selector == 0x42);
                        check(indirect(1, 0), valid);
                        check(indirect(1, 1), false);
                        check(indirect(2, 0), false);
                    }
                }
            }
        }
    }
    // Multiple results can cross a tail call as one exact signature.
    for last in [I, L] {
        let types = [2, 0x60, 0, 2, I, L, 0x60, 0, 2, I, last];
        check(
            one(&types, &[1, 0, 0, 0, 1], &[], &[], &[0x12, 0, 11]),
            last == L,
        );
    }
}

#[test]
fn profiles_and_maximums() {
    let shared = memory_module(&[], None, &[1, 3, 0, 0], &[]);
    assert_eq!(validate(&shared, THREAD), Ok(()));
    for disabled in [MVP, DEFAULT, TAIL] {
        assert_eq!(validate(&shared, disabled), Err(Error::Profile));
        let ordinary = memory_module(&[I], Some(I), &[1, 0, 0], &[0xfe, 0x10, 2, 0]);
        assert_eq!(validate(&ordinary, disabled), Err(Error::Profile));
    }
    let wide = memory_module(&[], None, &[1, 7, 0, 1], &[]);
    for disabled in [THREAD, DEFAULT.with_options(MEMORY64)] {
        assert_eq!(validate(&wide, disabled), Err(Error::Profile));
    }
    for (flags, max) in [(3, 65536u64), (7, 1u64 << 48)] {
        for extra in [0, 1] {
            let mut memories = vec![1, flags, 0];
            let mut value = max + extra;
            while value >= 128 {
                memories.push((value as u8) | 128);
                value >>= 7;
            }
            memories.push(value as u8);
            assert_eq!(
                validate(&memory_module(&[], None, &memories, &[]), FULL).is_ok(),
                extra == 0
            );
        }
    }
    let call = one(&[1, 0x60, 0, 0], &[], &[], &[], &[0x12, 0, 11]);
    assert_eq!(validate(&call, TAIL), Ok(()));
    for disabled in [MVP, DEFAULT, THREAD] {
        assert_eq!(validate(&call, disabled), Err(Error::Profile));
    }
}

#[test]
fn mixed_memory_and_tail_types() {
    let mut check = |m: Vec<u8>, ok| assert_eq!(validate(&m, FULL).is_ok(), ok, "{m:02x?}");
    memory_cases(&mut check);
    tail_cases(&mut check);
}

#[cfg(feature = "encode")]
#[test]
fn checked_replacement_is_atomic_and_diagnostic() {
    let data = memory_module(&[I], Some(I), &[1, 3, 0, 2], &[0xfe, 0x10, 2, 0]);
    let m = Module::parse(&data, THREAD).unwrap();
    let mut out = [0xcc; 128];
    let mut scratch = vec![0xff; m.validation_scratch(8).unwrap()];
    for (expr, error) in [
        (&[0x20, 0, 0xfe, 0x10, 1, 0, 11][..], Error::Invalid),
        (&[0x20, 0, 0xfe, 0x11, 3, 0, 11], Error::Operand),
        (&[0x20, 0, 0xfe, 0x17, 2, 0, 11], Error::Operand),
    ] {
        let err = m
            .replace_checked(0, expr, &mut scratch, &mut out)
            .unwrap_err();
        assert_eq!(
            (err.section, err.function, err.replacement, err.error),
            (10, Some(0), true, error)
        );
        assert_eq!(out, [0xcc; 128]);
    }
    let expr = [0x20, 0, 0xfe, 0x12, 0, 1, 11];
    let n = m.replace_checked(0, &expr, &mut scratch, &mut out).unwrap();
    assert_eq!(validate(&out[..n], THREAD), Ok(()));
    assert_eq!(
        Module::parse(&out[..n], THREAD)
            .unwrap()
            .body(0)
            .unwrap()
            .expression,
        expr
    );
}

#[test]
#[ignore = "optional Node.js 24 WebAssembly.validate check, never instantiates fixtures"]
fn node_threads_and_tail_calls() {
    let js = r#"
const rows = require('node:fs').readFileSync(0,'utf8').trim().split('\n');
let mismatches = 0;
for (const line of rows) {
    const [expected,hex] = line.split(' ');
    if (WebAssembly.validate(Buffer.from(hex, 'hex')) !== (expected === 'true')) {
        if (mismatches++ < 10) console.error(line);
    }
}
if (mismatches) throw Error(mismatches + ' validation differences');
"#;
    let mut child = Command::new("node")
        .args(["-e", js])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = std::io::BufWriter::new(child.stdin.take().unwrap());
    for (name, generate, expected) in [
        (
            "threads",
            memory_cases as fn(&mut dyn FnMut(Vec<u8>, bool)),
            [3317, 798],
        ),
        ("tail-call", tail_cases, [115, 7]),
    ] {
        let mut counts = [0usize; 2];
        generate(&mut |bytes, ok| {
            assert_eq!(validate(&bytes, FULL).is_ok(), ok, "{bytes:02x?}");
            counts[usize::from(ok)] += 1;
            write!(input, "{ok} ").unwrap();
            for byte in bytes {
                write!(input, "{byte:02x}").unwrap();
            }
            writeln!(input).unwrap();
        });
        assert_eq!(counts, expected, "{name}");
        eprintln!("{name}: {} valid, {} invalid", counts[1], counts[0]);
    }
    drop(input);
    assert!(child.wait().unwrap().success());
}
