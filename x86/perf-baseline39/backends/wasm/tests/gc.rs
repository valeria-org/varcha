//! Core 3.0 binary, typing and editing checks. Modules are never executed.
use varcha_core::{Error, Flow, Instruction, Operand, Profile, Result, State};
use varcha_wasm::{DEFAULT, EXCEPTIONS, FUNCTION_REFERENCES, GC, MVP, decode, gc, module::Module};
const P: Profile = DEFAULT.with_options(FUNCTION_REFERENCES | GC);
const ALL: Profile = DEFAULT.with_options(FUNCTION_REFERENCES | GC | EXCEPTIONS);
fn read(p: Profile, bytes: &[u8]) -> Result<Instruction<'_>> {
    Ok(decode(p, bytes, 4096, State::default(), true)?.0)
}

#[cfg(feature = "encode")]
fn encoded(i: &Instruction<'_>, expected: &[u8]) {
    let mut buffer = [0xcc; 32];
    assert_eq!(
        varcha_wasm::encode(i, 0, &mut buffer[..expected.len() - 1]),
        Err(Error::Capacity(expected.len()))
    );
    assert_eq!(buffer, [0xcc; 32]);
    let n = varcha_wasm::encode(i, 0, &mut buffer).unwrap();
    assert_eq!(&buffer[..n], expected);
}

#[test]
fn assignments_splits_and_rendering() {
    // Explicit wire examples in the order of the Core 3.0 binary grammar.
    // -1 means the count depends on a declaration or branch edge.
    let rows: &[(&[u8], &str, i32, i32)] = &[
        (&[0xfb, 0, 1], "struct.new 1", -1, 1),
        (&[0xfb, 1, 1], "struct.new_default 1", 0, 1),
        (&[0xfb, 2, 1, 2], "struct.get 1 2", 1, 1),
        (&[0xfb, 3, 1, 2], "struct.get_s 1 2", 1, 1),
        (&[0xfb, 4, 1, 2], "struct.get_u 1 2", 1, 1),
        (&[0xfb, 5, 1, 2], "struct.set 1 2", 2, 0),
        (&[0xfb, 6, 1], "array.new 1", 2, 1),
        (&[0xfb, 7, 1], "array.new_default 1", 1, 1),
        (&[0xfb, 8, 1, 0x80, 1], "array.new_fixed 1 128", 128, 1),
        (&[0xfb, 9, 1, 2], "array.new_data 1 2", 2, 1),
        (&[0xfb, 10, 1, 2], "array.new_elem 1 2", 2, 1),
        (&[0xfb, 11, 1], "array.get 1", 2, 1),
        (&[0xfb, 12, 1], "array.get_s 1", 2, 1),
        (&[0xfb, 13, 1], "array.get_u 1", 2, 1),
        (&[0xfb, 14, 1], "array.set 1", 3, 0),
        (&[0xfb, 15], "array.len", 1, 1),
        (&[0xfb, 16, 1], "array.fill 1", 4, 0),
        (&[0xfb, 17, 1, 2], "array.copy 1 2", 5, 0),
        (&[0xfb, 18, 1, 2], "array.init_data 1 2", 4, 0),
        (&[0xfb, 19, 1, 2], "array.init_elem 1 2", 4, 0),
        (&[0xfb, 20, 0x6d], "ref.test (ref eq)", 1, 1),
        (&[0xfb, 21, 0xc0, 0], "ref.test (ref null 64)", 1, 1),
        (&[0xfb, 22, 0x6b], "ref.cast (ref struct)", 1, 1),
        (&[0xfb, 23, 0x6c], "ref.cast (ref null i31)", 1, 1),
        (
            &[0xfb, 24, 1, 0, 0x6e, 0],
            "br_on_cast 0 (ref null any) (ref 0)",
            1,
            -1,
        ),
        (
            &[0xfb, 25, 3, 2, 0x6e, 0x6a],
            "br_on_cast_fail 2 (ref null any) (ref null array)",
            1,
            -1,
        ),
        (&[0xfb, 26], "any.convert_extern", 1, 1),
        (&[0xfb, 27], "extern.convert_any", 1, 1),
        (&[0xfb, 28], "ref.i31", 1, 1),
        (&[0xfb, 29], "i31.get_s", 1, 1),
        (&[0xfb, 30], "i31.get_u", 1, 1),
        (&[0xd3], "ref.eq", 2, 1),
    ];
    for (sub, &(bytes, text, pop, push)) in rows.iter().enumerate() {
        for n in 0..bytes.len() {
            assert_eq!(read(P, &bytes[..n]), Err(Error::Truncated));
            assert!(matches!(
                decode(P, &bytes[..n], 0, State::default(), false),
                Err(Error::NeedMore(_))
            ));
        }
        let i = read(P, bytes).unwrap();
        assert_eq!(i.code, if sub == 31 { 0xd3 } else { 0xfb00 + sub as u32 });
        assert_eq!(i.mnemonic, text.split_whitespace().next().unwrap());
        assert_eq!(
            i.flow,
            if push < 0 {
                Flow::Conditional
            } else {
                Flow::Next
            }
        );
        assert!(i.available);
        assert_eq!(
            (i.ip, i.advance, i.bytes),
            (4096, bytes.len() as u64, bytes)
        );
        for profile in [MVP, DEFAULT, DEFAULT.with_options(FUNCTION_REFERENCES)] {
            let unavailable = read(profile, bytes).unwrap();
            assert!(!unavailable.available);
            #[cfg(feature = "encode")]
            assert_eq!(
                varcha_wasm::encode(&unavailable, 0, &mut []),
                Err(Error::Profile)
            );
        }
        if let Some(op) = gc::operator(sub as u32) {
            assert_eq!(op.name, i.mnemonic);
            if sub != 8 {
                assert_eq!(op.pop, u16::try_from(pop).ok());
            }
            assert_eq!(op.push, u16::try_from(push).ok());
            let _immediate = op.immediate(i.operands()).unwrap();
            #[cfg(feature = "asm")]
            {
                let built = gc::assemble(P, sub as u32, _immediate).unwrap();
                assert_eq!(built.operands(), i.operands());
                assert_eq!(built.advance, i.advance);
                encoded(&built, bytes);
            }
        } else {
            assert_eq!(sub, 31)
        }
        #[cfg(feature = "asm")]
        if sub == 31 {
            use varcha_wasm::reference::{Operator, assemble};
            encoded(&assemble(P, Operator::Eq).unwrap(), bytes);
        }
        #[cfg(feature = "format")]
        {
            let mut s = String::new();
            varcha_wasm::format(&i, Default::default(), &mut s).unwrap();
            assert_eq!(s, text);
        }
        #[cfg(feature = "info")]
        assert_eq!(
            (i.effects.pop, i.effects.push),
            (u16::try_from(pop).ok(), u16::try_from(push).ok())
        );
        #[cfg(feature = "encode")]
        encoded(&i, bytes);
    }
}

#[test]
fn malformed_immediates_and_wide_indices() {
    assert_eq!(read(DEFAULT.with_options(GC), &[0xd3]), Err(Error::Profile));
    for sub in 31..128 {
        assert_eq!(read(P, &[0xfb, sub]), Err(Error::Unsupported));
    }
    for raw in [
        &[0xfb, 24, 4][..],
        &[0xfb, 25, 0xff],
        &[0xfb, 22, 0x68],
        &[0xfb, 22, 0xff, 0xff, 0xff, 0xff, 16],
        &[0xfb, 0x80, 0x80, 0x80, 0x80, 0x80],
        &[0xfb, 8, 0, 0xff, 0xff, 0xff, 0xff, 16],
    ] {
        assert_eq!(read(P, raw), Err(Error::Invalid), "{raw:02x?}");
    }
    assert!(!read(P, &[0xfb, 22, 0x69]).unwrap().available);
    assert!(read(ALL, &[0xfb, 22, 0x69]).unwrap().available);
    let huge = read(P, &[0xfb, 8, 0, 0xff, 0xff, 0xff, 0xff, 15]).unwrap();
    assert_eq!(
        huge.operands(),
        &[Operand::Index(0), Operand::Imm(u32::MAX.into())]
    );
    #[cfg(feature = "info")]
    assert_eq!(huge.effects.pop, None);
    let padded = [0xfb, 0x98, 0, 1, 0x80, 0, 0x6e, 0xff, 0xff, 0xff, 0xff, 15];
    let i = read(P, &padded).unwrap();
    assert_eq!(i.bytes, padded);
    assert_eq!(
        i.operands(),
        &[
            Operand::Imm(1),
            Operand::Depth(0),
            Operand::Imm(0x6e),
            Operand::Index(u32::MAX)
        ]
    );
    #[cfg(feature = "encode")]
    encoded(&i, &[0xfb, 24, 1, 0, 0x6e, 0xff, 0xff, 0xff, 0xff, 15]);
    #[cfg(feature = "asm")]
    {
        use gc::Immediate;
        assert_eq!(
            gc::assemble(P, 2, Immediate::Data { ty: 0, data: 0 }),
            Err(Error::Operand)
        );
        assert_eq!(
            gc::assemble(DEFAULT, 2, Immediate::Field { ty: 0, field: 0 }),
            Err(Error::Profile)
        );
        assert_eq!(
            gc::assemble(P, 31, Immediate::None),
            Err(Error::Unsupported)
        );
    }
}

#[cfg(feature = "relocate")]
#[test]
fn index_spaces_keep_depth_field_and_count() {
    use varcha_wasm::module::{Space, remap};
    for (raw, expected) in [
        (&[0xfb, 2, 0, 3][..], &[0xfb, 2, 64, 3][..]),
        (&[0xfb, 8, 0, 3], &[0xfb, 8, 64, 3]),
        (&[0xfb, 9, 0, 3], &[0xfb, 9, 64, 0x80, 1]),
        (&[0xfb, 10, 0, 3], &[0xfb, 10, 64, 9]),
        (&[0xfb, 17, 0, 1], &[0xfb, 17, 64, 65]),
        (&[0xfb, 18, 0, 3], &[0xfb, 18, 64, 0x80, 1]),
        (&[0xfb, 19, 0, 3], &[0xfb, 19, 64, 9]),
        (&[0xfb, 20, 0], &[0xfb, 20, 0xc0, 0]),
        (&[0xfb, 24, 3, 3, 0, 1], &[0xfb, 24, 3, 3, 0xc0, 0, 0xc1, 0]),
        (&[0xfb, 25, 1, 3, 0x6e, 0], &[0xfb, 25, 1, 3, 0x6e, 0xc0, 0]),
    ] {
        let mut i = read(P, raw).unwrap();
        remap(&mut i, |space, n| match (space, n) {
            (Space::Type, 0 | 1) => Ok(64 + n),
            (Space::Data, 3) => Ok(128),
            (Space::Element, 3) => Ok(9),
            _ => Err(Error::Range),
        })
        .unwrap();
        encoded(&i, expected);
    }
}

fn leb(b: &mut Vec<u8>, mut n: usize) {
    while n >= 128 {
        b.push(n as u8 | 128);
        n >>= 7;
    }
    b.push(n as u8);
}
fn module(types: &[u8], func: u8, extra: &[(u8, &[u8])], expr: &[u8]) -> Vec<u8> {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    let mut section = |id: u8, payload: &[u8]| {
        m.push(id);
        leb(&mut m, payload.len());
        m.extend(payload);
    };
    section(1, types);
    if func != 255 {
        section(3, &[1, func]);
    }
    for &(id, b) in extra {
        if id != 11 {
            section(id, b)
        }
    }
    if func != 255 {
        let mut code = vec![1];
        leb(&mut code, expr.len() + 1);
        code.push(0);
        code.extend(expr);
        section(10, &code);
    }
    for &(id, b) in extra {
        if id == 11 {
            section(id, b)
        }
    }
    m
}
fn check(m: &[u8]) -> Result<()> {
    let view = Module::parse(m, ALL)?;
    let mut work = vec![0xa5; view.validation_scratch(0)?];
    let result = view.validate(&mut work).map_err(|d| d.error);
    assert!(
        !matches!(result, Err(Error::Scratch(_))),
        "{result:?} {m:02x?}"
    );
    result
}

#[test]
fn recursive_equivalence_and_inheritance() {
    // Two copies of a pair of mutually recursive struct and array types.
    // The function's parameter uses the second group, its result
    // uses the first. Exchanging a field's mutability breaks equivalence.
    let mut pairs = [
        3, 0x4e, 2, 0x5f, 1, 0x63, 1, 0, 0x5e, 0x63, 0, 1, 0x4e, 2, 0x5f, 1, 0x63, 3, 0, 0x5e,
        0x63, 2, 1, 0x60, 1, 0x63, 2, 1, 0x63, 0,
    ];
    let bytes = |types: &[u8]| module(types, 4, &[], &[0x20, 0, 11]);
    check(&bytes(&pairs)).unwrap();
    pairs[22] = 0;
    assert!(check(&bytes(&pairs)).is_err());
    pairs[22] = 1;
    pairs[21] = 0; // external reference, not a local back edge
    assert!(check(&bytes(&pairs)).is_err());
    let mut inheritance = [
        3, 0x50, 0, 0x5f, 1, 0x6e, 0, 0x4f, 1, 0, 0x5f, 2, 0x6d, 0, 0x78, 1, 0x60, 1, 0x63, 1, 1,
        0x63, 0,
    ];
    let subtype = |types: &[u8]| check(&module(types, 2, &[], &[0x20, 0, 11]));
    subtype(&inheritance).unwrap();
    for (offset, invalid) in [(1, 0x4f), (6, 1), (9, 1), (9, 2), (12, 0x70), (13, 1)] {
        let mut variant = inheritance;
        variant[offset] = invalid;
        assert!(subtype(&variant).is_err(), "offset {offset}");
    }
    inheritance[6] = 1;
    inheritance[13] = 1;
    assert!(subtype(&inheritance).is_err());
    inheritance[12] = 0x6e;
    subtype(&inheritance).unwrap();
    for types in [
        &[1, 0x4e, 1, 0x5f, 1, 0x63, 1, 0][..], // out of group
        &[1, 0x50, 1, 0, 0x5f, 0],              // self supertype
        &[1, 0x50, 2, 0, 0, 0x5f, 0],           // two parents
        &[2, 0x50, 0, 0x5f, 0, 0x50, 1, 0, 0x5e, 0x78, 0], // different kinds
        &[2, 0x50, 0, 0x60, 1, 0x6e, 0, 0x50, 1, 0, 0x60, 1, 0x6d, 0], // contravariance
        &[1, 0x4e, 0xff, 0xff, 0xff, 0xff, 15], // impossible count
        &[1, 0x5e, 0x78, 2],                    // mutability > 1
        &[1, 0x60, 1, 0x78, 0],                 // packed parameter
    ] {
        assert!(
            check(&module(types, 255, &[], &[])).is_err(),
            "{types:02x?}"
        );
    }
}

#[test]
fn gc_initializers_and_segments() {
    let types = [3, 0x5e, 0x78, 1, 0x5f, 2, 0x64, 0, 0, 0x7e, 0, 0x60, 0, 0];
    let init = [
        1, 0x64, 1, 0, 0x41, 2, 0x41, 3, 0xfb, 8, 0, 2, 0x42, 0, 0xfb, 0, 1, 11,
    ];
    let valid = module(&types, 2, &[(6, &init)], &[11]);
    check(&valid).unwrap();
    let profile = DEFAULT.with_options(FUNCTION_REFERENCES);
    let view = Module::parse(&valid, profile).unwrap();
    assert!(
        view.validate(&mut vec![0; view.validation_scratch(0).unwrap()])
            .is_err()
    );
    for (offset, v) in [(1, 0x63), (6, 0x42), (11, 3), (12, 0x41), (15, 1)] {
        let mut changed = init;
        changed[offset] = v;
        assert_eq!(
            check(&module(&types, 2, &[(6, &changed)], &[11])).is_ok(),
            offset == 1
        );
    }
    let data = &[0x41, 0, 0x41, 1, 0xfb, 9, 0, 0, 0x1a, 11];
    let seg = &[1, 1, 1, 0];
    check(&module(&types, 2, &[(12, &[1]), (11, seg)], data)).unwrap();
    assert!(check(&module(&types, 2, &[(11, seg)], data)).is_err());
    let elem = &[0x41, 0, 0x41, 1, 0xfb, 10, 0, 0, 0x1a, 11];
    let refs = [2, 0x5e, 0x6e, 1, 0x60, 0, 0];
    let segment = &[1, 5, 0x6d, 1, 0xd0, 0x71, 11];
    check(&module(&refs, 1, &[(9, segment)], elem)).unwrap();
    assert!(check(&module(&types, 2, &[(9, segment)], elem)).is_err());
    // Dead code admits a polymorphic prefix. No count-sized loop or buffer.
    let mut huge = [0, 0xfb, 8, 0, 0xff, 0xff, 0xff, 0xff, 15, 0x1a, 11];
    check(&module(&types, 2, &[], &huge)).unwrap();
    huge[0] = 1;
    assert!(check(&module(&types, 2, &[], &huge)).is_err());
}

#[test]
fn scratch_retries_and_truncated_declarations() {
    let mut group = vec![1, 0x4e];
    leb(&mut group, 300);
    for id in 0..300 {
        group.push(0x50);
        group.push(u8::from(id != 0));
        if id != 0 {
            leb(&mut group, id - 1)
        }
        group.extend([0x5f, 0]);
    }
    let m = module(&group, 255, &[], &[]);
    let v = Module::parse(&m, P).unwrap();
    let bound = v.validation_scratch(0).unwrap();
    let mut scratch = Vec::new();
    while let Err(d) = v.validate(&mut scratch) {
        let Error::Scratch(next) = d.error else {
            panic!("{d:?}");
        };
        assert!(next > scratch.len() && next <= bound);
        scratch.resize(next, 0xff);
    }
    for n in 0..group.len() {
        assert!(check(&module(&group[..n], 255, &[], &[])).is_err());
    }
    let minimal = [1, 0x4e, 4, 0x5f, 0, 0x5f, 0, 0x5f, 0, 0x5f, 0];
    check(&module(&minimal, 255, &[], &[])).unwrap();
}

#[cfg(feature = "encode")]
#[test]
fn checked_replacement_and_cast_depth() {
    use varcha_wasm::Frame;
    let types = [2, 0x5f, 0, 0x60, 0, 0];
    let m = module(&types, 1, &[], &[11]);
    let v = Module::parse(&m, P).unwrap();
    let mut expr = [2, 0x6e, 0xd0, 0x6e, 0xfb, 24, 1, 0, 0x6e, 0, 11, 0x1a, 11];
    let mut work = vec![0xff; v.validation_scratch(expr.len()).unwrap()];
    let mut dst = [0xcc; 128];
    let n = v.replace_checked(0, &expr, &mut work, &mut dst).unwrap();
    assert_eq!(dst[..n], module(&types, 1, &[], &expr));
    let mut frames = [Frame::default(); 1];
    Module::parse(&dst[..n], P)
        .unwrap()
        .check_body(0, &mut frames)
        .unwrap();
    expr[7] = 2;
    let mut tmp = [0xcc; 128];
    assert_eq!(
        Module::parse(&module(&types, 1, &[], &expr), P)
            .unwrap()
            .check_body(0, &mut frames),
        Err(Error::Range)
    );
    for (pos, value) in [(7, 2), (9, 1), (9, 2), (8, 0x70)] {
        let old = expr[pos];
        expr[pos] = value;
        let err = v
            .replace_checked(0, &expr, &mut work, &mut tmp)
            .unwrap_err();
        assert_eq!(
            (err.offset, err.function, err.replacement),
            (4, Some(0), true)
        );
        assert_eq!(tmp, [0xcc; 128]);
        expr[pos] = old;
        expr[7] = 0;
    }
}

#[test]
#[ignore = "Requires Node 24 WebAssembly.validate. No fixture execution."]
fn node_gc() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let script = r#"const rows=require("node:fs").readFileSync(0,"utf8").trim().split("\n");
    let wrong=0;
    for (const row of rows) {
      const [ok, hex]=row.split(" ");
      if(WebAssembly.validate(Buffer.from(hex,"hex"))!==(ok==="true")&&++wrong<=10)console.error(row);
    }
    if(wrong)throw Error(wrong+" mismatches");"#;
    let mut child = Command::new("node")
        .args(["-e", script])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = std::io::BufWriter::new(child.stdin.take().unwrap());
    let mut counts = [0usize; 2];
    let mut compare = |m: Vec<u8>| {
        let valid = check(&m).is_ok();
        counts[usize::from(valid)] += 1;
        write!(out, "{valid} ").unwrap();
        for b in m {
            write!(out, "{b:02x}").unwrap();
        }
        writeln!(out).unwrap();
    };
    let storage = [
        0x78, 0x77, 0x7f, 0x7e, 0x7d, 0x7c, 0x7b, 0x71, 0x6e, 0x6d, 0x6b, 0x6a, 0x6c, 0x70, 0x6f,
        0x69,
    ];
    for mutable in 0..=1 {
        for a in storage {
            let s = [2, 0x5f, 1, a, mutable, 0x60, 0, 0];
            let t = [2, 0x5e, a, mutable, 0x60, 0, 0];
            for index in 0..=1 {
                for op in 2..=4 {
                    compare(module(&s, 1, &[], &[0xd0, 0, 0xfb, op, 0, index, 0x1a, 11]));
                    compare(module(
                        &t,
                        1,
                        &[],
                        &[0xd0, 0, 0x41, 0, 0xfb, op + 9, index, 0x1a, 11],
                    ));
                }
            }
            for value in [&[0x41, 0][..], &[0x42, 0], &[0xd0, 0x71], &[0xd0, 0x6f]] {
                compare(module(
                    &s,
                    1,
                    &[],
                    &[&[0xd0, 0][..], value, &[0xfb, 5, 0, 0, 11]].concat(),
                ));
                compare(module(
                    &t,
                    1,
                    &[],
                    &[&[0xd0, 0, 0x41, 0][..], value, &[0xfb, 14, 0, 11]].concat(),
                ));
                compare(module(
                    &s,
                    1,
                    &[],
                    &[value, &[0xfb, 0, 0, 0x1a, 11]].concat(),
                ));
                compare(module(
                    &t,
                    1,
                    &[],
                    &[value, &[0xfb, 8, 0, 1, 0x1a, 11]].concat(),
                ));
            }
            for b in storage {
                let arrays = [3, 0x5e, a, mutable, 0x5e, b, 0, 0x60, 0, 0];
                compare(module(
                    &arrays,
                    2,
                    &[],
                    &[
                        0xd0, 0, 0x41, 0, 0xd0, 1, 0x41, 0, 0x41, 0, 0xfb, 17, 0, 1, 11,
                    ],
                ));
                for mutable2 in 0..=1 {
                    // Parent and child may only differ in an immutable field.
                    let sub = [
                        2, 0x50, 0, 0x5f, 1, a, mutable, 0x4f, 1, 0, 0x5f, 1, b, mutable2,
                    ];
                    compare(module(&sub, 255, &[], &[]));
                }
            }
        }
    }
    let heaps = [
        0, 1, 2, 0x6e, 0x6d, 0x6c, 0x6b, 0x6a, 0x71, 0x70, 0x73, 0x6f, 0x72, 0x69, 0x74,
    ];
    let types = [3, 0x5f, 0, 0x5e, 0x7f, 0, 0x60, 0, 0];
    for from in heaps {
        for to in heaps {
            for op in 20..=23 {
                compare(module(
                    &types,
                    2,
                    &[],
                    &[0xd0, from, 0xfb, op, to, 0x1a, 11],
                ));
            }
            for flags in 0..4 {
                for op in [24, 25] {
                    let mut expr = vec![2, 0x63, from, 0xd0, from];
                    if flags & 1 == 0 {
                        expr.push(0xd4)
                    }
                    expr.extend([0xfb, op, flags, 0, from, to, 11, 0x1a, 11]);
                    compare(module(&types, 2, &[], &expr));
                }
            }
            compare(module(
                &types,
                2,
                &[],
                &[0xd0, from, 0xd0, to, 0xd3, 0x1a, 11],
            ));
            // Function parameters are contravariant, results covariant.
            for (pa, pb, ra, rb) in [(from, to, 0x6e, 0x6e), (0x6e, 0x6e, from, to)] {
                let ty = [
                    5, 0x5f, 0, 0x5e, 0x7f, 0, 0x60, 0, 0, 0x50, 0, 0x60, 1, 0x63, pa, 1, 0x63, ra,
                    0x4f, 1, 3, 0x60, 1, 0x63, pb, 1, 0x63, rb,
                ];
                compare(module(&ty, 255, &[], &[]));
            }
        }
    }
    drop(out);
    eprintln!("{} valid, {} invalid", counts[1], counts[0]);
    assert!(child.wait().unwrap().success());
    assert_eq!(counts, [4904, 903]);
}
