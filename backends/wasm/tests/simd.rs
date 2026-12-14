use varcha_core::{Error, Instruction, Operand, Profile, Result, State};
use varcha_wasm::{
    simd::{self, Shape},
    *,
};

const ALL: Profile = DEFAULT.with_options(RELAXED_SIMD);
const RESERVED: [u32; 20] = [
    0x9a, 0xa2, 0xa5, 0xa6, 0xaf, 0xb0, 0xb2, 0xb3, 0xb4, 0xbb, 0xc2, 0xc5, 0xc6, 0xcf, 0xd0, 0xd2,
    0xd3, 0xd4, 0xe2, 0xee,
];

fn read(profile: Profile, b: &[u8]) -> Result<Instruction<'_>> {
    Ok(decode(profile, b, 0x1000, State::default(), true)?.0)
}

fn wire(sub: u32) -> Vec<u8> {
    let mut b = vec![0xfd];
    if sub < 128 {
        b.push(sub as u8);
    } else {
        b.extend([(sub as u8) | 128, (sub >> 7) as u8]);
    }
    // Independent wire fixtures. Last legal lane and natural alignments.
    match sub {
        0x00 | 0x0b => b.extend([4, 8]),
        0x01..=0x06 => b.extend([3, 8]),
        0x07..=0x0a => b.extend([(sub - 7) as u8, 8]),
        0x0c => b.extend(0xf0..=0xff),
        0x0d => b.extend(16..=31),
        0x15..=0x17 => b.push(15),
        0x18..=0x1a => b.push(7),
        0x1b | 0x1c | 0x1f | 0x20 => b.push(3),
        0x1d | 0x1e | 0x21 | 0x22 => b.push(1),
        0x54..=0x5b => {
            let align = (sub & 3) as u8;
            b.extend([align, 8, (16 >> align) - 1]);
        }
        0x5c | 0x5d => b.extend([(sub - 0x5a) as u8, 8]),
        _ => (),
    }
    b
}

#[test]
fn assigned_reserved_profiles_and_stream_splits() {
    let mut count = 0;
    for sub in 0..=0x114 {
        let bytes = wire(sub);
        if RESERVED.contains(&sub) || sub == 0x114 {
            assert!(simd::operator(sub).is_none());
            assert!(simd::code(sub).is_none());
            assert_eq!(read(ALL, &bytes), Err(Error::Unsupported));
            continue;
        }
        let decoded = read(ALL, &bytes).unwrap();
        assert_eq!(decoded.ip, 0x1000);
        assert!(decoded.available);
        assert_eq!(decoded.bytes, bytes);
        assert_eq!(decoded.advance, bytes.len() as u64);
        assert_eq!(simd::subopcode(decoded.code), Some(sub));
        assert_eq!(name(decoded.code), Some(decoded.mnemonic));
        assert_eq!(
            decoded.code,
            if sub < 256 {
                0xfd00 + sub
            } else {
                0xfd0000 + sub
            }
        );
        assert!(!read(MVP, &bytes).unwrap().available);
        assert_eq!(read(DEFAULT, &bytes).unwrap().available, sub < 0x100);
        for n in 0..bytes.len() {
            assert_eq!(read(ALL, &bytes[..n]), Err(Error::Truncated));
            assert!(matches!(
                decode(ALL, &bytes[..n], 4, State::default(), false),
                Err(Error::NeedMore(_))
            ));
        }
        let fresh = instruction(ALL, decoded.code, decoded.operands()).unwrap();
        assert_eq!(fresh.operands(), decoded.operands());
        #[cfg(feature = "info")]
        {
            let spec = simd::operator(sub).unwrap();
            assert_eq!(decoded.effects.pop, Some(spec.inputs.len() as u16));
            assert_eq!(decoded.effects.push, Some(u16::from(spec.result.is_some())));
            assert_eq!(decoded.effects.reads, (1 << decoded.operands().len()) - 1);
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0xab; 32];
            assert_eq!(
                encode(&fresh, 0, &mut []),
                Err(Error::Capacity(bytes.len()))
            );
            assert_eq!(
                encode(&decoded, 0, &mut out[..bytes.len() - 1]),
                Err(Error::Capacity(bytes.len()))
            );
            assert_eq!(out, [0xab; 32]);
            let n = encode(&fresh, 0, &mut out).unwrap();
            assert_eq!(&out[..n], bytes);
            assert_eq!(
                encode(&read(MVP, &bytes).unwrap(), 0, &mut out),
                Err(Error::Profile)
            );
            if sub >= 256 {
                assert_eq!(
                    encode(&read(DEFAULT, &bytes).unwrap(), 0, &mut out),
                    Err(Error::Profile)
                );
            }
        }
        #[cfg(feature = "asm")]
        {
            let arg = simd::operator(sub)
                .unwrap()
                .immediate(ALL, decoded.operands())
                .unwrap();
            assert_eq!(simd::assemble(ALL, sub, arg).unwrap(), fresh);
        }
        #[cfg(feature = "format")]
        {
            let mut s = String::new();
            format(&fresh, varcha_core::Syntax::Default, &mut s).unwrap();
            assert!(s.starts_with(decoded.mnemonic));
        }
        count += 1;
    }
    assert_eq!(count, 256);
}

#[test]
fn feature_selection_and_padded_leb() {
    assert_eq!(
        read(MVP.with_options(RELAXED_SIMD), &[0xfd, 0x80, 2]),
        Err(Error::Profile)
    );
    assert_eq!(
        read(DEFAULT.with_options(1 << 63), &[0xfd, 0x80, 2]),
        Err(Error::Profile)
    );
    assert_eq!(
        read(ALL, &[0xfd, 0xff, 0xff, 0xff, 0xff, 0x0f]),
        Err(Error::Unsupported)
    );
    assert_eq!(
        read(ALL, &[0xfd, 0x80, 0x80, 0x80, 0x80, 0x10]),
        Err(Error::Invalid)
    );
    assert_eq!(
        read(ALL, &[0xfd, 0x80, 0x80, 0x80, 0x80, 0x80]),
        Err(Error::Invalid)
    );
    assert_eq!(read(ALL, &[0xfd, 0x80, 0x80]), Err(Error::Truncated));
    assert_eq!(
        read(ALL, &[0xfd, 0x93, 0x02]).unwrap().mnemonic,
        "i32x4.relaxed_dot_i8x16_i7x16_add_s"
    );
    let i = read(ALL, &[0xfd, 0xae, 0x81, 0x80, 0x80, 0, 0x0b]).unwrap();
    assert_eq!(i.mnemonic, "i32x4.add");
    assert_eq!(i.bytes.len(), 6);
    assert_eq!(simd::subopcode(0xfe00), None);
    assert!(name(0xfd0000).is_none());
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 3];
        assert_eq!(encode(&i, 0, &mut out), Ok(3));
        assert_eq!(out, [0xfd, 0xae, 1]);
    }
}

#[test]
fn bad_immediates_and_memory_alignment() {
    for sub in 0..=0x5d {
        let mut bytes = wire(sub);
        match simd::operator(sub).unwrap().shape {
            Shape::Memory { lanes, .. } => {
                if lanes.is_some() {
                    *bytes.last_mut().unwrap() += 1;
                    assert_eq!(read(DEFAULT, &bytes), Err(Error::Invalid));
                    *bytes.last_mut().unwrap() -= 1;
                }
                bytes[2] += 1;
                assert_eq!(read(DEFAULT, &bytes), Err(Error::Invalid));
            }
            Shape::Lane(_) => {
                bytes[2] += 1;
                assert_eq!(read(DEFAULT, &bytes), Err(Error::Invalid));
                bytes[2] = 0x80;
                bytes.push(0);
                assert_eq!(read(DEFAULT, &bytes), Err(Error::Invalid));
            }
            Shape::Shuffle => {
                for n in 0..16 {
                    bytes[2 + n] = 32;
                    assert_eq!(read(DEFAULT, &bytes), Err(Error::Invalid));
                    bytes[2 + n] = 0;
                }
            }
            _ => (),
        }
    }
    for raw in [&[0; 15][..], &[0; 17]] {
        assert_eq!(
            instruction(DEFAULT, 0xfd0c, &[Operand::Bytes(raw)]),
            Err(Error::Operand)
        );
    }
    assert_eq!(
        instruction(DEFAULT, 0xfd0d, &[Operand::Bytes(&[32; 16])]),
        Err(Error::Range)
    );
    assert_eq!(
        instruction(DEFAULT, 0xfd21, &[Operand::Imm(u64::MAX)]),
        Err(Error::Range)
    );
    assert_eq!(
        instruction(DEFAULT, 0xfd21, &[Operand::Index(0)]),
        Err(Error::Operand)
    );
    assert_eq!(
        instruction(
            DEFAULT,
            0xfd54,
            &[Operand::Imm(0), Operand::Index(0), Operand::Imm(0)]
        ),
        Err(Error::Operand)
    );
    assert_eq!(read(ALL, &[0xfd, 0, 0x40, 0, 0]), Err(Error::Invalid));
    assert_eq!(
        read(ALL.with_options(MULTI_MEMORY), &[0xfd, 0, 0x80, 1, 0]),
        Err(Error::Invalid)
    );
}

#[cfg(feature = "relocate")]
#[test]
fn remap_only_the_memory_index_and_retry() {
    use module::{Space, remap};
    let p = DEFAULT.with_options(MULTI_MEMORY | MEMORY64);
    for sub in (0..=11).chain(0x54..=0x5d) {
        let raw = wire(sub);
        let mut i = read(p, &raw).unwrap();
        let original = i;
        assert_eq!(
            remap(&mut i, |_, _| Err(Error::Unbound)),
            Err(Error::Unbound)
        );
        assert_eq!(i, original);
        remap(&mut i, |space, index| {
            assert_eq!((space, index), (Space::Memory, 0));
            Ok(u32::MAX)
        })
        .unwrap();
        i.operands[2] = Operand::Imm(u64::MAX);
        let mut out = [0; 32];
        let n = encode(&i, 0, &mut out).unwrap();
        assert_eq!(out[2], raw[2] | 64);
        let round = read(p, &out[..n]).unwrap();
        assert_eq!(round.operands(), i.operands());
        assert_eq!(round.operands[3], original.operands[3]);
        assert_eq!(
            read(DEFAULT.with_options(MULTI_MEMORY), &out[..n]),
            Err(Error::Invalid)
        );
        let mut single = read(DEFAULT, &raw).unwrap();
        let saved = single;
        assert_eq!(remap(&mut single, |_, _| Ok(1)), Err(Error::Profile));
        assert_eq!(saved, single);
    }
    let mut lane = read(DEFAULT, &[0xfd, 0x15, 15]).unwrap();
    remap(&mut lane, |_, _| panic!("lane is not an index")).unwrap();
}

#[cfg(feature = "asm")]
#[test]
fn typed_construction_and_edits() {
    use simd::{Immediate, assemble};
    let mut data = [0xff; 16];
    data[0] = 0;
    let v = assemble(DEFAULT, 0x0c, Immediate::Vector(&data)).unwrap();
    assert_eq!(v.operands(), &[Operand::Bytes(&data)]);
    assert_eq!(
        assemble(DEFAULT, 0x0d, Immediate::Vector(&data)),
        Err(Error::Operand)
    );
    assert_eq!(
        assemble(DEFAULT, 0x100, Immediate::None),
        Err(Error::Profile)
    );
    let p = DEFAULT.with_options(MEMORY64 | MULTI_MEMORY);
    let mut i = assemble(
        p,
        0x56,
        Immediate::Memory {
            align: 2,
            memory: 2,
            offset: 130,
            lane: Some(3),
        },
    )
    .unwrap();
    let mut out = [0; 7];
    assert_eq!(encode(&i, 0, &mut out), Ok(7));
    assert_eq!(out, [0xfd, 0x56, 0x42, 2, 0x82, 1, 3]);
    i.operands[3] = Operand::Imm(4);
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Range));
    i.operands[3] = Operand::Imm(0);
    i.operands[0] = Operand::Imm(u64::MAX);
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Range));
    i.operands[1] = Operand::None;
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Operand));
}

#[cfg(feature = "format")]
#[test]
fn vector_text_uses_byte_alignment_and_decimal_lanes() {
    fn text(bytes: &[u8]) -> String {
        let mut s = String::new();
        let i = read(DEFAULT.with_options(MULTI_MEMORY), bytes).unwrap();
        format(&i, varcha_core::Syntax::Default, &mut s).unwrap();
        s
    }
    assert_eq!(
        text(&[0xfd, 0x56, 0x42, 2, 0x82, 1, 3]),
        "v128.load32_lane 2 offset=130 align=4 3"
    );
    assert_eq!(text(&wire(0x15)), "i8x16.extract_lane_s 15");
    assert_eq!(
        text(&wire(0x0d)),
        "i8x16.shuffle 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31"
    );
    assert_eq!(
        text(&wire(0x0c)),
        "v128.const i8x16 0xf0 0xf1 0xf2 0xf3 0xf4 0xf5 0xf6 0xf7 0xf8 0xf9 0xfa 0xfb 0xfc 0xfd 0xfe 0xff"
    );
}

#[cfg(feature = "encode")]
#[test]
fn vector_locals_block_type_and_expression_replacement() {
    // One v128 local, a block yielding v128, followed by drop.
    let bytes = [
        0, 97, 115, 109, 1, 0, 0, 0, 1, 4, 1, 96, 0, 0, 3, 2, 1, 0, 10, 12, 1, 10, 1, 1, 0x7b, 2,
        0x7b, 0x20, 0, 11, 0x1a, 11,
    ];
    assert!(matches!(
        module::Module::parse(&bytes, MVP),
        Err(Error::Invalid)
    ));
    let m = module::Module::parse(&bytes, DEFAULT).unwrap();
    m.check_body(0, &mut [Frame::Block]).unwrap();
    let mut buffer = [0; 64];
    let relaxed = [0x20, 0, 0x20, 0, 0xfd, 0x80, 2, 0x1a, 11];
    assert_eq!(
        m.replace_expression(0, &relaxed, &mut [], &mut buffer),
        Err(Error::Profile)
    );
    let m = module::Module::parse(&bytes, ALL).unwrap();
    let n = m
        .replace_expression(0, &relaxed, &mut [], &mut buffer)
        .unwrap();
    let updated = module::Module::parse(&buffer[..n], ALL).unwrap();
    updated.check_body(0, &mut []).unwrap();
    assert_eq!(updated.body(0).unwrap().locals, [1, 1, 0x7b]);
    assert_eq!(updated.body(0).unwrap().expression, relaxed);
    let framed = module::Module::parse(&buffer[..n], DEFAULT).unwrap();
    assert_eq!(framed.check_body(0, &mut []), Err(Error::Profile));
}

// Parameters are consumed by local.get, the function result constrains the
// output. Every input and output position is also tested with other types.
fn vector_modules(mut check: impl FnMut(u32, Vec<u8>, bool)) {
    use simd::Value;
    fn ty(value: Value) -> u8 {
        match value {
            Value::Address | Value::I32 => 0x7f,
            Value::I64 => 0x7e,
            Value::F32 => 0x7d,
            Value::F64 => 0x7c,
            Value::V128 => 0x7b,
        }
    }
    fn example(
        inputs: &[u8],
        result: Option<u8>,
        instruction: &[u8],
        memory: Option<u8>,
    ) -> Vec<u8> {
        let mut b = b"\0asm\x01\0\0\0".to_vec();
        let count = inputs.len() as u8;
        let returns = u8::from(result.is_some());
        b.extend([1, 4 + count + returns, 1, 0x60, count]);
        b.extend(inputs);
        b.push(returns);
        b.extend(result);
        b.extend([3, 2, 1, 0]);
        if let Some(flags) = memory {
            b.extend([5, 3, 1, flags, 1]);
        }
        let length = 2 + 2 * count + instruction.len() as u8;
        b.extend([10, 2 + length, 1, length, 0]);
        for n in 0..count {
            b.extend([0x20, n]);
        }
        b.extend(instruction);
        b.push(11);
        b
    }
    let values = [0x7f, 0x7e, 0x7d, 0x7c, 0x7b, 0x70, 0x6f];
    for sub in 0..=0x113 {
        let raw = wire(sub);
        let Some(op) = simd::operator(sub) else {
            // Surround each reserved slot with unreachable to permit any signature.
            let body = [&[0][..], raw.as_slice(), &[0]].concat();
            check(sub, example(&[], None, &body, None), false);
            continue;
        };
        let mut inputs: Vec<_> = op.inputs.iter().copied().map(ty).collect();
        let result = op.result.map(ty);
        let memory = matches!(op.shape, Shape::Memory { .. }).then_some(0);
        #[cfg(feature = "encode")]
        {
            let item = read(ALL, &raw).unwrap();
            let mut out = [0; 32];
            let n = encode(&item, 0, &mut out).unwrap();
            assert_eq!(raw, &out[..n]);
            check(sub, example(&inputs, result, &out[..n], memory), true);
        }
        #[cfg(not(feature = "encode"))]
        check(sub, example(&inputs, result, &raw, memory), true);
        for n in 0..inputs.len() {
            let old = inputs[n];
            for v in values {
                if old != v {
                    inputs[n] = v;
                    check(sub, example(&inputs, result, &raw, memory), false);
                }
            }
            inputs[n] = old;
        }
        for changed in values.map(Some).into_iter().chain([None]) {
            if result != changed {
                check(sub, example(&inputs, changed, &raw, memory), false);
            }
        }
        if memory.is_some() {
            check(sub, example(&inputs, result, &raw, None), false);
            check(sub, example(&inputs, result, &raw, Some(4)), false);
            inputs[0] = 0x7e;
            check(sub, example(&inputs, result, &raw, Some(4)), true);
            inputs[0] = 0x7f;
        }
        let mut invalid = raw;
        match op.shape {
            Shape::Memory { .. } | Shape::Lane(_) => invalid[2] += 1,
            Shape::Shuffle => invalid[2] = 32,
            _ => continue,
        }
        check(sub, example(&inputs, result, &invalid, memory), false);
    }
    // Address memory 1 with a 33-bit offset in a mixed memory32/memory64 module.
    let mut mixed = vec![
        0, 97, 115, 109, 1, 0, 0, 0, 1, 7, 1, 96, 2, 126, 123, 1, 123, 3, 2, 1, 0, 5, 5, 2, 0, 1,
        4, 1, 10, 18, 1, 16, 0, 0x20, 0, 0x20, 1,
    ];
    let lane = [0xfd, 0x57, 0x43, 1, 0x80, 0x80, 0x80, 0x80, 0x10, 0];
    #[cfg(feature = "encode")]
    {
        let op = instruction(
            DEFAULT.with_options(MEMORY64 | MULTI_MEMORY),
            0xfd57,
            &[
                Operand::Imm(3),
                Operand::Index(1),
                Operand::Imm(1 << 32),
                Operand::Imm(0),
            ],
        )
        .unwrap();
        let mut encoded = [0; 10];
        assert_eq!(encode(&op, 0, &mut encoded), Ok(10));
        assert_eq!(encoded, lane);
    }
    mixed.extend(lane);
    mixed.push(11);
    check(0x57, mixed.clone(), true);
    mixed[13] = 0x7f; // change the address type and redirect the load to memory32
    let index = mixed.len() - 8;
    mixed[index] = 0;
    check(0x57, mixed, false);
}

#[test]
fn vector_module_types() {
    let mut counts = [0; 2];
    let full = DEFAULT.with_options(RELAXED_SIMD | MULTI_MEMORY | MEMORY64);
    vector_modules(|sub, bytes, valid| {
        let frame = module::Module::parse(&bytes, full).unwrap();
        let mut scratch = vec![0xcc; frame.validation_scratch(0).unwrap()];
        let result = frame.validate(&mut scratch);
        assert_eq!(result.is_ok(), valid, "{sub:#x}: {bytes:02x?} {result:?}");
        assert!(!matches!(
            result,
            Err(module::Diagnostic {
                error: Error::Scratch(_),
                ..
            })
        ));
        if valid {
            let default = module::Module::parse(&bytes, DEFAULT).unwrap();
            let result = default.validate(&mut scratch);
            let wide = frame
                .sections()
                .any(|s| s.id == 5 && s.payload != [1, 0, 1]);
            assert_eq!(
                result.is_ok(),
                sub < 0x100 && !wide,
                "{sub:#x}: {bytes:02x?} {result:?}"
            );
        }
        counts[usize::from(valid)] += 1;
    });
    assert_eq!(counts, [4474, 279]);
    eprintln!(
        "SIMD modules: {} accepted, {} rejected",
        counts[1], counts[0]
    );
}

#[test]
#[ignore = "independent validation requires relaxed SIMD, memory64 and multi-memory, tested on Node 24"]
fn independent_simd_validator() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let script = r#"
const lines=require("node:fs").readFileSync(0,"utf8").trim().split("\n");
for (const line of lines) {
    const [label, expected, hex] = line.split(" ");
    const bytes=Buffer.from(hex,"hex");
    if (WebAssembly.validate(bytes) !== (expected === "yes")) {
        console.error("validation mismatch",label);
        process.exitCode = 1;
    }
}
"#;
    let mut node = Command::new("node")
        .args(["-e", script])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = std::io::BufWriter::new(node.stdin.take().unwrap());
    vector_modules(|sub, bytes, valid| {
        write!(input, "{sub:#x} {} ", if valid { "yes" } else { "no" }).unwrap();
        for byte in bytes {
            write!(input, "{byte:02x}").unwrap();
        }
        writeln!(input).unwrap();
    });
    input.flush().unwrap();
    drop(input);
    assert!(node.wait().unwrap().success());
}
