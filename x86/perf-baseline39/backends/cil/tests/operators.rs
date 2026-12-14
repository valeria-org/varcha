#![cfg(all(feature = "asm", feature = "info"))]
//! Public exact-selection contracts. The independent wire comparisons use
//! tests/operators.cs and tools/check_cil_operators.py.
use varcha_cil::{asm::Prefix, method::MethodBody, *};
use varcha_core::{Error, Operand, State};

fn args(op: Operator) -> Vec<Operand<'static>> {
    use Argument as A;
    use Operand::*;
    use TokenKind::*;
    vec![match op.argument {
        A::None => return vec![],
        A::Variable => Index(2),
        A::Signed => Signed(-120),
        A::FloatBits => Imm(0xf0123456),
        A::Token => Index(
            (match op.token.unwrap() {
                Type | Handle => 2,
                Field => 4,
                Method => 6,
                Signature => 0x11,
                String => 0x70,
                LocalSignature => unreachable!(),
            }) << 24
                | 3,
        ),
        A::Checks | A::Alignment => Imm(4),
        A::Target => Target(23),
        A::Switch => return vec![Target(23), Target(71)],
        A::Conversion => Imm(255),
        A::RuntimeIndex => Index(u32::MAX),
    }]
}

#[test]
fn catalog_and_exact_forms() {
    let mut total = 0;
    for (p, n) in [
        (DEFAULT, 0),
        (MONO_JUL_2002, 7),
        (MONO_MAR_2004, 12),
        (MONO_MAY_2004, 15),
        (MONO_JUN_2018, 31),
        (MONO_SEP_2018, 30),
        (MONO_612, 31),
        (MONO, 34),
        (MONO_RUNTIME, 35),
    ] {
        let ops = operators(p).unwrap().collect::<Vec<_>>();
        assert_eq!(ops.len(), 219 + n);
        assert!(ops.windows(2).all(|p| p[0].code < p[1].code));
        assert_eq!(ops.iter().filter(|o| !o.standalone).count(), 6);
        for op in ops {
            total += 1;
            assert_eq!(operator(p, op.code), Ok(op));
            assert_eq!(named(p, op.mnemonic), Ok(op));
            let args = args(op);
            let mut payload = [0xcc; 8];
            if op.prefix {
                assert_eq!(
                    asm::select(p, op.mnemonic, 33, &args, &mut []),
                    Err(Error::Profile)
                );
            }
            let p = p.with_options(RAW_PREFIXES);
            let i = asm::select(p, op.mnemonic, 33, &args, &mut payload).unwrap();
            assert!(i.bytes.is_empty());
            assert_eq!((i.ip, i.code), (33, op.code));
            assert_eq!(i.effects.reads, u8::from(op.width != 0));
            let mut buf = [0xcc; 20];
            let n = encode(&i, 33, &mut buf).unwrap();
            let src = decode(p, &buf[..n], 33, State::default(), true).unwrap().0;
            assert_eq!(
                (i.operands, i.flow, i.effects, i.advance),
                (src.operands, src.flow, src.effects, src.advance)
            );
            if let Some(kind) = op.token {
                let site = token_sites(&src).unwrap().next().unwrap();
                assert_eq!(site.offset, n - 4);
                assert_eq!(site.token.kind, kind);
                assert_eq!(asm::with_tokens(&src, &[0], &mut []), Err(Error::Invalid));
            }
            assert_eq!(
                asm::select(p, op.mnemonic, 0, &[Operand::Reg(0)], &mut []),
                Err(Error::Operand)
            );
        }
    }
    assert_eq!(total, 2166);
}

#[test]
fn no_implicit_compaction_or_target() {
    use Operand::*;
    for (text, op, wire) in [
        ("ldc.i4", Signed(1), &[0x20, 1, 0, 0, 0][..]),
        ("ldarg", Index(1), &[0xfe, 9, 1, 0]),
        ("ldloc.s", Index(0), &[0x11, 0]),
        ("br", Target(17), &[0x38, 0xf9, 0xff, 0xff, 0xff]),
    ] {
        let mut bytes = [0; 5];
        let i = asm::select(DEFAULT, text, 19, &[op], &mut []).unwrap();
        assert_eq!(encode(&i, 19, &mut bytes), Ok(wire.len()));
        assert_eq!(&bytes[..wire.len()], wire);
    }
    assert_eq!(
        asm::select(DEFAULT, "br.s", 0, &[], &mut []),
        Err(Error::Operand)
    );
    assert_eq!(
        asm::select(DEFAULT, "br.s", 0, &[Signed(1)], &mut []),
        Err(Error::Operand)
    );
    assert_eq!(
        asm::select(DEFAULT, "ldarg.s", 0, &[Index(256)], &mut []),
        Err(Error::Range)
    );
    assert_eq!(
        asm::select(DEFAULT, "ldc.i4.1", 0, &[Signed(1)], &mut []),
        Err(Error::Operand)
    );
    assert_eq!(
        asm::select(DEFAULT, "call", 0, &[Index(0x04000001)], &mut []),
        Err(Error::Invalid)
    );
    assert_eq!(
        asm::select(MONO, "mono_func2", 0, &[Imm(1)], &mut []),
        Err(Error::Unsupported)
    );
    assert_eq!(
        asm::select(MONO_MAY_2004, "mono_func2", 0, &[Imm(256)], &mut []),
        Err(Error::Range)
    );
    let mut b = [91; 256];
    let mut args = [Target(0); 64];
    args[63] = Target(1 << 32);
    assert_eq!(
        asm::select(DEFAULT, "switch", 0, &args, &mut b),
        Err(Error::Range)
    );
    args[63] = Target(300);
    assert_eq!(
        asm::select(DEFAULT, "switch", 0, &args, &mut b[..255]),
        Err(Error::Capacity(256))
    );
    assert_eq!(b, [91; 256]);
    let table = asm::select(DEFAULT, "switch", u64::MAX - 4, &args, &mut b).unwrap();
    assert_eq!(table.advance, 261);
    assert!(
        switch_targets(&table)
            .unwrap()
            .eq([0; 63].into_iter().chain([300]))
    );
}

#[test]
fn token_occurrences_and_site_edits() {
    let wire = [0xfe, 0x14, 0xfe, 0x16, 7, 0, 0, 2, 0x6f, 2, 0, 0, 6];
    let i = decode(DEFAULT, &wire, 71, State::default(), true)
        .unwrap()
        .0;
    assert_eq!(i.effects.reads, 3);
    assert_eq!(
        effects_with(&i, None, None, |_| Ok(None)).unwrap(),
        i.effects
    );
    assert!(token_sites(&i).unwrap().map(|t| t.offset).eq([4, 9]));
    let values = [0x1b000003, 0x0a000005];
    let mut storage = [0xcc; 8];
    assert_eq!(
        asm::with_tokens(&i, &values, &mut storage[..7]),
        Err(Error::Capacity(8))
    );
    assert_eq!(
        asm::with_tokens(&i, &values[..1], &mut storage),
        Err(Error::Operand)
    );
    assert_eq!(
        asm::with_tokens(&i, &[values[0], 0], &mut storage),
        Err(Error::Invalid)
    );
    assert_eq!(storage, [0xcc; 8]);
    let edited = asm::with_tokens(&i, &values, &mut storage).unwrap();
    assert_eq!(
        (edited.ip, edited.bytes, edited.advance),
        (71, &wire[..], 13)
    );
    assert!(tokens(&edited).unwrap().map(|t| t.value).eq(values));
    assert!(
        asm::prefixes(&edited)
            .unwrap()
            .eq([Prefix::Tail, Prefix::Constrained(values[0])])
    );
    let clear = asm::with_prefixes(&edited, &[], &mut []).unwrap();
    assert_eq!((clear.effects.reads, clear.opcode_offset), (1, 0));
    assert!(token_sites(&clear).unwrap().map(|t| t.offset).eq([1]));
    let op = asm::simple(DEFAULT, asm::Simple::LdindI4).unwrap();
    let mut dst = [0; 2];
    let add = asm::prefixed(op, &[Prefix::Volatile], &mut dst).unwrap();
    assert_eq!(add.effects.reads, 1);
    assert_eq!(
        asm::with_prefixes(&add, &[], &mut [])
            .unwrap()
            .effects
            .reads,
        0
    );
}

#[test]
fn rewrite_local_catches_prefix_and_body_without_relayout() {
    // Fat header, 13 code bytes, three nonzero padding bytes, small and fat EH.
    let mut source = vec![
        0x1b, 0x30, 8, 0, 13, 0, 0, 0, 1, 0, 0, 0x11, 0xfe, 0x16, 1, 0, 0, 2, 0x6f, 1, 0, 0, 6,
        0x26, 0x2a, 0xac, 0xad, 0xae, 0x81, 16, 0, 0, 0, 0, 0, 0, 11, 11, 0, 1, 1, 0, 0, 1, 0x41,
        28, 0, 0,
    ];
    for field in [0u32, 0, 11, 11, 1, 0x01000002] {
        source.extend(field.to_le_bytes());
    }
    source.push(91);
    let m = MethodBody::parse(&source).unwrap();
    assert_eq!(m.bytes().len(), 72);
    let mut sites = vec![];
    m.visit_token_sites(DEFAULT, |site| {
        sites.push(site);
        Ok(())
    })
    .unwrap();
    let offsets = [8, 40, 68, 14, 19];
    assert!(sites.iter().map(|s| s.offset).eq(offsets));
    let values = [
        0x11000002u32,
        0x02000003,
        0x1b000004,
        0x01000005,
        0x0a000006,
    ];
    let mut out = [91; 73];
    let mut scratch = [0; 2];
    assert_eq!(
        m.replace_tokens(DEFAULT, &values, &mut scratch[..1], &mut out),
        Err(Error::Scratch(2))
    );
    assert_eq!(
        m.replace_tokens(DEFAULT, &values, &mut scratch, &mut out[..71]),
        Err(Error::Capacity(72))
    );
    assert_eq!(
        m.replace_tokens(DEFAULT, &values[..4], &mut scratch, &mut out),
        Err(Error::Operand)
    );
    for n in 0..5 {
        let mut wrong = values;
        wrong[n] = 0x04000007;
        assert_eq!(
            m.replace_tokens(DEFAULT, &wrong, &mut scratch, &mut out),
            Err(Error::Invalid)
        );
    }
    assert_eq!(out, [91; 73]);
    assert_eq!(
        m.replace_tokens(DEFAULT, &values, &mut scratch, &mut out),
        Ok(72)
    );
    for (pos, value) in offsets.into_iter().zip(values) {
        source[pos..pos + 4].copy_from_slice(&value.to_le_bytes());
    }
    assert_eq!(out[..], source);
}
