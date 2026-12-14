use varcha_core::{
    Error, Flow, Instruction,
    Operand::{Imm, Index},
    Profile, Result, State,
};
use varcha_wasm::{
    DEFAULT, MEMORY64, MULTI_MEMORY, MVP, TAIL_CALL, THREADS,
    atomic::{self, Kind, Value},
    *,
};

const ENABLED: Profile = DEFAULT.with_options(THREADS);
const WIDE: Profile = DEFAULT.with_options(THREADS | MEMORY64 | MULTI_MEMORY);
fn read(p: Profile, bytes: &[u8]) -> Result<Instruction<'_>> {
    decode(p, bytes, 4096, State::default(), true).map(|p| p.0)
}

#[test]
fn assigned_slots_alignment_effects_and_prefixes() {
    let mut count = 0;
    for sub in 0u32..=255 {
        let wire = [0xfe, sub as u8 | 0x80, (sub >> 7) as u8];
        if !matches!(sub,0..=3 | 0x10..=0x4e) {
            assert_eq!(atomic::operator(sub), None);
            assert_eq!(atomic::code(sub), None);
            assert_eq!(read(ENABLED, &wire), Err(Error::Unsupported));
            continue;
        }
        let op = atomic::operator(sub).unwrap();
        let code = atomic::code(sub).unwrap();
        assert_eq!(code, 0xfe00 + sub);
        assert_eq!(atomic::subopcode(code), Some(sub));
        assert_eq!(name(code), Some(op.name));
        let mut bytes = vec![0xfe, sub as u8, op.align.unwrap_or_default()];
        if op.align.is_some() {
            bytes.push(8);
        }
        let i = read(ENABLED, &bytes).unwrap();
        assert_eq!(i.mnemonic, op.name);
        assert!(i.available);
        assert_eq!(i.flow, Flow::Next);
        assert_eq!((i.ip, i.advance), (4096, bytes.len() as u64));
        assert_eq!(i.bytes, bytes);
        let mut padded = wire.to_vec();
        padded.extend_from_slice(&bytes[2..]);
        let extended = read(ENABLED, &padded).unwrap();
        assert_eq!(extended.code, i.code);
        assert_eq!(extended.bytes, padded);
        for prefix in 0..padded.len() {
            assert_eq!(read(ENABLED, &padded[..prefix]), Err(Error::Truncated));
            assert_eq!(
                decode(ENABLED, &padded[..prefix], 0, State::default(), false),
                Err(Error::NeedMore(1))
            );
        }
        for p in [MVP, DEFAULT, DEFAULT.with_options(TAIL_CALL)] {
            let disabled = read(p, &bytes).unwrap();
            assert!(!disabled.available);
            #[cfg(feature = "encode")]
            assert_eq!(encode(&disabled, 0, &mut []), Err(Error::Profile));
        }
        if let Some(align) = op.align {
            assert_eq!(i.operands(), [Imm(align.into()), Index(0), Imm(8)]);
            for a in 0..=63 {
                if a != align {
                    assert_eq!(read(ENABLED, &[0xfe, sub as u8, a, 0]), Err(Error::Invalid));
                }
            }
        } else {
            assert_eq!(sub, 3);
            assert!(i.operands().is_empty());
        }
        #[cfg(feature = "info")]
        {
            assert_eq!(i.effects.pop, Some(op.inputs.len() as u16));
            assert_eq!(i.effects.push, Some(u16::from(op.result.is_some())));
            assert_eq!(i.effects.reads, if sub == 3 { 0 } else { 7 });
            assert_eq!(i.effects.writes, 0);
        }
        #[cfg(feature = "format")]
        {
            let mut s = String::new();
            format(&i, varcha_core::Syntax::Default, &mut s).unwrap();
            let expected = if let Some(align) = op.align {
                format!("{} offset=8 align={}", op.name, 1 << align)
            } else {
                "atomic.fence".into()
            };
            assert_eq!(s, expected);
        }
        #[cfg(feature = "encode")]
        {
            let mut short = [0xa5; 3];
            assert_eq!(
                encode(&extended, 0, &mut short[..bytes.len() - 1]),
                Err(Error::Capacity(bytes.len()))
            );
            assert_eq!(short, [0xa5; 3]);
            let mut buf = [0; 4];
            let n = encode(&extended, 0, &mut buf).unwrap();
            assert_eq!(&buf[..n], bytes);
            let mut edited = i;
            edited.operands[0] = Imm(u64::MAX);
            assert!(encode(&edited, 0, &mut buf).is_err());
        }
        #[cfg(feature = "asm")]
        {
            let typed = if sub == 3 {
                atomic::fence(ENABLED)
            } else {
                use atomic::Width::*;
                let width = match sub {
                    0 | 1 => I32,
                    2 => I64,
                    _ => [I32, I64, I32x8, I32x16, I64x8, I64x16, I64x32][(sub as usize - 16) % 7],
                };
                atomic::memory(ENABLED, op.kind, width, 0, 8)
            }
            .unwrap();
            assert_eq!(
                (typed.code, typed.operands, typed.effects),
                (i.code, i.operands, i.effects)
            );
            let arg = op.immediate(ENABLED, i.operands()).unwrap();
            assert_eq!(atomic::assemble(DEFAULT, sub, arg), Err(Error::Profile));
            assert_eq!(atomic::assemble(ENABLED, sub, arg).unwrap(), typed);
        }
        count += 1;
    }
    assert_eq!(count, 67);
    assert_eq!(atomic::operator(u32::MAX), None);
    assert_eq!(atomic::subopcode(0xfd0100), None);
    assert_eq!(atomic::subopcode(0x1fe00), None);
    assert_eq!(
        atomic::operator(2).unwrap().inputs,
        [Value::Address, Value::I64, Value::I64]
    );
    assert_eq!(atomic::operator(0x4e).unwrap().kind, Kind::Cmpxchg);
    assert_eq!(atomic::operator(0x4e).unwrap().result, Some(Value::I64));
}

#[test]
fn reserved_byte_exact_offsets_and_explicit_memory() {
    for invalid in [
        &[0xfe, 3, 1][..],
        &[0xfe, 3, 0x80, 0],
        &[0xfe, 0x10, 0x82, 1, 0],
        &[0xfe, 0x80, 0x80, 0x80, 0x80, 0x10],
        &[
            0xfe, 0x10, 2, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2,
        ],
    ] {
        assert_eq!(read(WIDE, invalid), Err(Error::Invalid));
    }
    assert_eq!(read(ENABLED, &[0xfe, 0x10, 66, 0, 0]), Err(Error::Invalid));
    let bytes = [
        0xfe, 0x10, 66, 0xff, 0xff, 0xff, 0xff, 15, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 1,
    ];
    let i = read(WIDE, &bytes).unwrap();
    assert_eq!(i.operands(), [Imm(2), Index(u32::MAX), Imm(u64::MAX)]);
    assert_eq!(
        read(DEFAULT.with_options(THREADS | MULTI_MEMORY), &bytes),
        Err(Error::Invalid)
    );
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 18];
        assert_eq!(encode(&i, 0, &mut out), Ok(bytes.len()));
        assert_eq!(out, bytes);
    }
    let redundant = [
        0xfe, 0x90, 0, 0xc2, 0, 0x80, 0, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0,
    ];
    let i = read(WIDE, &redundant).unwrap();
    assert_eq!(i.operands(), [Imm(2), Index(0), Imm(0)]);
    assert_eq!(i.bytes, redundant);
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 4];
        assert_eq!(encode(&i, 0, &mut out), Ok(4));
        assert_eq!(out, [0xfe, 0x10, 2, 0]);
    }
    assert_eq!(instruction(ENABLED, 0xfe03, &[Imm(0)]), Err(Error::Operand));
    assert_eq!(
        instruction(ENABLED, 0xfe10, &[Imm(1), Index(0), Imm(0)]),
        Err(Error::Range)
    );
    assert_eq!(
        instruction(ENABLED, 0xfe10, &[Imm(2), Index(1), Imm(0)]),
        Err(Error::Profile)
    );
    assert_eq!(
        instruction(ENABLED, 0xfe10, &[Imm(2), Index(0), Imm(u64::MAX)]),
        Err(Error::Range)
    );
    assert_eq!(
        read(MVP.with_options(THREADS), &[0xfe, 3, 0]),
        Err(Error::Profile)
    );
}

#[test]
fn tail_call_structure() {
    for (bytes, expected) in [
        (&[0x12, 0x82, 0][..], &[Index(2)][..]),
        (&[0x13, 0x82, 0, 1], &[Index(2), Index(1)]),
    ] {
        let p = DEFAULT.with_options(TAIL_CALL);
        let i = read(p, bytes).unwrap();
        assert_eq!(i.flow, Flow::Return);
        assert!(i.available);
        assert_eq!(i.operands(), expected);
        assert_eq!((i.effects.pop, i.effects.push), (None, None));
        for n in 0..bytes.len() {
            assert_eq!(read(p, &bytes[..n]), Err(Error::Truncated));
        }
        for disabled in [MVP, DEFAULT, ENABLED] {
            assert!(!read(disabled, bytes).unwrap().available);
        }
        #[cfg(feature = "asm")]
        {
            let target = if bytes[0] == 0x12 {
                TailCall::Direct(2)
            } else {
                TailCall::Indirect { ty: 2, table: 1 }
            };
            assert_eq!(tail_call(DEFAULT, target), Err(Error::Profile));
            let typed = tail_call(p, target).unwrap();
            assert_eq!(typed.operands(), expected);
            let mut out = [0; 4];
            let n = encode(&typed, 0, &mut out).unwrap();
            assert_eq!(n, expected.len() + 1);
            assert_eq!(read(p, &out[..n]).unwrap().operands(), expected);
        }
    }
    for op in [0x14, 0x15] {
        assert!(
            !read(DEFAULT.with_options(TAIL_CALL), &[op, 0])
                .unwrap()
                .available
        );
    }
}

#[cfg(feature = "asm")]
#[test]
fn typed_selection_rejects_bad_widths_and_addresses() {
    use atomic::{Immediate, Width};
    assert_eq!(
        atomic::memory(WIDE, Kind::Wait64, Width::I32, 0, 0),
        Err(Error::Operand)
    );
    assert_eq!(
        atomic::memory(WIDE, Kind::Fence, Width::I32, 0, 0),
        Err(Error::Operand)
    );
    assert_eq!(
        atomic::assemble(WIDE, 0x10, Immediate::Fence),
        Err(Error::Operand)
    );
    assert_eq!(
        atomic::assemble(
            WIDE,
            3,
            Immediate::Memory {
                memory: 0,
                offset: 0
            }
        ),
        Err(Error::Operand)
    );
    assert_eq!(
        atomic::memory(ENABLED, Kind::Load, Width::I64, 1, 0),
        Err(Error::Profile)
    );
    assert_eq!(
        atomic::memory(ENABLED, Kind::Load, Width::I64, 0, 1 << 32),
        Err(Error::Range)
    );
}

#[cfg(feature = "relocate")]
#[test]
fn remap_exact_index_spaces_and_rollback() {
    use module::{Space, remap};
    let mut i = read(WIDE, &[0xfe, 0x4e, 0x42, 2, 5]).unwrap();
    remap(&mut i, |space, index| {
        assert_eq!(space, Space::Memory);
        Ok(index + 1)
    })
    .unwrap();
    assert_eq!(i.operands(), [Imm(2), Index(3), Imm(5)]);
    let mut out = [0; 5];
    assert_eq!(encode(&i, 0, &mut out), Ok(5));
    assert_eq!(out, [0xfe, 0x4e, 0x42, 3, 5]);
    let mut fence = read(WIDE, &[0xfe, 3, 0]).unwrap();
    remap(&mut fence, |_, _| panic!("fence carries no memory index")).unwrap();
    let mut implicit = read(ENABLED, &[0xfe, 0x10, 2, 0]).unwrap();
    let original = implicit;
    assert_eq!(remap(&mut implicit, |_, _| Ok(1)), Err(Error::Profile));
    assert_eq!(implicit, original);
    let p = DEFAULT.with_options(TAIL_CALL);
    let mut tail = read(p, &[0x13, 1, 2]).unwrap();
    let before = tail;
    assert_eq!(
        remap(&mut tail, |space, n| if space == Space::Type {
            Ok(n + 3)
        } else {
            Err(Error::Unbound)
        }),
        Err(Error::Unbound)
    );
    assert_eq!(tail, before);
    remap(&mut tail, |space, n| match space {
        Space::Table => Ok(n + 10),
        Space::Type => Ok(n + 20),
        _ => panic!(),
    })
    .unwrap();
    assert_eq!(tail.operands(), [Index(21), Index(12)]);
    let mut direct = read(p, &[0x12, 4]).unwrap();
    remap(&mut direct, |space, n| {
        assert_eq!(space, Space::Function);
        Ok(n + 1)
    })
    .unwrap();
    assert_eq!(direct.operands(), [Index(5)]);
}
