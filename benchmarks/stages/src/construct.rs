//! Typed scalar selection, bounded layout and byte stream relocation.
use crate::timing::Suite;
use std::hint::black_box;
use varcha::{self as v, x86 as x};

const INPUT: &[u8] = &[
    0x48, 0x89, 0xc8, // mov rax,rcx
    0x48, 0x8b, 0x42, 0x08, // mov rax,[rdx+8]
    0x48, 0x83, 0xc0, 0x04, // add rax,4
    0x48, 0x39, 0xd0, // cmp rax,rdx
    0x75, 0xf0, // jne start
    0x48, 0x85, 0xc0, // test rax,rax
    0x74, 0x7f, // je external 0x1094
    0xc3, // ret
];
const WIDTHS: &[u8] = &[3, 4, 4, 3, 2, 3, 2, 1];
const IP: u64 = 0x1000;
const DEST: u64 = 0x2000;

#[derive(Clone, Copy)]
enum Stage {
    Select,
    Emit,
    Layout,
    Relocate,
}

pub fn measure(rounds: usize, target: usize) {
    use Stage::*;
    let p = x::DEFAULT;
    let input = v::CodeBlock {
        profile: p,
        bytes: INPUT,
        ip: IP,
        base: DEST,
    };
    let records = crate::stream::check(p, INPUT, WIDTHS);
    let at_source: Vec<_> = v::Decoder::with_ip(p, INPUT, IP)
        .unwrap()
        .map(|r| r.unwrap().edit())
        .collect();
    let requests: Vec<_> = at_source
        .iter()
        .map(|i| (x::Mnemonic::named(i.mnemonic).unwrap(), i.operands()))
        .collect();
    for (&(name, args), expected) in requests.iter().zip(&at_source) {
        let i = x::select(p, name, args, x::Modifiers::NONE).unwrap();
        let mut buffer = [0; 15];
        let n = x::encode(&i, expected.ip, &mut buffer).unwrap();
        let again = x::decode_fields(p, &buffer[..n], expected.ip, true)
            .unwrap()
            .0;
        assert_eq!(again.mnemonic, expected.mnemonic);
        assert_eq!(again.operands(), expected.operands());
    }
    let mut out = [0u8; 128];
    let mut map = [v::Mapping::default(); 8];
    let mut slots = [v::Statement::Data(&[]); 8];
    let mut prepared = slots;
    let block = input.decode_in(&mut prepared).unwrap();
    let n = v::assemble(&[block], &mut map, &mut out).unwrap();
    assert_eq!(n, INPUT.len() + 4);
    assert_eq!(out[..19], INPUT[..19]);
    assert_eq!(&out[19..21], &[0x0f, 0x84]);
    let delta = i32::from_le_bytes(out[21..25].try_into().unwrap());
    assert_eq!(
        (DEST + 25).wrapping_add_signed(i64::from(delta)),
        IP + 21 + 127
    );
    assert_eq!(out[25], 0xc3);
    let expected = out;
    let moved = v::relocate(input, &mut slots, &mut map, &mut out).unwrap();
    assert_eq!(moved.instructions, records.len());
    assert_eq!(moved.bytes, n);
    assert_eq!(out, expected);
    let suite = Suite {
        stream: "branches",
        profile: "x86-64",
        bytes: INPUT,
        units: records.len(),
        available: records.len(),
        rounds,
        target,
    };
    suite.measure(
        &[
            (Select, "typed"),
            (Emit, "typed_encode"),
            (Layout, "layout"),
            (Relocate, "relocate"),
        ],
        |stage| match stage {
            Select | Emit => {
                let mut sum = 0;
                for (&(name, args), original) in black_box(&requests).iter().zip(&at_source) {
                    let i = x::select(p, name, args, x::Modifiers::NONE).unwrap();
                    if matches!(stage, Emit) {
                        let n = x::encode(&i, original.ip, &mut out).unwrap();
                        black_box(&out[..n]);
                        sum += n as u64;
                    } else {
                        black_box(&i);
                        sum += u64::from(i.code);
                    }
                }
                sum
            }
            Layout => {
                let n = v::assemble(black_box(&[block]), &mut map, &mut out).unwrap();
                black_box((&out[..n], &map));
                n as u64
            }
            Relocate => {
                let moved = v::relocate(black_box(input), &mut slots, &mut map, &mut out).unwrap();
                black_box((&out[..moved.bytes], &map));
                moved.bytes as u64
            }
        },
    )
}
