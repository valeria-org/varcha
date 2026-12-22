#![cfg(all(feature = "asm", feature = "evm"))]
use varcha::evm::{FORKS, Fork};
use varcha::*;
const ENTRY: Label = Label(1);

#[test]
fn forward_boundary_uses_least_fixed_point() {
    // At base 253, PUSH1 points to 255. Starting with PUSH2 would stabilize at 256.
    // The initial address is deliberately unrelated to the resolved label.
    for fork in FORKS {
        for (base, bytes) in [
            (253, &[0x60, 0xff, 0x5b][..]),
            (254, &[0x61, 1, 1, 0x5b]),
            (65532, &[0x61, 0xff, 0xff, 0x5b]),
            (65533, &[0x62, 1, 0, 1, 0x5b]),
        ] {
            let mut addr = evm::push_address(fork, u64::MAX);
            addr.ip = u64::MAX;
            let statements = [
                Statement::Reference(addr, 0, ENTRY),
                Statement::Bind(ENTRY),
                Statement::Instruction(evm::simple(fork, 0x5b).unwrap()),
            ];
            let blocks = [Block {
                base,
                statements: &statements,
            }];
            let mut map = [Mapping::default(); 3];
            let mut out = [0xaa; 5];
            let n = bytes.len();
            assert_eq!(
                assemble(&blocks, &mut map, &mut out[..n - 1])
                    .unwrap_err()
                    .reason,
                Error::Capacity(n)
            );
            assert_eq!(out, [0xaa; 5]);
            assert_eq!(assemble(&blocks, &mut map, &mut out), Ok(n));
            assert_eq!(&out[..n], bytes);
            assert_eq!(map[1].ip, base + n as u64 - 1);
            assert_eq!(layout_record_count(&blocks, &map), Ok(3));
            let mut fields = Vec::new();
            visit_layout(&blocks, &map, &out[..n], |r| {
                if let Record::Fixup(f) = r {
                    fields.push(f)
                }
            })
            .unwrap();
            assert_eq!(
                fields,
                [Fixup {
                    statement: 0,
                    kind: FieldKind::BigEndian,
                    offset: 1,
                    len: n - 2,
                    base: 0,
                    address_bits: 0,
                    target: map[1].ip,
                    label: Some(ENTRY)
                }]
            );
        }
    }
}

#[test]
fn external_targets_select_width_without_truncating_fixed_fields() {
    for fork in FORKS {
        for n in 0..=8 {
            let target = if n == 0 { 0 } else { 1u64 << (8 * (n - 1)) };
            let width = n.max(usize::from(fork < Fork::Shanghai));
            let options = Options {
                symbols: &[Symbol {
                    label: ENTRY,
                    address: target,
                }],
                ..Default::default()
            };
            let blocks = [Block {
                base: 12,
                statements: &[Statement::Reference(evm::push_address(fork, 0), 0, ENTRY)],
            }];
            let mut out = [0xaa; 9];
            let mut map = [Mapping::default()];
            assert_eq!(
                assemble_with(&blocks, &mut map, &mut out, options),
                Ok(width + 1)
            );
            assert_eq!(out[0], 0x5f + width as u8);
            assert_eq!(&out[1..width + 1], &target.to_be_bytes()[8 - width..]);
            let mut seen = false;
            visit_layout(&blocks, &map, &out[..width + 1], |r| {
                if let Record::Fixup(f) = r {
                    assert_eq!((f.len, f.target, f.offset), (width, target, 1));
                    seen = true;
                }
            })
            .unwrap();
            assert!(seen);
            if n > 1 {
                let fixed = evm::push_target(fork, (n - 1) as u8, 0).unwrap();
                let blocks = [Block {
                    base: 12,
                    statements: &[Statement::Reference(fixed, 0, ENTRY)],
                }];
                out.fill(0xaa);
                assert_eq!(
                    assemble_with(&blocks, &mut map, &mut out, options)
                        .unwrap_err()
                        .reason,
                    Error::Range
                );
                assert_eq!(out, [0xaa; 9]);
            }
        }
    }
}

#[test]
fn minimal_payloads_and_stack_helpers() {
    for fork in FORKS {
        for byte in 0..=32 {
            let mut raw = [0; 32];
            if byte > 0 {
                raw[32 - byte] = 0x80;
            }
            let i = evm::push_minimal(fork, &raw).unwrap();
            assert_eq!(evm::push_value(&i).unwrap(), raw);
            assert_eq!(
                evm::push_width(i.code),
                Some(byte.max(usize::from(fork < Fork::Shanghai)))
            );
        }
        for d in 1..=16 {
            for (i, min, delta) in [
                (evm::dup(fork, d).unwrap(), d, 1),
                (evm::swap(fork, d).unwrap(), d + 1, 0),
            ] {
                let desc = evm::opcode(i.code as u8, fork).unwrap();
                assert_eq!((desc.depth, desc.pop, desc.push), (min, 0, delta));
            }
        }
        assert!(evm::push_minimal(fork, &[0; 33]).is_err());
        assert!(evm::dup(fork, 0).is_err());
        assert!(evm::swap(fork, 17).is_err());
    }
    let mut stale = evm::push_address(Fork::Frontier, 7);
    stale.operands[0] = Operand::Target(0x10000);
    let refreshed = evm::checked(&stale).unwrap();
    assert_eq!(
        (refreshed.code, refreshed.advance, refreshed.mnemonic),
        (0x62, 4, "PUSH3")
    );
    let mut decoded = step(evm::DEFAULT, &[0x60, 1], 0, State::default(), true)
        .unwrap()
        .0;
    decoded.modifiers = evm::AUTO_WIDTH;
    decoded.operands[0] = Operand::Target(2);
    assert_eq!(evm::encode(&decoded, 0, &mut []), Err(Error::Operand));
}
