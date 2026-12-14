#![cfg(all(feature = "layout", feature = "x86"))]

use varcha::*;

fn decode(p: Profile, bytes: &[u8], ip: u64) -> Instruction<'_> {
    step(p, bytes, ip, State::default(), true).unwrap().0
}

fn policy(branches: BranchPolicy) -> Options<'static> {
    Options {
        branches,
        symbols: &[],
    }
}

#[test]
fn legacy_loops_keep_address_size_labels_and_wrap() {
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode);
        for op in 0xe0..=0xe3 {
            for addr in [false, true] {
                let b = [0x67, op, 0];
                let i = decode(p, &b[usize::from(!addr)..], 123);
                let label = Label(33);
                let refs = [Statement::Reference(i, 0, label)];
                let base = if mode == 64 {
                    0x1234
                } else {
                    (1u64 << mode) - 3
                };
                let blocks = [
                    Block {
                        base,
                        statements: &refs,
                    },
                    Block {
                        base: 0x2000,
                        statements: &[Statement::Bind(label)],
                    },
                ];
                let mut map = [Mapping::default(); 2];
                let mut out = [0xcc; 32];
                assert_eq!(
                    assemble(&blocks, &mut map, &mut out).unwrap_err().reason,
                    Error::Range
                );
                let opt = policy(BranchPolicy::Direct);
                let expected = i.bytes.len() + if mode == 16 { 5 } else { 7 };
                let err =
                    assemble_with(&blocks, &mut map, &mut out[..expected - 1], opt).unwrap_err();
                assert_eq!(err.reason, Error::Capacity(expected));
                assert_eq!(out, [0xcc; 32]);
                assert_eq!(
                    assemble_with(&blocks, &mut map, &mut out, opt),
                    Ok(expected)
                );
                assert_eq!(map[0].expansion, Expansion::CountedDirect);
                assert_eq!(map[0].source, Some((123, i.bytes.len())));
                let mut fields = Vec::new();
                visit_layout(&blocks, &map, &out[..expected], |r| {
                    if let Record::Fixup(f) = r {
                        fields.push(f)
                    }
                })
                .unwrap();
                assert_eq!(fields.len(), 3);
                let here = p.next_ip(base, i.bytes.len() as u64 + 2);
                assert_eq!(fields[0].target, here);
                assert_eq!(fields[1].target, p.next_ip(base, expected as u64));
                assert_eq!(fields[2].target, 0x2000);
                assert_eq!(fields[2].len, if mode == 16 { 2 } else { 4 });
                assert_eq!(fields[2].address_bits, mode as u8);
                assert_eq!(fields[0].label, None);
                assert_eq!(fields[1].label, None);
                assert_eq!(fields[2].label, Some(label));
                let test = decode(p, &out, base);
                assert_eq!((test.code, test.modifiers), (i.code, i.modifiers));
            }
        }
    }
}

#[test]
fn shrinking_rechecks_range_after_alignment_and_keeps_source_span() {
    let p = x86::DEFAULT;
    for op in 0x80..=0x8f {
        let b = [0x0f, op, 0, 0, 0, 0];
        let i = decode(p, &b, 0x100);
        for (start, expected) in [(0x7e, 6), (0x7f, 2)] {
            let label = Label(4);
            let block = Block {
                base: start,
                statements: &[
                    Statement::Reference(i, 0, label),
                    Statement::Align {
                        alignment: 256,
                        fill: 0xcc,
                    },
                    Statement::Bind(label),
                ],
            };
            let mut out = [0xcc; 256];
            let mut map = [Mapping::default(); 3];
            let n =
                assemble_with(&[block], &mut map, &mut out, policy(BranchPolicy::Relax)).unwrap();
            assert_eq!(n, 256 - start as usize);
            assert_eq!(map[0].len, expected);
            assert_eq!(map[0].widened, expected == 6);
            assert_eq!(map[0].source, Some((0x100, 6)));
            let moved = decode(p, &out, start);
            assert_eq!(moved.operands(), [Operand::Target(256)]);
            assert_eq!(moved.mnemonic, i.mnemonic);
            assemble(&[block], &mut map, &mut out).unwrap();
            assert_eq!(map[0].len, 6);
        }
    }
}

#[test]
fn preserving_logical_targets_when_ip_relative_address_size_changes() {
    let p = x86::DEFAULT;
    let far = 0x8000_0000_0000_0000;
    for op in [0x88, 0x89, 0x8a, 0x8b, 0x8d] {
        for prefix in [false, true] {
            let b = [0x67, op, 5, 0, 0, 0, 0];
            let i = decode(p, &b[usize::from(!prefix)..], 0x1000);
            let label = Label(0);
            let index = usize::from(!matches!(op, 0x88 | 0x89));
            let block = Block {
                base: far,
                statements: &[Statement::Reference(i, index, label)],
            };
            for (target, bits) in [
                (far - 256, 64),
                (far + 42, 64),
                (u32::MAX as u64, 32),
                (0, 32),
                (1 << 32, 0),
            ] {
                let opts = Options {
                    branches: BranchPolicy::Relax,
                    symbols: &[Symbol {
                        label,
                        address: target,
                    }],
                };
                let mut map = [Mapping::default()];
                let mut out = [0xcc; 16];
                let n = assemble_with(&[block], &mut map, &mut out, opts);
                if bits == 0 {
                    assert_eq!(n.unwrap_err().reason, Error::Range);
                    assert_eq!(out, [0xcc; 16]);
                    continue;
                }
                let n = n.unwrap();
                assert_eq!(n, if bits == 32 { 7 } else { 6 });
                let mut fields = Vec::new();
                visit_layout(&[block], &map, &out[..n], |r| {
                    if let Record::Fixup(f) = r {
                        fields.push(f)
                    }
                })
                .unwrap();
                assert_eq!(fields.len(), 1);
                assert_eq!(fields[0].offset, n - 4);
                assert_eq!(fields[0].len, 4);
                assert_eq!(fields[0].address_bits, bits);
                assert_eq!(fields[0].target, target);
                assert_eq!(fields[0].label, Some(label));
            }
        }
    }
}
