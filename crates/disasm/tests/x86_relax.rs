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

#[test]
fn scalar_relative_layout_uses_end_of_immediate_and_preserves_lock() {
    let source = [
        0xf0, 0x48, 0x81, 0x05, 0xfc, 0xff, 0xff, 0xff, 0xef, 0xcd, 0xab, 0x89,
    ];
    let i = decode(x86::DEFAULT, &source, 0x1000);
    let far = 0x8000_0000_0000_0000u64;
    let block = Block {
        base: far,
        statements: &[Statement::Instruction(i)],
    };
    let mut map = [Mapping::default()];
    let mut output = [0xcc; 18];
    for fixed in [
        BranchPolicy::Exact,
        BranchPolicy::Widen,
        BranchPolicy::Direct,
        BranchPolicy::Indirect,
    ] {
        assert_eq!(
            assemble_with(&[block], &mut map, &mut output, policy(fixed))
                .unwrap_err()
                .reason,
            Error::Range
        );
        assert_eq!(output, [0xcc; 18]);
    }
    for relax in [
        BranchPolicy::Relax,
        BranchPolicy::RelaxDirect,
        BranchPolicy::RelaxIndirect,
    ] {
        let n = assemble_with(&[block], &mut map, &mut output, policy(relax)).unwrap();
        assert_eq!(n, source.len() + 1);
        assert_eq!(
            &output[..n],
            &[
                0xf0, 0x67, 0x48, 0x81, 5, 0xfb, 0x0f, 0, 0, 0xef, 0xcd, 0xab, 0x89
            ]
        );
        assert_eq!(map[0].source, Some((0x1000, source.len())));
        let mut fields = Vec::new();
        visit_layout(&[block], &map, &output[..n], |r| {
            if let Record::Fixup(f) = r {
                fields.push(f)
            }
        })
        .unwrap();
        assert_eq!(fields.len(), 1);
        let f = fields[0];
        assert_eq!((f.kind, f.offset, f.len), (FieldKind::Relative, 5, 4));
        assert_eq!((f.target, f.address_bits, f.label), (0x1008, 32, None));
        let moved = decode(x86::DEFAULT, &output[..n], far);
        assert_eq!(moved.modifiers, i.modifiers | x86::ADDR_OVERRIDE);
        assert_eq!(moved.code, i.code);
        let Operand::Mem(old) = i.operands[0] else {
            panic!("missing source memory")
        };
        assert_eq!((old.target, old.displacement), (Some(0x1008), -4));
        assert_eq!(
            moved.operands(),
            &[
                Operand::Mem(Memory {
                    displacement: 0xffb,
                    ..old
                }),
                i.operands[1]
            ]
        );
        let back = Block {
            base: 0x1000,
            statements: &[Statement::Instruction(moved)],
        };
        let mut restored = [0; 12];
        assert_eq!(
            assemble_with(&[back], &mut map, &mut restored, policy(relax)).unwrap(),
            source.len()
        );
        assert_eq!(restored, source);
    }
}

#[test]
fn scalar_relative_label_range_is_measured_after_the_whole_instruction() {
    let base = 1u64 << 40;
    let bytes = [0x67, 0x48, 0x6b, 0x05, 0, 0, 0, 0, 0xfe];
    let i = decode(x86::DEFAULT, &bytes, 0x1000);
    let label = Label(3);
    let end = base + 8;
    let block = Block {
        base,
        statements: &[Statement::Reference(i, 1, label)],
    };
    for (target, bits) in [
        (end - (1 << 31), 64),
        (end + (1 << 31) - 1, 64),
        (end - (1 << 31) - 1, 0),
        (end + (1 << 31), 0),
        (1 << 32, 0),
        (u32::MAX as u64, 32),
        (0, 32),
    ] {
        let mut map = [Mapping::default()];
        let mut out = [0xcc; 16];
        let opts = Options {
            branches: BranchPolicy::Relax,
            symbols: &[Symbol {
                label,
                address: target,
            }],
        };
        let result = assemble_with(&[block], &mut map, &mut out, opts);
        if bits == 0 {
            assert_eq!(result.unwrap_err().reason, Error::Range);
            assert_eq!(out, [0xcc; 16]);
            continue;
        }
        let n = result.unwrap();
        assert_eq!(n, 8 + usize::from(bits == 32));
        assert_eq!(out[n - 1], 0xfe);
        let displacement = u32::from_le_bytes(out[n - 5..n - 1].try_into().unwrap());
        assert_eq!(displacement, target.wrapping_sub(base + n as u64) as u32);
        let mut fields = Vec::new();
        visit_layout(&[block], &map, &out[..n], |r| {
            if let Record::Fixup(f) = r {
                fields.push(f)
            }
        })
        .unwrap();
        assert_eq!(fields.len(), 1);
        let f = fields[0];
        assert_eq!((f.label, f.offset, f.len), (Some(label), n - 5, 4));
        assert_eq!((f.address_bits, f.target), (bits, target));
    }
}

#[test]
fn vector_relative_addresses_keep_control_fields_and_trailing_bytes() {
    // LLVM MC 21.1.0, RIP-relative, with the offset of disp32.
    let samples: &[(&[u8], usize)] = &[
        (&[0x0f, 0x58, 0x05, 0xff, 0xff, 0xff, 0xff], 3), // ADDPS
        (&[0x0f, 0xfc, 0x1d, 0, 0, 0, 0], 3),             // PADDB mm3
        (&[0xc5, 0xf8, 0x90, 0x0d, 0, 0, 0, 0], 4),       // KMOVW
        (&[0x0f, 0x0f, 0x05, 0, 0, 0, 0, 0xbf], 3),       // PAVGUSB, trailing selector
        (
            &[0x8f, 0xe8, 0xf0, 0xa2, 0x05, 0x80, 0xff, 0xff, 0xff, 0x20],
            5,
        ), // VPCMOV
        (&[0xc5, 0xf4, 0xc6, 0x05, 0xfc, 0xff, 0xff, 0xff, 0x2a], 4), // VSHUFPS ymm
        (&[0x62, 0xe1, 0x5c, 0xd3, 0x58, 0x1d, 4, 0, 0, 0], 6), // VADDPS zmm19{k3}{z},zmm20,m32bcst
        (&[0x62, 0xe1, 0x5c, 0xd3, 0xc6, 0x1d, 4, 0, 0, 0, 0xac], 6), // VSHUFPS with the same decorators
    ];
    let base = 1u64 << 60;
    let ip = 0x1000;
    for &(bytes, offset) in samples {
        let i = decode(x86::DEFAULT, bytes, ip);
        let d = i32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        let target = (ip + bytes.len() as u64).wrapping_add_signed(i64::from(d));
        let block = Block {
            base,
            statements: &[Statement::Instruction(i)],
        };
        let mut map = [Mapping::default()];
        for branch in [
            BranchPolicy::Relax,
            BranchPolicy::RelaxDirect,
            BranchPolicy::RelaxIndirect,
        ] {
            let mut out = [0xcc; 16];
            let n = assemble_with(&[block], &mut map, &mut out, policy(branch)).unwrap();
            assert_eq!(n, bytes.len() + 1);
            assert_eq!(out[0], 0x67);
            assert_eq!(&out[1..offset + 1], &bytes[..offset]);
            assert_eq!(&out[offset + 5..n], &bytes[offset + 4..]);
            let rebased = target.wrapping_sub(base + n as u64) as u32;
            assert_eq!(&out[offset + 1..offset + 5], &rebased.to_le_bytes());
            assert_eq!(map[0].source, Some((ip, bytes.len())));
            let mut fields = Vec::new();
            visit_layout(&[block], &map, &out[..n], |r| {
                if let Record::Fixup(f) = r {
                    fields.push(f)
                }
            })
            .unwrap();
            assert_eq!(fields.len(), 1);
            let f = fields[0];
            assert_eq!(
                (f.kind, f.offset, f.len, f.target, f.address_bits),
                (FieldKind::Relative, offset + 1, 4, target, 32)
            );
            let moved = decode(x86::DEFAULT, &out[..n], base);
            assert_eq!(
                (moved.code, moved.modifiers),
                (i.code, i.modifiers | x86::ADDR_OVERRIDE)
            );
            let back = Block {
                base: ip,
                statements: &[Statement::Instruction(moved)],
            };
            let mut restored = [0; 16];
            let n = assemble_with(&[back], &mut map, &mut restored, policy(branch)).unwrap();
            assert_eq!(&restored[..n], bytes);
        }
    }
}

#[test]
fn apx_relocation_keeps_extended_registers_predicates_and_immediates() {
    // Intel XED 65b44ab. Inputs have zero displacement. A relocated
    // EIP-relative form is one byte longer and needs a delta of 0xfff.
    let samples: &[(&[u8], usize)] = &[
        (&[0x62, 0xe4, 0xfc, 0x14, 0x03, 0x0d, 0, 0, 0, 0], 6), // {nf} add r16,r17,[rip]
        (
            &[0x62, 0xf4, 0xf4, 0x0f, 0x81, 0x3d, 0, 0, 0, 0, 2, 0, 0, 0],
            6,
        ), // ccmpg {dfv=of,sf,zf}
        (&[0x62, 0xe4, 0x7c, 0x0c, 0x4f, 0x0d, 0, 0, 0, 0], 6), // cfcmovg [rip],r17d
        (&[0x62, 0xf1, 0x7d, 0x08, 0x91, 0x0d, 0, 0, 0, 0], 6), // promoted kmovb
        (&[0x66, 0xd5, 0xc4, 0xc1, 0x3d, 0, 0, 0, 0], 5),       // xadd [rip],r31w
        (&[0xd5, 0x4c, 0x6b, 0x3d, 0, 0, 0, 0, 0x80], 4),       // imul r31,[rip],-128
    ];
    let base = 1u64 << 50;
    let ip = 0x1000;
    for &(bytes, offset) in samples {
        let i = decode(x86::DEFAULT, bytes, ip);
        let source = Block {
            base,
            statements: &[Statement::Instruction(i)],
        };
        let mut map = [Mapping::default()];
        for branch in [
            BranchPolicy::Relax,
            BranchPolicy::RelaxDirect,
            BranchPolicy::RelaxIndirect,
        ] {
            let mut out = [0xcc; 15];
            let n = assemble_with(&[source], &mut map, &mut out, policy(branch)).unwrap();
            let mut expected = bytes.to_vec();
            expected[offset..offset + 4].copy_from_slice(&0xfffu32.to_le_bytes());
            expected.insert(usize::from(bytes[0] == 0x66), 0x67);
            assert_eq!(expected, &out[..n]);
            let moved = decode(x86::DEFAULT, &out[..n], base);
            assert_eq!(i.code, moved.code);
            assert_eq!(i.modifiers | x86::ADDR_OVERRIDE, moved.modifiers);
            assert_eq!(i.effects, moved.effects);
            let back = Block {
                base: ip,
                statements: &[Statement::Instruction(moved)],
            };
            let mut restored = [0; 15];
            let n = assemble_with(&[back], &mut map, &mut restored, policy(branch)).unwrap();
            assert_eq!(bytes, &restored[..n]);
        }
    }
}

#[test]
fn apx_implicit_address_size_never_changes() {
    // ENQCMD, ENQCMDS and MOVDIR64B. An implicit address comes from
    // R16 or R16D as determined by 67, independent of the ModRM target.
    for pp in 1..=3 {
        let raw = [0x62, 0xe4, 0xfc | pp, 0x08, 0xf8, 0x05, 0, 0, 0, 0];
        let narrow = [0x67, 0x62, 0xe4, 0x7c | pp, 0x08, 0xf8, 0x05, 0, 0, 0, 0];
        let mut wide = decode(x86::DEFAULT, &raw, 0x1000);
        let mut short = decode(x86::DEFAULT, &narrow, 0x1000);
        assert!(wide.available && short.available);
        assert_ne!(wide.operands[0], short.operands[0]);
        assert!(!x86::set_relative_ip_width(&mut wide, 32));
        assert!(!x86::set_relative_ip_width(&mut short, 64));
        let block = Block {
            base: 1u64 << 50,
            statements: &[Statement::Instruction(wide)],
        };
        let mut out = [0xcc; 15];
        let mut map = [Mapping::default()];
        let err =
            assemble_with(&[block], &mut map, &mut out, policy(BranchPolicy::Relax)).unwrap_err();
        assert_eq!(err.reason, Error::Range);
        assert_eq!(out, [0xcc; 15]);
    }
}

#[test]
fn no_address_size_selection_for_ineligible_or_unavailable_forms() {
    for source in [
        &[0x64, 3, 5, 0, 0, 0, 0][..],         // FS
        &[0x65, 0x0f, 0x58, 5, 0, 0, 0, 0],    // GS ADDPS
        &[0x0f, 0xae, 0x15, 0, 0, 0, 0],       // LDMXCSR
        &[0x0f, 0x58, 4, 0x25, 0, 0, 0, 0],    // absolute ADDPS
        &[3, 4, 0x25, 0, 0, 0, 0],             // absolute SIB
        &[3, 0x45, 0],                         // RBP
        &[3, 0xc1],                            // no memory
        &[0xf0, 3, 5, 0, 0, 0, 0],             // invalid LOCK destination
        &[0xff, 0x15, 0, 0, 0, 0],             // CALL
        &[0xff, 0x35, 0, 0, 0, 0],             // PUSH
        &[0x0f, 0xa3, 5, 0, 0, 0, 0],          // BT with register offset
        &[0x0f, 0x1f, 5, 0, 0, 0, 0],          // wide NOP
        &[0xf0, 0x0f, 0x0d, 0x0d, 0, 0, 0, 0], // invalid LOCK PREFETCHW
    ] {
        let mut i = decode(x86::DEFAULT, source, 0x1000);
        let before = i;
        assert!(!x86::set_relative_ip_width(&mut i, 32), "{source:x?}");
        assert_eq!(i, before);
    }
    let mut i = decode(x86::DEFAULT, &[0x83, 0x3d, 0, 0, 0, 0, 1], 0);
    assert!(!x86::set_relative_ip_width(&mut i, 16));
    assert!(!x86::set_relative_ip_width(&mut i, 64));
    i.available = false;
    assert!(!x86::set_relative_ip_width(&mut i, 32));
}

#[test]
fn moving_transaction_retargets_only_the_xbegin_fallback() {
    for mode in [16, 32, 64] {
        let p = Profile {
            mode,
            ..x86::DEFAULT
        };
        let raw = [0xc7, 0xf8, 3, 0, 0, 0];
        let start = decode(p, &raw, 0x40);
        let len = start.bytes.len();
        // Deliberately alias the abort status with the old fallback address.
        let old = 0x40 + len as u64 + 3;
        let status = [0xc6, 0xf8, old as u8];
        let abort = decode(p, &status, old - 3);
        assert_eq!(abort.flow, Flow::Conditional);
        assert_eq!(abort.operands(), [Operand::Imm(old)]);
        let blocks = [
            Block {
                base: 0x1000,
                statements: &[Statement::Instruction(start), Statement::Instruction(abort)],
            },
            Block {
                base: 0x1180,
                statements: &[Statement::Instruction(decode(p, &[0x90], old))],
            },
        ];
        for branch in [BranchPolicy::Exact, BranchPolicy::Relax] {
            let mut map = [Mapping::default(); 3];
            let mut out = [0xcc; 16];
            let n = assemble_with(&blocks, &mut map, &mut out, policy(branch)).unwrap();
            let moved = decode(p, &out, 0x1000);
            assert_eq!(moved.operands(), [Operand::Target(0x1180)]);
            assert_eq!(&out[moved.bytes.len()..n - 1], &status);
            assert_eq!(map[1].source, Some((old - 3, 3)));
        }
    }
}
