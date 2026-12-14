#![cfg(all(
    feature = "layout",
    feature = "x86",
    feature = "cil",
    feature = "evm",
    feature = "asm"
))]
use varcha::*;
const FAR: u64 = 0x1122_3344_5566_7788;
const IMPORT: Label = Label(73);
const IMPORTS: [Symbol; 1] = [Symbol {
    label: IMPORT,
    address: FAR,
}];
fn indirect() -> Options<'static> {
    Options {
        branches: BranchPolicy::Indirect,
        symbols: &IMPORTS,
    }
}
fn branch(b: &[u8]) -> Instruction<'_> {
    step(x86::DEFAULT, b, 0, State::default(), true).unwrap().0
}
#[test]
fn knc_branches_keep_mask_and_remap_the_second_operand() {
    let p = x86::KNIGHTS_CORNER;
    for (delta, expected) in [(0, 1), (1, 0)] {
        let b = [0xc4, 0xe0, 0x50, 0x74 + delta, 0];
        let i = x86::decode_fields(p, &b, 0, true).unwrap().0;
        let blocks = [Block {
            base: 4096,
            statements: &[Statement::Reference(i, 1, IMPORT)],
        }];
        let mut map = [Mapping::default()];
        let mut out = [0xcc; 32];
        let medium = Options {
            branches: BranchPolicy::Widen,
            symbols: &[Symbol {
                label: IMPORT,
                address: 0x123456,
            }],
        };
        let n = assemble_with(&blocks, &mut map, &mut out, medium).unwrap();
        assert_eq!(&out[..3], &[0xc5, 0xd0, 0x84 + delta]);
        let j = x86::decode_fields(p, &out[..n], 4096, true).unwrap().0;
        assert_eq!(j.operands(), [i.operands[0], Operand::Target(0x123456)]);
        let n = assemble_with(&blocks, &mut map, &mut out, indirect()).unwrap();
        assert_eq!(n, 19);
        assert_eq!(&out[..5], &[0xc4, 0xe0, 0x50, 0x74 + expected, 14]);
        assert_eq!(&out[5..11], &[0xff, 0x25, 0, 0, 0, 0]);
        assert_eq!(out[11..19], FAR.to_le_bytes());
        assert_eq!(map[0].expansion, Expansion::ConditionalIndirect);
        let mut records = 0;
        visit_layout(&blocks, &map, &out[..n], |_| records += 1).unwrap();
        assert_eq!(records, 6);
    }
}
#[test]
fn xbegin_relocation_preserves_the_fallback_address_width() {
    let mut out = [0xcc; 16];
    let mut map = [Mapping::default()];
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode).with_extensions(x86::RTM);
        for target in [0x10005, 0x20000] {
            let i = x86::xbegin(p, target, 16).unwrap();
            let blocks = [Block {
                base: 0xfffe,
                statements: &[Statement::Reference(i, 0, IMPORT)],
            }];
            let options = Options {
                branches: BranchPolicy::Widen,
                symbols: &[Symbol {
                    label: IMPORT,
                    address: target,
                }],
            };
            let n = assemble_with(&blocks, &mut map, &mut out, options).unwrap();
            let j = step(p, &out[..n], 0xfffe, State::default(), true)
                .unwrap()
                .0;
            assert_eq!(j.operands(), [Operand::Target(target)]);
            let mut seen = 0;
            visit_layout(&blocks, &map, &out[..n], |r| {
                if let Record::Fixup(f) = r {
                    seen += 1;
                    assert_eq!(f.target, target);
                    assert_eq!(f.address_bits, if mode == 64 { 64 } else { 32 });
                    assert_eq!(f.len, if target == 0x10005 { 2 } else { 4 });
                    assert_eq!(f.base, 0xfffe + n as u64);
                }
            })
            .unwrap();
            assert_eq!(seen, 1);
        }
    }
    let i = x86::xbegin(x86::DEFAULT, FAR, 16).unwrap();
    let blocks = [Block {
        base: 0x1000,
        statements: &[Statement::Reference(i, 0, IMPORT)],
    }];
    out.fill(0xcc);
    assert_eq!(
        assemble_with(&blocks, &mut map, &mut out, indirect())
            .unwrap_err()
            .reason,
        Error::Range
    );
    assert_eq!(out, [0xcc; 16]);
}

#[test]
fn amd_widening_keeps_the_truncated_ip_and_bound_prefix() {
    let p = x86::DEFAULT.with_options(x86::ALL_FEATURES | x86::AMD_BRANCHES);
    let mut map = [Mapping::default()];
    let mut out = [0xaa; 32];
    for raw in [&[0x66, 0xf2, 0x74, 0][..], &[0x66, 0xe8, 0, 0]] {
        let i = step(p, raw, 0, State::default(), true).unwrap().0;
        let blocks = [Block {
            base: 0x1_fffe,
            statements: &[Statement::Reference(i, 0, IMPORT)],
        }];
        let error = assemble_with(&blocks, &mut map, &mut out, indirect()).unwrap_err();
        assert_eq!(error.reason, Error::Range);
        assert_eq!(out, [0xaa; 32]);
        let options = Options {
            branches: BranchPolicy::Indirect,
            symbols: &[Symbol {
                label: IMPORT,
                address: 0x4000,
            }],
        };
        let n = assemble_with(&blocks, &mut map, &mut out, options).unwrap();
        let (result, _) = step(p, &out[..n], 0x1_fffe, State::default(), true).unwrap();
        assert_eq!(result.operands(), [Operand::Target(0x4000)]);
        assert_eq!(x86::has_bnd_prefix(&result), raw[1] == 0xf2);
        let mut fixups = 0;
        visit_layout(&blocks, &map, &out[..n], |r| {
            if let Record::Fixup(f) = r {
                assert_eq!(f.address_bits, 16);
                assert_eq!(f.len, 2);
                assert_eq!(f.target, 0x4000);
                fixups += 1;
            }
        })
        .unwrap();
        assert_eq!(fixups, 1);
        out.fill(0xaa);
    }
}

#[test]
fn matches_llvm_mc_code_and_label_fixups() {
    // Assembled separately with LLVM MC 21.1.0, x86_64-pc-windows-msvc.
    let samples: &[(&[u8], &[u8], Expansion, usize)] = &[
        (
            &[0x74, 0],
            &[0x75, 14, 0xff, 0x25, 0, 0, 0, 0],
            Expansion::ConditionalIndirect,
            2,
        ),
        (
            &[0xe8, 0, 0, 0, 0],
            &[0xff, 0x15, 2, 0, 0, 0, 0xeb, 8],
            Expansion::CallIndirect,
            2,
        ),
        (
            &[0xe2, 0],
            &[0xe2, 2, 0xeb, 14, 0xff, 0x25, 0, 0, 0, 0],
            Expansion::CountedIndirect,
            3,
        ),
        (
            &[0xeb, 0],
            &[0xff, 0x25, 0, 0, 0, 0],
            Expansion::JumpIndirect,
            1,
        ),
    ];
    for &(source, expected, expansion, count) in samples {
        let b = [Block {
            base: 0x1000,
            statements: &[Statement::Reference(branch(source), 0, IMPORT)],
        }];
        let mut map = [Mapping::default()];
        let mut bytes = [0xaa; 32];
        for policy in [
            BranchPolicy::Exact,
            BranchPolicy::Widen,
            BranchPolicy::Direct,
        ] {
            let error = assemble_with(
                &b,
                &mut map,
                &mut bytes,
                Options {
                    branches: policy,
                    ..indirect()
                },
            )
            .unwrap_err();
            assert_eq!(error.reason, Error::Range);
        }
        let need = expected.len() + 8;
        assert_eq!(
            assemble_with(&b, &mut map, &mut bytes[..need - 1], indirect())
                .unwrap_err()
                .reason,
            Error::Capacity(need)
        );
        assert_eq!(bytes, [0xaa; 32]);
        assert_eq!(
            assemble_with(&b, &mut map, &mut bytes, indirect()),
            Ok(need)
        );
        assert_eq!(map[0].expansion, expansion);
        assert_eq!(&bytes[..expected.len()], expected);
        assert_eq!(&bytes[expected.len()..need], &FAR.to_le_bytes());
        let mut parts = Vec::new();
        let mut fields = Vec::new();
        visit_layout(&b, &map, &bytes[..need], |r| match r {
            Record::Part(p) => parts.push(p),
            Record::Fixup(f) => fields.push(f),
        })
        .unwrap();
        assert_eq!(parts.len(), count + 1);
        assert_eq!(
            layout_record_count(&b, &map),
            Ok(parts.len() + fields.len())
        );
        assert_eq!(parts.last().unwrap().kind, PartKind::Literal);
        let mut pos = 0;
        for p in &parts {
            assert_eq!(p.offset, pos);
            assert_eq!(p.ip, 0x1000 + pos as u64);
            pos += p.len
        }
        assert_eq!(pos, need);
        assert_eq!(fields.len(), count + 1);
        for f in &fields[..count] {
            assert_eq!(f.label, None);
            assert_eq!(f.kind, FieldKind::Relative)
        }
        assert_eq!(
            fields[count],
            Fixup {
                statement: 0,
                kind: FieldKind::Absolute,
                offset: need - 8,
                len: 8,
                base: 0,
                address_bits: 0,
                target: FAR,
                label: Some(IMPORT)
            }
        );
    }
}
#[test]
fn direct_loop_sequence_preserves_address_override() {
    for op in 0xe0..=0xe3 {
        for prefix in [&[][..], &[0x67], &[0xf2], &[0xf3], &[0x67, 0xf3]] {
            let raw = [prefix, &[op, 0x7f]].concat();
            let j = branch(&raw);
            let Operand::Target(dest) = j.operands[0] else {
                panic!()
            };
            let b = [Block {
                base: 0x4000,
                statements: &[Statement::Instruction(j)],
            }];
            let mut out = [0; 32];
            let mut map = [Mapping::default()];
            assert_eq!(
                assemble(&b, &mut map, &mut out).unwrap_err().reason,
                Error::Range
            );
            let n = assemble_with(
                &b,
                &mut map,
                &mut out,
                Options {
                    branches: BranchPolicy::Direct,
                    symbols: &[],
                },
            )
            .unwrap();
            assert_eq!(map[0].expansion, Expansion::CountedDirect);
            assert_eq!(n, 9 + prefix.len());
            let mut d = Decoder::with_ip(x86::DEFAULT, &out[..n], 0x4000).unwrap();
            let [test, skip, transfer] = core::array::from_fn(|_| d.next().unwrap().unwrap());
            assert_eq!(test.code, j.code);
            assert_eq!(test.modifiers, j.modifiers);
            assert_eq!(test.operands[0], Operand::Target(transfer.ip));
            assert_eq!(skip.operands[0], Operand::Target(0x4000 + n as u64));
            assert_eq!(transfer.operands[0], Operand::Target(dest))
        }
    }
}
#[test]
fn internal_target_moves_across_four_gib() {
    let p = x86::DEFAULT;
    let src = branch(&[0x75, 0]);
    let dst = step(p, &[0xc3], 2, State::default(), true).unwrap().0;
    let blocks = [
        Block {
            base: 0,
            statements: &[Statement::Instruction(src)],
        },
        Block {
            base: FAR,
            statements: &[Statement::Instruction(dst)],
        },
    ];
    let mut map = [Mapping::default(); 2];
    let mut out = [0; 17];
    let n = assemble_with(&blocks, &mut map, &mut out, indirect()).unwrap();
    assert_eq!(n, 17);
    assert_eq!(out[0], 0x74);
    assert_eq!(out[16], 0xc3);
    assert_eq!(out[8..16], FAR.to_le_bytes());
    assert_eq!(map[1].offset, 16);
}
#[test]
fn exact_and_external_boundaries() {
    let jump = x86::jump(x86::DEFAULT, 0).unwrap();
    let mut out = [0; 200];
    let mut map = [Mapping::default(); 3];
    for pad in [127, 128] {
        let data = [0x90; 128];
        let b = [Block {
            base: 128,
            statements: &[
                Statement::Reference(jump, 0, IMPORT),
                Statement::Data(&data[..pad]),
                Statement::Bind(IMPORT),
            ],
        }];
        let exact = assemble_with(
            &b,
            &mut map,
            &mut out,
            Options {
                branches: BranchPolicy::Exact,
                symbols: &[],
            },
        );
        if pad == 127 {
            assert_eq!(exact, Ok(129));
            assert_eq!(&out[..2], &[0xeb, 127])
        } else {
            assert_eq!(exact.unwrap_err().reason, Error::Range);
            assert_eq!(assemble(&b, &mut map, &mut out), Ok(133))
        }
        assert_eq!(
            assemble_with(&b, &mut map, &mut out, indirect())
                .unwrap_err()
                .reason,
            Error::Overlap
        );
    }
    let b = [Block {
        base: 0x1000,
        statements: &[Statement::Reference(jump, 0, IMPORT)],
    }];
    assert_eq!(
        assemble_with(
            &b,
            &mut map,
            &mut out,
            Options {
                symbols: &[IMPORTS[0]; 2],
                ..indirect()
            }
        )
        .unwrap_err()
        .reason,
        Error::Overlap
    );
}
#[test]
fn no_data_expansion() {
    let raw = [0x48, 0x8d, 5, 0, 0, 0, 0];
    let b = [Block {
        base: FAR,
        statements: &[Statement::Instruction(branch(&raw))],
    }];
    assert_eq!(
        assemble_with(&b, &mut [Mapping::default()], &mut [0; 32], indirect())
            .unwrap_err()
            .reason,
        Error::Range
    );
}
#[test]
fn table_fixups_and_embedded_data() {
    let raw = [0x45, 2, 0, 0, 0, 0, 0, 0, 0, 0x64, 0, 0, 0];
    let i = step(cil::DEFAULT, &raw, 0, State::default(), true)
        .unwrap()
        .0;
    let b = [Block {
        base: 0x1000,
        statements: &[
            Statement::Instruction(i),
            Statement::Align {
                alignment: 8,
                fill: 0,
            },
            Statement::Data(&[123]),
        ],
    }];
    let mut map = [Mapping::default(); 3];
    let mut buf = [0; 17];
    assemble(&b, &mut map, &mut buf).unwrap();
    let mut records = Vec::new();
    visit_layout(&b, &map, &buf, |r| records.push(r)).unwrap();
    assert_eq!(records.len(), 5);
    assert_eq!(layout_record_count(&b, &map), Ok(records.len()));
    assert_eq!(
        records[1],
        Record::Fixup(Fixup {
            statement: 0,
            kind: FieldKind::Relative,
            offset: 5,
            len: 4,
            base: 0x100d,
            address_bits: 64,
            target: 13,
            label: None
        })
    );
    assert_eq!(
        records[2],
        Record::Fixup(Fixup {
            statement: 0,
            kind: FieldKind::Relative,
            offset: 9,
            len: 4,
            base: 0x100d,
            address_bits: 64,
            target: 113,
            label: None
        })
    );
    assert!(matches!(
        records[3],
        Record::Part(Part {
            kind: PartKind::Padding,
            len: 3,
            ..
        })
    ));
    assert!(matches!(
        records[4],
        Record::Part(Part {
            kind: PartKind::Data,
            len: 1,
            ..
        })
    ));
    let push = evm::push_target(evm::Fork::Osaka, 2, 0).unwrap();
    let b = [Block {
        base: 0,
        statements: &[Statement::Reference(push, 0, IMPORT)],
    }];
    let n = assemble_with(
        &b,
        &mut map,
        &mut buf,
        Options {
            symbols: &[Symbol {
                label: IMPORT,
                address: 0x1234,
            }],
            ..Options::default()
        },
    )
    .unwrap();
    records.clear();
    visit_layout(&b, &map[..1], &buf[..n], |r| records.push(r)).unwrap();
    assert_eq!(
        records[1],
        Record::Fixup(Fixup {
            statement: 0,
            kind: FieldKind::BigEndian,
            offset: 1,
            len: 2,
            base: 0,
            address_bits: 0,
            target: 0x1234,
            label: Some(IMPORT)
        })
    );
}
