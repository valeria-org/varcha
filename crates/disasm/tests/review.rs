//! Layout edge cases checked independently against the bytes in the finalized image.
#![cfg(all(feature = "layout", feature = "x86"))]

use varcha::*;

fn view(profile: Profile, bytes: &[u8], ip: u64) -> Instruction<'_> {
    step(profile, bytes, ip, State::default(), true).unwrap().0
}

fn fields(blocks: &[Block<'_>], map: &[Mapping], bytes: &[u8]) -> Vec<Fixup> {
    let mut fixups = Vec::new();
    visit_layout(blocks, map, bytes, |record| {
        if let Record::Fixup(f) = record {
            fixups.push(f);
        }
    })
    .unwrap();
    fixups
}

fn check_relative(f: Fixup, bytes: &[u8]) {
    assert_eq!(f.kind, FieldKind::Relative);
    let span = &bytes[f.offset..f.offset + f.len];
    let d = match f.len {
        1 => span[0] as i8 as i64,
        2 => i16::from_le_bytes(span.try_into().unwrap()) as i64,
        4 => i32::from_le_bytes(span.try_into().unwrap()) as i64,
        _ => panic!("unexpected relative field width"),
    };
    assert!(matches!(f.address_bits, 16 | 32 | 64));
    let mask = u64::MAX >> (64 - f.address_bits);
    assert_eq!(f.base & mask, f.base);
    assert_eq!(f.base.wrapping_add_signed(d) & mask, f.target, "{f:?}");
}

#[test]
fn relative_records_follow_architectural_wrap() {
    for (profile, base, bytes, target, bits) in [
        (Profile::new(Target::X86, 16), 0xfffd, &[0xeb, 4][..], 3, 16),
        (
            Profile::new(Target::X86, 32),
            0xffff_fffd,
            &[0xeb, 4],
            3,
            32,
        ),
        (
            Profile::new(Target::X86, 32),
            0xfffc,
            &[0x66, 0xeb, 4],
            3,
            16,
        ),
        (
            Profile::new(Target::X86, 16),
            0xfffc,
            &[0x66, 0xeb, 4],
            0x10003,
            32,
        ),
        (
            x86::DEFAULT,
            0x1_0000_0000,
            &[0x67, 0x48, 0x8d, 5, 0, 0, 0, 0],
            8,
            32,
        ),
    ] {
        let instruction = view(profile, bytes, base);
        let b = [Block {
            base,
            statements: &[Statement::Instruction(instruction)],
        }];
        let mut map = [Mapping::default()];
        let mut out = [0; 16];
        let n = assemble(&b, &mut map, &mut out).unwrap();
        let fixups = fields(&b, &map, &out[..n]);
        assert_eq!(fixups.len(), 1);
        assert_eq!(fixups[0].target, target);
        assert_eq!(fixups[0].address_bits, bits);
        check_relative(fixups[0], &out);
    }
}

#[test]
#[cfg(all(feature = "wip-cpython", feature = "asm"))]
fn minimum_prefix_forward_label_after_the_jump() {
    for prefixes in 1..=3 {
        for mut i in [
            cpython::assemble(110, cpython::Argument::Target(0)).unwrap(),
            view(cpython::DEFAULT, &[110, 0], 0),
        ] {
            i.modifiers = prefixes;
            let b = [Block {
                base: 0x100,
                statements: &[
                    Statement::Reference(i, 0, Label(0)),
                    Statement::Bind(Label(0)),
                ],
            }];
            let mut out = [0; 8];
            let mut map = [Mapping::default(); 2];
            let n = assemble(&b, &mut map, &mut out).unwrap();
            assert_eq!(n, 2 * (prefixes as usize + 1));
            let branch = view(cpython::DEFAULT, &out[..n], 0x100);
            assert_eq!(branch.operands[0], Operand::Target(map[1].ip));
        }
    }
}

#[test]
#[cfg(all(feature = "wip-cpython", feature = "asm"))]
fn cached_forward_label_after_the_jump() {
    let profile = cpython::PY312;
    for code in [93, 123] {
        for prefixes in 0..=3 {
            let mut i = cpython::assemble_for(profile, code, cpython::Argument::Target(0)).unwrap();
            i.modifiers = prefixes;
            let block = Block {
                base: 0x120,
                statements: &[
                    Statement::Reference(i, 0, Label(0)),
                    Statement::Bind(Label(0)),
                ],
            };
            let mut out = [0xff; 10];
            let mut map = [Mapping::default(); 2];
            let n = assemble(&[block], &mut map, &mut out).unwrap();
            assert_eq!(n, 2 * (prefixes as usize + 2));
            assert_eq!(out[n - 4..n], [code, 0, 0, 0]);
            assert_eq!(
                view(profile, &out[..n], 0x120).operands[0],
                Operand::Target(map[1].ip)
            );
        }
    }
}

#[test]
#[cfg(feature = "wip-arm32")]
fn adr_keeps_an_absolute_data_address_until_explicitly_labeled() {
    // Both ADRs originally name the following NOP at 0x1008. Moving the
    // block down by 16 bytes must not rebind the address automatically.
    for (profile, adr, nop) in [
        (
            arm::A32,
            &[0, 0x10, 0x8f, 0xe2][..],
            &[0, 0xf0, 0x20, 0xe3][..],
        ),
        (arm::THUMB, &[1, 0xa0], &[0, 0xbf]),
        (arm::THUMB, &[0x0f, 0xf2, 4, 0], &[0, 0xbf]),
    ] {
        check_data_address(profile, adr, nop);
    }
}

#[test]
#[cfg(feature = "wip-mips")]
fn addiupc_preserves_data_addresses_in_both_micro_encodings() {
    for rev in [0, mips::R6] {
        let p = mips::MIPS32.with_options(mips::MICROMIPS | rev);
        check_data_address(p, &[0, 0x78, 2, 0], &[0, 0x0c]);
    }
}

#[cfg(any(feature = "wip-arm32", feature = "wip-mips"))]
fn check_data_address(profile: Profile, addr: &[u8], nop: &[u8]) {
    let a = view(profile, addr, 0x1000);
    assert_eq!(a.operands[1], Operand::Target(0x1008));
    let next = view(profile, nop, 0x1008);
    for explicit in [false, true] {
        let first = if explicit {
            Statement::Reference(a, 1, Label(0))
        } else {
            Statement::Instruction(a)
        };
        let blocks = [Block {
            base: 0xff0,
            statements: &[
                first,
                Statement::Align {
                    alignment: 8,
                    fill: 0,
                },
                Statement::Bind(Label(0)),
                Statement::Instruction(next),
            ],
        }];
        let mut out = [0; 16];
        let mut map = [Mapping::default(); 4];
        let n = assemble(&blocks, &mut map, &mut out).unwrap();
        let target = if explicit { 0xff8 } else { 0x1008 };
        assert_eq!(
            view(profile, &out[..n], 0xff0).operands[1],
            Operand::Target(target)
        );
        assert_eq!(fields(&blocks, &map, &out[..n])[0].target, target);
    }
}

#[test]
fn all_conditions_across_rel32_boundaries() {
    let base = 0x1_0000_1000u64;
    let label = Label(99);
    for condition in 0..16 {
        for d in [
            i32::MIN as i64 - 1,
            i32::MIN as i64,
            i32::MAX as i64,
            i32::MAX as i64 + 1,
        ] {
            let target = (base + 6).wrapping_add_signed(d);
            let raw = [0x70 | condition, 0];
            let i = view(x86::DEFAULT, &raw, 0);
            let b = [Block {
                base,
                statements: &[Statement::Reference(i, 0, label)],
            }];
            let mut map = [Mapping::default()];
            let mut out = [0; 16];
            let opts = Options {
                branches: BranchPolicy::Indirect,
                symbols: &[Symbol {
                    label,
                    address: target,
                }],
            };
            let n = assemble_with(&b, &mut map, &mut out, opts).unwrap();
            let fixups = fields(&b, &map, &out[..n]);
            for &f in &fixups {
                if f.kind == FieldKind::Relative {
                    check_relative(f, &out);
                }
            }
            if i32::try_from(d).is_ok() {
                assert_eq!(n, 6);
                assert_eq!(&out[..2], &[0x0f, 0x80 | condition]);
                assert_eq!(fixups.len(), 1);
                assert_eq!(map[0].expansion, Expansion::None);
            } else {
                assert_eq!(n, 16);
                assert_eq!(&out[..2], &[0x70 | (condition ^ 1), 14]);
                assert_eq!(map[0].expansion, Expansion::ConditionalIndirect);
                assert_eq!(fixups.len(), 3);
                assert_eq!(fixups[0].target, base + 16);
                assert_eq!(fixups[1].target, base + 8);
                assert_eq!(&out[8..], &target.to_le_bytes());
            }
            let dest = fixups.last().unwrap();
            assert_eq!(dest.target, target);
            assert_eq!(dest.label, Some(label));
        }
    }
}

#[test]
fn counted_direct_records_refer_only_to_the_external_transfer() {
    for opcode in 0xe0..=0xe3 {
        let src = [0x67, opcode, 0];
        let label = Label(7);
        let address = 0xf000;
        let b = [Block {
            base: 0x1000,
            statements: &[
                Statement::Data(&[3, 4, 5]),
                Statement::Reference(view(x86::DEFAULT, &src, 0), 0, label),
                Statement::Align {
                    alignment: 16,
                    fill: 0x90,
                },
            ],
        }];
        let opts = Options {
            branches: BranchPolicy::Direct,
            symbols: &[Symbol { label, address }],
        };
        let mut map = [Mapping::default(); 3];
        let mut out = [0; 16];
        let n = assemble_with(&b, &mut map, &mut out, opts).unwrap();
        assert_eq!(n, 16);
        let fixups = fields(&b, &map, &out);
        assert_eq!(fixups.len(), 3);
        assert_eq!(fixups[0].target, map[1].ip + 5);
        assert_eq!(fixups[1].target, map[2].ip);
        assert_eq!(fixups[2].target, address);
        for (index, &f) in fixups.iter().enumerate() {
            assert_eq!(f.statement, 1);
            assert_eq!(f.label, (index == 2).then_some(label));
            check_relative(f, &out);
        }
    }
}

#[test]
fn branch_to_next_instruction_survives_source_ip_wrap() {
    for mode in [16, 32] {
        let p = Profile::new(Target::X86, mode);
        let mut decoder = Decoder::with_ip(p, &[0xeb, 0, 0xc3], (1u64 << mode) - 2).unwrap();
        let jump = decoder.try_decode().unwrap().unwrap().edit();
        let ret = decoder.try_decode().unwrap().unwrap().edit();
        assert_eq!(jump.operands[0], Operand::Target(0));
        assert_eq!(ret.ip, 0);
        let b = [Block {
            base: 0x2000,
            statements: &[Statement::Instruction(jump), Statement::Instruction(ret)],
        }];
        let mut map = [Mapping::default(); 2];
        let mut out = [0; 8];
        let n = assemble(&b, &mut map, &mut out).unwrap();
        assert_eq!(&out[..n], &[0xeb, 0, 0xc3]);
        let fixups = fields(&b, &map, &out[..n]);
        assert_eq!(fixups[0].target, map[1].ip);
    }
}

#[test]
fn edited_control_transfer_does_not_depend_on_cached_flow() {
    let mut branch = view(x86::DEFAULT, &[0xeb, 0], 0x1000);
    branch.code = view(x86::DEFAULT, &[0x74, 0], 0x1000).code;
    branch.mnemonic = ""; // The C ABI supplies the edited ID without a derived mnemonic.
    branch.flow = Flow::Next;
    let ret = view(x86::DEFAULT, &[0xc3], 0x1002);
    let b = [
        Block {
            base: 0x2000,
            statements: &[Statement::Instruction(branch)],
        },
        Block {
            base: 0x3000,
            statements: &[Statement::Instruction(ret)],
        },
    ];
    let mut map = [Mapping::default(); 2];
    let mut out = [0; 8];
    let n = assemble(&b, &mut map, &mut out).unwrap();
    let fixups = fields(&b, &map, &out[..n]);
    assert_eq!(fixups[0].target, 0x3000);
    assert_eq!(&out[..n], &[0x0f, 0x84, 0xfa, 0x0f, 0, 0, 0xc3]);
    check_relative(fixups[0], &out);
}
