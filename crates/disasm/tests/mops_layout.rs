#![cfg(all(feature = "layout", feature = "arm", feature = "asm"))]
use varcha::*;
const P: Profile = arm::A64
    .with_options(arm::MTE2)
    .with_extensions(arm::ext::MOPS_GO);
#[cfg(feature = "relocate")]
#[test]
fn all_sequences_relocate_as_indivisible_groups() {
    assert!(profile_extensions(Target::Arm).contains(&("mops-go", arm::ext::MOPS_GO)));
    let mut counts = 0;
    for f in arm::mops::forms().filter(|x| x.stage() == arm::mops::Stage::Prologue) {
        let r = arm::mops::info(&f.example()).unwrap().registers;
        let seq = f.sequence(P, 0, r).unwrap();
        let slots = seq.map(Statement::Instruction);
        let mut map = [Mapping::default(); 3];
        let mut raw = [0; 12];
        let block = Block {
            base: 0x1000,
            statements: &slots,
        };
        assert_eq!(assemble(&[block], &mut map, &mut raw), Ok(12));
        assert_eq!(
            map.map(|m| (m.group_len, m.group_index)),
            [(3, 0), (3, 1), (3, 2)]
        );
        let mut out = [0; 12];
        let mut moved = [Statement::Data(&[]); 3];
        let b = CodeBlock {
            profile: P,
            ip: 0x1000,
            base: 0x3000,
            bytes: &raw,
        };
        assert_eq!(
            relocate(b, &mut moved, &mut map, &mut out).unwrap().bytes,
            12
        );
        assert_eq!(out, raw);
        assert_eq!(
            map.map(|m| (m.group_len, m.group_index)),
            [(3, 0), (3, 1), (3, 2)]
        );
        let mut n = 0;
        visit_layout(
            &[Block {
                base: 0x3000,
                statements: &moved,
            }],
            &map,
            &out,
            |_| n += 1,
        )
        .unwrap();
        assert_eq!(n, 3);
        for seq in [
            &slots[1..3],
            &slots[..2],
            &slots[2..3],
            &moved[1..3],
            &moved[..2],
            &moved[2..3],
        ] {
            let mut sentinel = [0x88; 12];
            assert_eq!(
                assemble(
                    &[Block {
                        base: 0x1000,
                        statements: seq
                    }],
                    &mut map,
                    &mut sentinel
                )
                .unwrap_err()
                .reason,
                Error::Context
            );
            assert_eq!(sentinel, [0x88; 12]);
        }
        counts += 1;
    }
    assert_eq!(counts, 44);
}

#[test]
fn groups_reject_split_blocks_mismatched_registers_and_external_gaps() {
    use varcha::arm::mops::{Form, Registers};
    let op = Form::named("cpyfp").unwrap();
    let regs = Registers {
        destination: 0,
        count: 2,
        source: Some(1),
    };
    let original = op.sequence(P, 0x1000, regs).unwrap();
    let [a, b, c] = original.map(Statement::Instruction);
    let mut map = [Mapping::default(); 4];
    let mut out = [0xcc; 16];
    let split = [
        Block {
            base: 0x2000,
            statements: &[a, b],
        },
        Block {
            base: 0x2008,
            statements: &[c],
        },
    ];
    assert_eq!(
        assemble(&split, &mut map, &mut out).unwrap_err().reason,
        Error::Context
    );
    assert_eq!(out, [0xcc; 16]);
    let alt = op
        .sequence(P, 0x1000, Registers { count: 3, ..regs })
        .unwrap();
    let mut gap = original[1];
    gap.ip += 4;
    for statements in [
        [a, Statement::Instruction(alt[1]), c],
        [a, Statement::Instruction(gap), c],
        [a, c, b],
        [a, Statement::Data(&[0; 4]), c],
    ] {
        let block = Block {
            base: 0x2000,
            statements: &statements,
        };
        assert_eq!(
            assemble(&[block], &mut map, &mut out).unwrap_err().reason,
            Error::Context
        );
        assert_eq!(out, [0xcc; 16]);
    }
    let nop = [0x1f, 0x20, 3, 0xd5];
    let block = Block {
        base: 0x2000,
        statements: &[Statement::Data(&nop), a, b, c],
    };
    assert_eq!(
        assemble(&[block], &mut map, &mut out[..15])
            .unwrap_err()
            .reason,
        Error::Capacity(16)
    );
    assert_eq!(out, [0xcc; 16]);
    assert_eq!(assemble(&[block], &mut map, &mut out), Ok(16));
    assert_eq!(&out[..4], &nop);
    assert_eq!(
        &out[4..],
        &[0x40, 4, 1, 0x19, 0x40, 4, 0x41, 0x19, 0x40, 4, 0x81, 0x19]
    );
}

// The original-address pass protects decoded source intervals, but the
// final output can also be reached by synthetic or external branches.
fn context(statement: usize) -> Failure {
    Failure {
        statement,
        reason: Error::Context,
    }
}

#[test]
fn no_direct_entry_to_a_main_or_epilogue_across_blocks() {
    use Statement::{Instruction as Ins, Reference};
    use varcha::arm::mops::{Stage, forms};
    const DEST: Label = Label(8);
    let mut groups = 0;
    for form in forms().filter(|f| f.stage() == Stage::Prologue) {
        let regs = arm::mops::info(&form.example()).unwrap().registers;
        let seq = form.sequence(P, 0x4000, regs).unwrap().map(Ins);
        let group = Block {
            base: 0x1000,
            statements: &seq,
        };
        for offset in [0, 4, 8, 12] {
            let target = group.base + offset;
            let mut branch = arm::branch(P, 0x2000, target, false).unwrap();
            branch.flow = Flow::Next; // Stale metadata must not mask a direct branch.
            let call = arm::branch(P, 0x2000, 0x1000, true).unwrap();
            let options = Options {
                symbols: &[Symbol {
                    label: DEST,
                    address: target,
                }],
                ..Options::default()
            };
            for transfer in [Ins(branch), Reference(call, 0, DEST)] {
                let blocks = [
                    group,
                    Block {
                        base: 0x2000,
                        statements: &[transfer],
                    },
                ];
                let mut out = [0xaa; 16];
                let mut map = [Mapping::default(); 4];
                let emit =
                    |map: &mut [Mapping], out: &mut [u8]| assemble_with(&blocks, map, out, options);
                if matches!(offset, 4 | 8) {
                    assert_eq!(emit(&mut map, &mut []), Err(context(3)), "{form:?}");
                    assert_eq!(emit(&mut map, &mut out), Err(context(3)), "{form:?}");
                    assert_eq!(out, [0xaa; 16]);
                } else {
                    assert_eq!(emit(&mut map, &mut out), Ok(16));
                    let (i, _) = step(P, &out[12..], 0x2000, State::default(), true).unwrap();
                    assert_eq!(i.operands(), &[Operand::Target(target)]);
                }
            }
        }
        groups += 1;
    }
    assert_eq!(groups, 44);
}

#[cfg(feature = "relocate")]
#[test]
fn relocate_checks_both_old_and_final_group_addresses() {
    // B followed by CPYFP, CPYFM, CPYFE. At IP zero, imm26 is target / 4.
    let mut bytes = [
        0, 0, 0, 0x14, 0x40, 4, 1, 0x19, 0x40, 4, 0x41, 0x19, 0x40, 4, 0x81, 0x19,
    ];
    for target in [4u32, 8, 12, 0x1004, 0x1008, 0x100c] {
        bytes[..4].copy_from_slice(&(0x1400_0000 | (target >> 2)).to_le_bytes());
        let block = CodeBlock {
            profile: P,
            ip: 0,
            base: 0x1000,
            bytes: &bytes,
        };
        let mut map = [Mapping::default(); 4];
        let mut out = [0xaa; 16];
        let result = relocate(block, &mut [Statement::Data(&[]); 4], &mut map, &mut out);
        if matches!(target, 4 | 0x1004) {
            assert_eq!(result.unwrap().bytes, 16);
            assert_eq!(&out[..4], &[1, 0, 0, 0x14]);
            assert_eq!(out[4..], bytes[4..]);
        } else {
            assert_eq!(result.unwrap_err(), context(0), "target={target:x}");
            assert_eq!(out, [0xaa; 16]);
            #[cfg(feature = "alloc")]
            assert_eq!(relocate_owned(&[block]).unwrap_err(), context(0));
        }
    }
}

#[test]
fn branch_expansion_moves_the_protected_interval() {
    use Statement::Instruction as Ins;
    // B.EQ to a label beyond +/-1 MiB grows from 4 to 8 bytes. The target
    // of the second branch must be checked against the *final* placement.
    let b_eq = step(P, &[0, 0, 0, 0x54], 0x8000, State::default(), true)
        .unwrap()
        .0;
    let f = arm::mops::Form::named("setgop").unwrap();
    let regs = arm::mops::info(&f.example()).unwrap().registers;
    let [a, b, c] = f.sequence(P, 0x9000, regs).unwrap().map(Ins);
    let options = Options {
        branches: BranchPolicy::Direct,
        symbols: &[Symbol {
            label: Label(0),
            address: 0x20_0000,
        }],
    };
    for target in [8, 12, 16, 20] {
        let jump = arm::branch(P, 0, target, false).unwrap();
        let blocks = [Block {
            base: 0,
            statements: &[Statement::Reference(b_eq, 0, Label(0)), a, b, c, Ins(jump)],
        }];
        let mut out = [0xaa; 24];
        let mut map = [Mapping::default(); 5];
        let result = assemble_with(&blocks, &mut map, &mut out, options);
        assert_eq!(map[0].expansion, Expansion::ConditionalDirect);
        assert_eq!(map[1].ip, 8);
        if matches!(target, 12 | 16) {
            assert_eq!(result, Err(context(4)));
            assert_eq!(out, [0xaa; 24]);
        } else {
            assert_eq!(result, Ok(24));
        }
    }
}

#[test]
fn expanded_bit_branch_to_a_bound_label_cannot_enter_the_group() {
    // A separate zero-length block can bind a label at any output IP,
    // including the address of a stage inside the triplet.
    let tbz = step(P, &[0, 0, 0, 0x36], 0x4000, State::default(), true)
        .unwrap()
        .0;
    let f = arm::mops::Form::named("setgp").unwrap();
    let regs = arm::mops::info(&f.example()).unwrap().registers;
    let group = f
        .sequence(P, 0x4004, regs)
        .unwrap()
        .map(Statement::Instruction);
    let options = Options {
        branches: BranchPolicy::Direct,
        ..Options::default()
    };
    for target in [0x1000, 0x1004, 0x1008] {
        let blocks = [
            Block {
                base: 0x20_0000,
                statements: &[Statement::Reference(tbz, 2, Label(5))],
            },
            Block {
                base: target,
                statements: &[Statement::Bind(Label(5))],
            },
            Block {
                base: 0x1000,
                statements: &group,
            },
        ];
        let mut out = [0xaa; 20];
        let mut map = [Mapping::default(); 5];
        let result = assemble_with(&blocks, &mut map, &mut out, options);
        assert_eq!(map[0].expansion, Expansion::ConditionalDirect);
        if target == 0x1000 {
            assert_eq!(result, Ok(20));
        } else {
            assert_eq!(result, Err(context(0)));
            assert_eq!(out, [0xaa; 20]);
        }
    }
}

#[cfg(feature = "x86")]
#[test]
fn incompatible_targets_fail_before_checking_group_interiors() {
    // All blocks in one address space must share a target. This error
    // takes precedence even if the numeric target is inside a group.
    let f = arm::mops::Form::named("setp").unwrap();
    let regs = arm::mops::info(&f.example()).unwrap().registers;
    let group = f.sequence(P, 0, regs).unwrap().map(Statement::Instruction);
    let mut branch = step(
        x86::DEFAULT,
        &[0xe9, 0, 0, 0, 0],
        0x3000,
        State::default(),
        true,
    )
    .unwrap()
    .0;
    for target in [0x1000, 0x1004, 0x1008, 0x100c] {
        branch.operands[0] = Operand::Target(target);
        let blocks = [
            Block {
                base: 0x2000,
                statements: &[Statement::Instruction(branch)],
            },
            Block {
                base: 0x1000,
                statements: &group,
            },
        ];
        let mut out = [0xaa; 17];
        let result = assemble(&blocks, &mut [Mapping::default(); 4], &mut out);
        assert_eq!(
            result,
            Err(Failure {
                statement: 1,
                reason: Error::Profile
            })
        );
        assert_eq!(out, [0xaa; 17]);
    }
}

#[test]
fn data_addresses_are_distinct_from_control_targets_in_mixed_groups() {
    use Statement::Instruction as Ins;
    let f = arm::mops::Form::named("setp").unwrap();
    let regs = arm::mops::info(&f.example()).unwrap().registers;
    let [a, b, c] = f.sequence(P, 0, regs).unwrap().map(Ins);
    let word = |bytes: &'static [u8; 4], ip| step(P, bytes, ip, State::default(), true).unwrap().0;
    // Place the main stage exactly at a page boundary. ADRP+ADD references
    // the epilogue, ADR and LDR literal the main stage, all as data.
    let high = word(&[3, 0, 0, 0x90], 0x2000);
    let low = word(&[0x64, 0, 0, 0x91], 0x2004);
    let mut adr = word(&[0, 0, 0, 0x10], 0x2008);
    adr.operands[1] = Operand::Target(0x1000);
    adr.flow = Flow::Branch;
    let literal = word(&[0, 0, 0, 0x58], 0x1000);
    let pairs = [PagePair::absolute(3, 0x1004, 0)];
    let options = Options::default();
    for target in [0xffc, 0x1000, 0x1004, 0x3000, 0x3004] {
        let transfer = arm::branch(P, 0x3010, target, false).unwrap();
        let blocks = [
            Block {
                base: 0xffc,
                statements: &[a, b, c],
            },
            Block {
                base: 0x3000,
                statements: &[Ins(high), Ins(low), Ins(adr), Ins(literal), Ins(transfer)],
            },
        ];
        let mut out = [0xaa; 32];
        let mut map = [Mapping::default(); 8];
        let result = assemble_with_pairs(&blocks, &mut map, &mut out, options, &pairs);
        if matches!(target, 0x1000 | 0x1004 | 0x3004) {
            assert_eq!(result, Err(context(7)));
            assert_eq!(out, [0xaa; 32]);
        } else {
            assert_eq!(result, Ok(32));
            let (moved, _) = step(P, &out[20..], 0x3008, State::default(), true).unwrap();
            assert_eq!(moved.operands[1], Operand::Target(0x1000));
            let (load, _) = step(P, &out[24..], 0x300c, State::default(), true).unwrap();
            assert!(matches!(load.operands[1], Operand::Mem(m) if m.target == Some(0x1000)));
        }
    }
}
