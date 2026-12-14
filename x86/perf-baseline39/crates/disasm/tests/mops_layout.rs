#![cfg(all(feature = "layout", feature = "arm", feature = "asm"))]
use varcha::*;
const P: Profile = arm::A64
    .with_options(arm::MTE2)
    .with_extensions(arm::ext::MOPS_GO);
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
    use arm::mops::{Form, Registers};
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
