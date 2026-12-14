#![cfg(all(feature = "wip-arm32", feature = "asm", feature = "relocate"))]
use Statement::{Instruction as Ins, Reference};
use varcha::*;

const IMPORT: Label = Label(6);
const HEAD: u64 = 0x1002;
// IT NE and MOVNE R0,R1. The member is word aligned for A32 references.
const IT: &[u8] = &[0x18, 0xbf, 8, 0x46];
fn group() -> [Statement<'static>; 2] {
    let mut group = [Statement::Data(&[]); 2];
    let b = CodeBlock {
        profile: arm::THUMB,
        bytes: IT,
        ip: 0x2002,
        base: HEAD,
    };
    b.decode_in(&mut group).unwrap();
    group
}
fn checked(s: Statement<'_>, address: u64) -> core::result::Result<usize, Failure> {
    let mut map = [Mapping::default(); 3];
    let mut out = [0xcd; 8];
    let statements = group();
    let blocks = [
        Block {
            base: 0xfe0,
            statements: &[s],
        },
        Block {
            base: HEAD,
            statements: &statements,
        },
    ];
    let options = Options {
        symbols: &[Symbol {
            label: IMPORT,
            address,
        }],
        ..Default::default()
    };
    let got = assemble_with(&blocks, &mut map, &mut out, options);
    if got.is_ok() {
        assert_eq!(&out[4..], IT);
    } else {
        assert_eq!(out, [0xcd; 8]);
    }
    got
}

#[test]
fn protect_code_entries_but_allow_literal_and_data_references() {
    let fail = Err(Failure {
        statement: 0,
        reason: Error::Context,
    });
    let branch = arm::branch(arm::A32, 0xfe0, 0x1004, false).unwrap();
    assert_eq!(checked(Ins(branch), 0), fail);
    assert_eq!(checked(Reference(branch, 0, IMPORT), 0x1004), fail);
    assert_eq!(checked(Reference(branch, 0, IMPORT), 0x1008), Ok(8));
    let thumb = arm::branch(arm::THUMB, 0xfe0, HEAD, false).unwrap();
    assert_eq!(checked(Reference(thumb, 0, IMPORT), HEAD), Ok(8));
    assert_eq!(checked(Reference(thumb, 0, IMPORT), HEAD + 2), fail);
    let adr = arm::adr32(arm::A32, 0xfe0, arm::Condition32::Al, 1, 0x1004).unwrap();
    assert_eq!(checked(Ins(adr), 0), Ok(8));
    assert_eq!(checked(Reference(adr, 1, IMPORT), 0x1004), Ok(8));
    let literal = step(
        arm::A32,
        &[0x1c, 0x10, 0x9f, 0xe5],
        0xfe0,
        State::default(),
        true,
    )
    .unwrap()
    .0;
    assert_eq!(checked(Ins(literal), 0), Ok(8));
    assert_eq!(checked(Reference(literal, 1, IMPORT), 0x1004), Ok(8));
}

#[test]
fn native_wrap_preserves_group_but_layout_maps_linear_starts() {
    let mut map = [Mapping::default(); 2];
    let mut out = [0xcd; 4];
    let mut slots = [Statement::Data(&[]); 2];
    let b = CodeBlock {
        profile: arm::THUMB,
        bytes: IT,
        ip: 0xffff_fffe,
        base: 0x200,
    };
    let layout = relocate(b, &mut slots, &mut map, &mut out).unwrap();
    assert_eq!(layout.instructions, 2);
    assert_eq!(out, IT);
    assert_eq!(map[1].source, Some((0, 2)));
    assert_eq!(map[1].group_index, 1);
    let mut parts = 0;
    visit_layout(
        &[Block {
            base: b.base,
            statements: &slots,
        }],
        &map,
        &out,
        |r| {
            if let Record::Part(_) = r {
                parts += 1;
            }
        },
    )
    .unwrap();
    assert_eq!(parts, 2);
    out.fill(0xcd);
    let bad = Block {
        base: 0xffff_fffe,
        statements: &slots,
    };
    let reason = Failure {
        statement: 1,
        reason: Error::Range,
    };
    assert_eq!(assemble(&[bad], &mut map, &mut []), Err(reason));
    assert_eq!(assemble(&[bad], &mut map, &mut out), Err(reason));
    assert_eq!(out, [0xcd; 4]);
}

#[test]
fn reject_tail_halfword_entry_through_wrap() {
    // One VPST slot. Both the prefix and vector member are 32-bit Thumb.
    let vector = arm::THUMB.with_options(arm::M_PROFILE | arm::MVE);
    let bytes = &[0x71, 0xfe, 0x4d, 0x0f, 0x22, 0xef, 0x44, 0x08];
    let mut members = [Statement::Data(&[]); 2];
    CodeBlock {
        profile: vector,
        bytes,
        ip: 0xffff_fffa,
        base: 0x100,
    }
    .decode_in(&mut members)
    .unwrap();
    let branch = step(arm::THUMB, &[0xee, 0xe7], 0x20, State::default(), true)
        .unwrap()
        .0;
    assert_eq!(branch.operands(), &[Operand::Target(0)]);
    for (base, source) in [
        (0x100, Ins(branch)),
        (0xffff_fffa, Reference(branch, 0, IMPORT)),
    ] {
        let blocks = [
            Block {
                base: 0x20,
                statements: &[source],
            },
            Block {
                base,
                statements: &members,
            },
        ];
        let mut out = [0xcd; 10];
        let opt = Options {
            symbols: &[Symbol {
                label: IMPORT,
                address: 0,
            }],
            ..Default::default()
        };
        assert_eq!(
            assemble_with(&blocks, &mut [Mapping::default(); 3], &mut out, opt),
            Err(Failure {
                statement: 0,
                reason: Error::Context
            })
        );
        assert_eq!(out, [0xcd; 10]);
    }
}

#[test]
fn explicit_final_it_branch_is_a_single_fixup() {
    let (prefix, state) = arm::predication::it(arm::THUMB, 0x10, arm::Condition32::Ne, 8).unwrap();
    let (last, _) = arm::branch32::Op::BWide
        .assemble(
            arm::THUMB,
            0x12,
            arm::Condition32::Al,
            state,
            Operand::Target(0x20),
        )
        .unwrap();
    let group = [Ins(prefix), Reference(last, 0, IMPORT)];
    let blocks = [Block {
        base: 0x100,
        statements: &group,
    }];
    let mut map = [Mapping::default(); 2];
    let mut out = [0xcd; 6];
    for (address, reason) in [
        (0x102, Error::Context),
        (0x104, Error::Context),
        (0x1000_0000, Error::Range),
    ] {
        let options = Options {
            symbols: &[Symbol {
                label: IMPORT,
                address,
            }],
            ..Default::default()
        };
        assert_eq!(
            assemble_with(&blocks, &mut map, &mut out, options)
                .unwrap_err()
                .reason,
            reason
        );
        assert_eq!(out, [0xcd; 6]);
    }
    let options = Options {
        symbols: &[Symbol {
            label: IMPORT,
            address: 0x200,
        }],
        ..Default::default()
    };
    assert_eq!(assemble_with(&blocks, &mut map, &mut out, options), Ok(6));
    let mut fixups = vec![];
    visit_layout(&blocks, &map, &out, |record| {
        if let Record::Fixup(f) = record {
            fixups.push(f)
        }
    })
    .unwrap();
    assert_eq!(fixups.len(), 1);
    let f = fixups[0];
    assert_eq!(
        (f.statement, f.offset, f.len, f.target, f.label),
        (1, 2, 4, 0x200, Some(IMPORT))
    );
    assert_eq!(
        step(arm::THUMB, &out[2..], 0x102, state, true)
            .unwrap()
            .0
            .flow,
        Flow::Conditional
    );
}
