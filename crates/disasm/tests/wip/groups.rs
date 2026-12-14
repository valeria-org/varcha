#![cfg(all(feature = "relocate", feature = "wip-arm32", feature = "wip-mips"))]
use varcha::*;

const IT: &[u8] = &[0x14, 0xbf, 8, 0x46, 0x41, 0xf2, 0x34, 0x23];
const VPT: &[u8] = &[
    0x41, 0xfe, 0x02, 0x8f, 0x02, 0xef, 0x46, 0x28, 0x01, 0xfe, 0x6f, 0x0f,
];
const VPST: &[u8] = &[
    0x71, 0xfe, 0x4d, 0x8f, 0x22, 0xef, 0x44, 8, 0x2a, 0xff, 0x4e, 0x48,
];
const DELAY: &[u8] = &[1, 0, 0x22, 0x10, 1, 0, 2, 0x24, 0, 0, 0, 0];
fn stream(profile: Profile, bytes: &[u8]) -> CodeBlock<'_> {
    CodeBlock {
        profile,
        bytes,
        ip: 0x100,
        base: 0x200,
    }
}

#[test]
fn move_stateful_streams() {
    for (p, bytes, len) in [
        (arm::THUMB, IT, 3),
        (arm::THUMB.with_options(arm::M_PROFILE | arm::MVE), VPST, 3),
        (arm::THUMB.with_options(arm::M_PROFILE | arm::MVE), VPT, 3),
        (mips::DEFAULT, DELAY, 2),
    ] {
        let mut slots = [Statement::Data(&[]); 3];
        let mut map = [Mapping::default(); 3];
        let mut out = [0xcd; 12];
        let b = stream(p, bytes);
        let got = relocate(b, &mut slots, &mut map, &mut out).unwrap();
        assert_eq!(
            got,
            Relocated {
                bytes: bytes.len(),
                instructions: 3
            }
        );
        assert_eq!(&out[..got.bytes], bytes);
        for (index, m) in map.iter().enumerate() {
            assert_eq!(m.ip, m.source.unwrap().0 + 0x100);
            if index < len {
                assert_eq!((m.group_index, m.group_len), (index as u8, len as u8));
            } else {
                assert_eq!((m.group_index, m.group_len), (0, 0));
            }
        }
        let mut count = 0;
        visit_layout(
            &[Block {
                base: b.base,
                statements: &slots,
            }],
            &map,
            bytes,
            |r| match r {
                Record::Part(_) => count += 1,
                Record::Fixup(f) => assert_eq!(f.target, 0x208),
            },
        )
        .unwrap();
        assert_eq!(count, 3);
        out.fill(0xcd);
        for invalid in [&slots[..len - 1], &slots[1..len]] {
            let fail = assemble(
                &[Block {
                    base: b.base,
                    statements: invalid,
                }],
                &mut map,
                &mut out,
            )
            .unwrap_err();
            assert_eq!(fail.reason, Error::Context);
        }
        let blocks = [
            Block {
                base: b.base,
                statements: &slots[..1],
            },
            Block {
                base: b.base + 4,
                statements: &slots[1..],
            },
        ];
        assert_eq!(
            assemble(&blocks, &mut map, &mut out).unwrap_err().reason,
            Error::Context
        );
        assert_eq!(out, [0xcd; 12]);
    }
}

#[test]
fn invalid_group_metadata_cannot_commit_a_prefix() {
    let mut slots = [Statement::Data(&[0x01, 0x02]); 4];
    stream(arm::THUMB, IT).decode_in(&mut slots[1..]).unwrap();
    // Disturb source continuity without changing any of the bytes.
    if let Statement::Instruction(i) = &mut slots[3] {
        i.ip += 2;
    }
    let mut out = [0xcd; 12];
    let failure = assemble(
        &[Block {
            base: 0x200,
            statements: &slots,
        }],
        &mut [Mapping::default(); 4],
        &mut out,
    )
    .unwrap_err();
    assert_eq!(
        failure,
        Failure {
            statement: 1,
            reason: Error::Context
        }
    );
    assert_eq!(out, [0xcd; 12]);
}

#[test]
fn delayed_control_edges_and_slot_identity() {
    let mut slots = [Statement::Data(&[]); 4];
    let mut map = [Mapping::default(); 4];
    let mut out = [0xab; 12];
    stream(mips::DEFAULT, DELAY)
        .decode_in(&mut slots[..3])
        .unwrap();
    let head = slots[0].instruction().unwrap();
    let slot = slots[1].instruction().unwrap();
    let next = slots[2];
    let mut forged = slot;
    forged.modifiers |= mips::ANNUL_ON_FALSE;
    slots[1] = Statement::Instruction(forged);
    assert_eq!(
        assemble(
            &[Block {
                base: 0x200,
                statements: &slots[..3]
            }],
            &mut map,
            &mut out
        )
        .unwrap_err()
        .reason,
        Error::Context
    );
    slots[1] = Statement::Instruction(slot);
    let mut inside = head;
    inside.operands[2] = Operand::Target(slot.ip);
    slots[0] = Statement::Instruction(inside);
    assert_eq!(
        assemble(
            &[Block {
                base: 0x200,
                statements: &slots[..3]
            }],
            &mut map,
            &mut out
        )
        .unwrap_err()
        .reason,
        Error::Context
    );
    assert_eq!(out, [0xab; 12]);
    let l = Label(28);
    slots[0] = Statement::Reference(head, 2, l);
    slots[2] = Statement::Bind(l);
    slots[3] = next;
    let blocks = [
        Block {
            base: 0x200,
            statements: &slots[..2],
        },
        Block {
            base: 0x240,
            statements: &slots[2..],
        },
    ];
    assert_eq!(assemble(&blocks, &mut map, &mut out), Ok(12));
    assert_eq!(out[0], 15);
    assert_eq!(&out[1..], &DELAY[1..]);
    let mut target = None;
    visit_layout(&blocks, &map, &out, |r| {
        if let Record::Fixup(f) = r {
            target = Some((f.target, f.label))
        }
    })
    .unwrap();
    assert_eq!(target, Some((0x240, Some(l))));
}

#[test]
fn mips_source_can_wrap_into_slot() {
    let mut source = stream(mips::DEFAULT, DELAY);
    source.ip = 0xffff_fffc;
    let mut out = [0xcd; 12];
    let mut map = [Mapping::default(); 3];
    assert_eq!(
        relocate(source, &mut [Statement::Data(&[]); 3], &mut map, &mut out)
            .unwrap()
            .bytes,
        12
    );
    assert_eq!(map[1].source, Some((0, 4)));
    assert_eq!(out, DELAY);
}
