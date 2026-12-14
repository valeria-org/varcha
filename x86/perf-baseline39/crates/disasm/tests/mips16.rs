#![cfg(all(feature = "mips", feature = "layout"))]
use varcha::*;

const P: Profile = mips::MIPS32.with_options(mips::MIPS16);

#[test]
fn materialized_address_and_load_are_not_control_targets() {
    let source = [1, 10, 0, 16, 0, 101, 1, 178];
    let body = [0usize, 2, 4, 6].map(|n| {
        Statement::Instruction(
            step(P, &source[n..], 0x1000 + n as u64, State::default(), true)
                .unwrap()
                .0,
        )
    });
    let mut out = [0; 8];
    let mut map = [Mapping::default(); 4];
    assert_eq!(
        assemble(
            &[Block {
                base: 0xff0,
                statements: &body
            }],
            &mut map,
            &mut out
        ),
        Ok(8)
    );
    // ADDIU and B both refer to 0x1004. B follows the relocated NOP,
    // while ADDIU still points to 0x1004 and LW to 0x1008.
    assert_eq!(out, [5, 10, 0, 16, 0, 101, 5, 178]);
}

#[test]
fn an_explicit_label_can_redirect_an_extended_pc_reference() {
    let literal = step(P, &[0, 240, 4, 10], 0x1000, State::default(), true)
        .unwrap()
        .0;
    let label = Label(1);
    let mut out = [0; 6];
    let mut map = [Mapping::default(); 3];
    for explicit in [false, true] {
        let body = [
            if explicit {
                Statement::Reference(literal, 1, label)
            } else {
                Statement::Instruction(literal)
            },
            Statement::Bind(label),
            Statement::Instruction(
                step(P, &[0, 101], 0x1004, State::default(), true)
                    .unwrap()
                    .0,
            ),
        ];
        assert_eq!(
            assemble(
                &[Block {
                    base: 0xff0,
                    statements: &body
                }],
                &mut map,
                &mut out
            ),
            Ok(6)
        );
        assert_eq!(out, [0, 240, if explicit { 4 } else { 20 }, 10, 0, 101]);
    }
}

#[test]
fn jump_and_slot_relocate_together_across_a_word_boundary() {
    let (a, state) = step(P, &[0, 24, 0, 0], 0x1002, State::default(), true).unwrap();
    let (b, _) = step(P, &[2, 10], 0x1006, state, true).unwrap();
    assert_eq!(b.operands[1], Operand::Target(0x1008));
    let body = [Statement::Instruction(a), Statement::Instruction(b)];
    let mut map = [Mapping::default(); 2];
    let mut out = [0xff; 6];
    for part in [&body[..1], &body[1..]] {
        assert_eq!(
            assemble(
                &[Block {
                    base: 0x1004,
                    statements: part
                }],
                &mut map,
                &mut out
            )
            .unwrap_err()
            .reason,
            Error::Context
        );
        assert_eq!(out, [0xff; 6]);
    }
    assert_eq!(
        assemble(
            &[Block {
                base: 0x1004,
                statements: &body
            }],
            &mut map,
            &mut out
        ),
        Ok(6)
    );
    assert_eq!(out, [0, 24, 0, 0, 1, 10]);
    assert_eq!(map[0].group_len, 2);
}
