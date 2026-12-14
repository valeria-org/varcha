//! Thumb-16 declared labels, grouped predicates and data addresses.
#![cfg(all(feature = "arm", feature = "asm", feature = "relocate"))]
use Operand::{Imm, Reg, Target as To};
use arm::{Condition32 as C, thumb16::Op::*};
use varcha::*;

const M: Profile = arm::THUMB
    .with_options(arm::M_PROFILE)
    .with_extensions_hi(arm::mve::MAIN);
const S: State = State { a: 0, b: 0 };

#[test]
fn absolute_and_explicit_targets() {
    // At 1000, CBZ's target and ADR's value are 1008. Inserted
    // instructions change the internal control edge, never the ADR value.
    let bytes = [0x10, 0xb1, 1, 0xa0, 0, 0xbf, 0, 0xbf, 0, 0xbf];
    let mut statements = [Statement::Data(&[]); 6];
    let src = CodeBlock {
        profile: M,
        ip: 0x1000,
        base: 0x1004,
        bytes: &bytes,
    };
    src.decode_in(&mut statements[..5]).unwrap();
    statements[5] = statements[4];
    statements[4] = Statement::Data(&[0, 0xbf]);
    let mut out = [0; 12];
    let mut map = [Mapping::default(); 6];
    let n = assemble(
        &[Block {
            base: 0x1004,
            statements: &statements,
        }],
        &mut map,
        &mut out,
    )
    .unwrap();
    assert_eq!(n, 12);
    assert_eq!(&out[..4], &[0x18, 0xb1, 0, 0xa0]);

    let (b, _) = BCond.assemble(M, 0, C::Ne, S, &[To(4)]).unwrap();
    let (adr, _) = Adr.assemble(M, 2, C::Al, S, &[Reg(0), To(4)]).unwrap();
    let items = [
        Statement::Reference(b, 0, Label(0)),
        Statement::Reference(adr, 1, Label(0)),
        Statement::Bind(Label(0)),
    ];
    let n = assemble(
        &[Block {
            base: 0x1000,
            statements: &items,
        }],
        &mut map,
        &mut out,
    )
    .unwrap();
    assert_eq!(&out[..n], &[0, 0xd1, 0, 0xa0]);
}

#[test]
fn it_al_and_unconditional_breakpoint_move_together() {
    let (header, state) = It.assemble(M, 0, C::Al, S, &[Imm(14), Imm(4)]).unwrap();
    let (bkpt, state) = Bkpt.assemble(M, 2, C::Al, state, &[Imm(5)]).unwrap();
    let (mov, _) = MovImm
        .assemble(M, 4, C::Al, state, &[Reg(1), Imm(3)])
        .unwrap();
    let items = [
        Statement::Instruction(header),
        Statement::Instruction(bkpt),
        Statement::Instruction(mov),
    ];
    let mut out = [0xa5; 6];
    let mut map = [Mapping::default(); 3];
    let err = assemble(
        &[Block {
            base: 0x1000,
            statements: &items[..2],
        }],
        &mut map,
        &mut out,
    )
    .unwrap_err();
    assert_eq!(err.reason, Error::Context);
    assert_eq!(out, [0xa5; 6]);
    assert_eq!(
        assemble(
            &[Block {
                base: 0x1000,
                statements: &items
            }],
            &mut map,
            &mut out
        ),
        Ok(6)
    );
    assert_eq!(out, [4 | 0xe0, 0xbf, 5, 0xbe, 3, 0x21]);
    assert_eq!(map[0].group_len, 3);
    assert_eq!(map[2].group_index, 2);
}
