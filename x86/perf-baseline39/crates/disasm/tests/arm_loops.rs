//! Low-overhead control uses fixed-width Thumb targets. BF records deferred
//! control edges even though immediate execution falls through.
#![cfg(all(feature = "arm", feature = "asm", feature = "relocate"))]
use Operand::{Imm, Reg, Target as Addr};
use arm::loops::Op::*;
use varcha::*;

const P: Profile = arm::THUMB.with_options(arm::M_PROFILE | arm::MVE);
const NOP: &[u8] = &[0, 0xbf];

#[test]
fn branch_future_remaps_each_internal_address() {
    // At 100, PC=104. The branch point, success path and alternate path
    // are 106, 10a and 108 respectively. Extra bytes before the success
    // path must affect its displacement without moving the branch point.
    let bytes = [0x80, 0xf0, 0x03, 0xe8, 0, 0xbf, 0, 0xbf, 0, 0xbf, 0, 0xbf];
    let mut statements = [Statement::Data(&[]); 6];
    let src = CodeBlock {
        profile: P,
        ip: 0x100,
        base: 0x200,
        bytes: &bytes,
    };
    src.decode_in(&mut statements[..5]).unwrap();
    let head = statements[0].instruction().unwrap();
    assert_eq!(head.flow, Flow::Next);
    assert_eq!(
        head.operands(),
        [Addr(0x106), Addr(0x10a), Addr(0x108), Imm(0)]
    );
    statements[5] = statements[4];
    statements[4] = Statement::Data(NOP);
    let mut map = [Mapping::default(); 6];
    let mut out = [0xcd; 14];
    let n = assemble(
        &[Block {
            base: 0x200,
            statements: &statements,
        }],
        &mut map,
        &mut out,
    )
    .unwrap();
    assert_eq!(n, 14);
    let moved = arm::decode(P, &out, 0x200, State::default(), true)
        .unwrap()
        .0;
    assert_eq!(
        moved.operands(),
        [Addr(0x206), Addr(0x20c), Addr(0x208), Imm(0)]
    );
    assert_eq!(&out[..4], [0x80, 0xf0, 0x05, 0xe0]);
    // Expanding the single fallback instruction to six bytes would
    // require a BFCSEL T field value that doesn't exist.
    statements[4] = statements[3];
    statements[3] = Statement::Data(&[0; 4]);
    let mut failed = [0xcd; 16];
    let err = assemble(
        &[Block {
            base: 0x200,
            statements: &statements,
        }],
        &mut map,
        &mut failed,
    )
    .unwrap_err();
    assert_eq!(err.reason, Error::Range);
    assert_eq!(failed, [0xcd; 16]);
}

#[test]
fn inserted_bytes_and_explicit_labels() {
    let source = [
        0x42, 0xf0, 0x03, 0xc8, 0, 0xbf, 0x0f, 0xf0, 0x03, 0xc8, 0, 0xbf,
    ];
    let mut statements = [Statement::Data(&[]); 5];
    let mut map = [Mapping::default(); 5];
    let mut out = [0; 14];
    let src = CodeBlock {
        profile: P,
        ip: 0x100,
        base: 0x200,
        bytes: &source,
    };
    let moved = relocate(src, &mut statements, &mut map, &mut out).unwrap();
    assert_eq!(moved.instructions, 4);
    assert_eq!(&out[..12], source);
    statements[4] = statements[3];
    statements[3] = statements[2];
    statements[2] = Statement::Data(NOP);
    let n = assemble(
        &[Block {
            base: 0x200,
            statements: &statements,
        }],
        &mut map,
        &mut out,
    )
    .unwrap();
    assert_eq!(n, 14);
    assert_eq!(&out[..4], [0x42, 0xf0, 0x05, 0xc0]);
    assert_eq!(&out[8..12], [0x0f, 0xf0, 0x05, 0xc0]);

    let p = State::default();
    let (begin, _) = Wls.assemble(P, 0, p, &[Reg(14), Reg(2), Addr(4)]).unwrap();
    let (end, _) = Le.assemble(P, 0, p, &[Reg(14), Addr(0)]).unwrap();
    let items = [
        Statement::Reference(begin, 2, Label(1)),
        Statement::Bind(Label(0)),
        Statement::Data(NOP),
        Statement::Reference(end, 1, Label(0)),
        Statement::Bind(Label(1)),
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
    assert_eq!(n, 10);
    assert_eq!(&out[..n], &source[..n]);
}

#[test]
fn predicated_branch_future_moves_as_a_group() {
    // IT EQ, BF #2,#4, three NOPs.
    let bytes = [8, 0xbf, 0xc0, 0xf0, 3, 0xe0, 0, 0xbf, 0, 0xbf, 0, 0xbf];
    let mut out = [0; 12];
    let mut map = [Mapping::default(); 5];
    let mut items = [Statement::Data(&[]); 5];
    let src = CodeBlock {
        profile: P,
        ip: 0x100,
        base: 0x200,
        bytes: &bytes,
    };
    assert_eq!(
        relocate(src, &mut items, &mut map, &mut out)
            .unwrap()
            .instructions,
        5
    );
    assert_eq!(out, bytes);
    assert_eq!(map[0].group_len, 2);
    assert_eq!(map[1].group_index, 1);
}
