#![cfg(feature = "asm")]

use varcha_core::{Error, Operand, Profile, Target};
use varcha_evm::{AUTO_WIDTH, DEFAULT, Fork, encode, select};

#[test]
fn select_active_and_fork_gated_opcodes() {
    let add = select(DEFAULT, "add", 0x10, &[]).unwrap();
    assert_eq!((add.code, add.ip, add.advance), (0x01, 0x10, 1));
    assert_eq!(
        select(DEFAULT, "ADD", 0x10, &[Operand::Imm(1)]),
        Err(Error::Operand)
    );
    assert_eq!(select(DEFAULT, "NO_SUCH_OP", 0, &[]), Err(Error::Invalid));
    assert_eq!(
        select(Profile::new(Target::X86, 0), "ADD", 0, &[]),
        Err(Error::Profile)
    );

    // Paris rename: 0x44 is DIFFICULTY before Paris, PREVRANDAO from Paris onward.
    let diff = select(Fork::London.profile(), "DIFFICULTY", 0, &[]).unwrap();
    assert_eq!(diff.code, 0x44);
    assert_eq!(
        select(Fork::London.profile(), "PREVRANDAO", 0, &[]),
        Err(Error::Invalid)
    );
    let prev = select(Fork::Paris.profile(), "prevrandao", 0, &[]).unwrap();
    assert_eq!(prev.code, 0x44);
    assert_eq!(
        select(Fork::Paris.profile(), "DIFFICULTY", 0, &[]),
        Err(Error::Invalid)
    );

    // PUSH0 (Shanghai) and CLZ (Osaka) fork gating.
    assert_eq!(
        select(Fork::Paris.profile(), "PUSH0", 0, &[]),
        Err(Error::Unsupported)
    );
    let p0 = select(Fork::Shanghai.profile(), "PUSH0", 4, &[]).unwrap();
    assert_eq!((p0.code, p0.ip), (0x5f, 4));
    assert_eq!(
        select(Fork::Prague.profile(), "CLZ", 0, &[]),
        Err(Error::Unsupported)
    );
    let clz = select(Fork::Osaka.profile(), "clz", 8, &[]).unwrap();
    assert_eq!((clz.code, clz.ip), (0x1e, 8));

    // Dedicated INVALID trap (0xfe) is selectable.
    let inv = select(DEFAULT, "INVALID", 0, &[]).unwrap();
    assert_eq!(inv.code, 0xfe);

    // DUP/SWAP bounds.
    assert_eq!(select(DEFAULT, "DUP16", 0, &[]).unwrap().code, 0x8f);
    assert_eq!(select(DEFAULT, "SWAP16", 0, &[]).unwrap().code, 0x9f);
    assert_eq!(select(DEFAULT, "DUP17", 0, &[]), Err(Error::Invalid));
}

#[test]
fn select_push_minimal_and_fixed_widths() {
    let mut out = [0u8; 33];

    // Minimal PUSH alias.
    let z_old = select(Fork::Paris.profile(), "push", 0, &[Operand::Imm(0)]).unwrap();
    assert_eq!(z_old.code, 0x60);
    let z_new = select(Fork::Shanghai.profile(), "PUSH", 0, &[Operand::Imm(0)]).unwrap();
    assert_eq!(z_new.code, 0x5f);
    let p_bytes = select(DEFAULT, "PUSH", 2, &[Operand::Bytes(&[0x00, 0x00, 0xab])]).unwrap();
    assert_eq!((p_bytes.code, p_bytes.ip), (0x60, 2));
    let n = encode(&p_bytes, 2, &mut out).unwrap();
    assert_eq!(&out[..n], &[0x60, 0xab]);
    let p_tgt = select(DEFAULT, "PUSH", 3, &[Operand::Target(0x1234)]).unwrap();
    assert_eq!(p_tgt.code, 0x61);
    assert_eq!(p_tgt.modifiers, AUTO_WIDTH);
    assert_eq!(select(DEFAULT, "PUSH", 0, &[]), Err(Error::Operand));
    assert_eq!(
        select(DEFAULT, "PUSH", 0, &[Operand::Signed(1)]),
        Err(Error::Operand)
    );

    // Fixed width PUSH1..PUSH32.
    let p2 = select(DEFAULT, "PUSH2", 0, &[Operand::Imm(0x1234)]).unwrap();
    let n = encode(&p2, 0, &mut out).unwrap();
    assert_eq!(&out[..n], &[0x61, 0x12, 0x34]);
    assert_eq!(
        select(DEFAULT, "PUSH1", 0, &[Operand::Imm(0x100)]),
        Err(Error::Range)
    );
    assert_eq!(
        select(DEFAULT, "PUSH1", 0, &[Operand::Bytes(&[1, 2])]),
        Err(Error::Range)
    );
    assert_eq!(
        select(DEFAULT, "PUSH2", 0, &[Operand::Target(0x10000)]),
        Err(Error::Range)
    );
    assert_eq!(select(DEFAULT, "PUSH2", 0, &[]), Err(Error::Operand));
}
