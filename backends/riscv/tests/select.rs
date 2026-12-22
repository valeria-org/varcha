//! Tests for `select`, `auipc_addi`, `auipc_jalr`, compression choice, and range checks.

#![cfg(feature = "asm")]

use varcha_core::{Error, Memory, Operand};
use varcha_riscv::*;

#[test]
fn select_prefers_compressed_when_enabled() {
    let nop_c = select(RV64, 0x1000, "nop", &[]).unwrap();
    assert_eq!((nop_c.code, nop_c.advance), (Form::CNop as u32, 2));

    let nop_w = select(RV64I, 0x1000, "nop", &[]).unwrap();
    assert_eq!((nop_w.code, nop_w.advance), (Form::Addi as u32, 4));

    let mv_c = select(
        RV64,
        0x1000,
        "mv",
        &[Operand::Reg(REG_A0), Operand::Reg(REG_A1)],
    )
    .unwrap();
    assert_eq!(mv_c.advance, 2);
    let li_c = select(
        RV64,
        0x1000,
        "li",
        &[Operand::Reg(REG_A0), Operand::Signed(31)],
    )
    .unwrap();
    assert_eq!(li_c.advance, 2);
    let li_w = select(
        RV64,
        0x1000,
        "li",
        &[Operand::Reg(REG_A0), Operand::Signed(32)],
    )
    .unwrap();
    assert_eq!(li_w.advance, 4);

    let sp_adj = select(
        RV64,
        0x1000,
        "addi",
        &[
            Operand::Reg(REG_SP),
            Operand::Reg(REG_SP),
            Operand::Signed(-32),
        ],
    )
    .unwrap();
    assert_eq!(sp_adj.code, Form::CAddi16sp as u32);

    let add4 = select(
        RV64,
        0x1000,
        "addi",
        &[
            Operand::Reg(REG_A0),
            Operand::Reg(REG_SP),
            Operand::Signed(16),
        ],
    )
    .unwrap();
    assert_eq!(add4.code, Form::CAddi4spn as u32);

    let lw_sp = select(
        RV64,
        0x1000,
        "lw",
        &[
            Operand::Reg(REG_A0),
            Operand::Mem(Memory {
                base: REG_SP,
                displacement: 8,
                width: 32,
                ..Memory::default()
            }),
        ],
    )
    .unwrap();
    assert_eq!(lw_sp.code, Form::CLwsp as u32);

    let ret_c = select(RV64, 0x1000, "ret", &[]).unwrap();
    assert_eq!(ret_c.code, Form::CJr as u32);

    // Zcb compression
    let p_zcb = RV64.with_extensions(ext::GC | ext::ZCB);
    let lbu_c = select(
        p_zcb,
        0x1000,
        "lbu",
        &[
            Operand::Reg(REG_A0),
            Operand::Mem(Memory {
                base: REG_A1,
                displacement: 1,
                width: 8,
                ..Memory::default()
            }),
        ],
    )
    .unwrap();
    assert_eq!(lbu_c.code, Form::CLbu as u32);
    let not_c = select(
        p_zcb,
        0x1000,
        "not",
        &[Operand::Reg(REG_A0), Operand::Reg(REG_A0)],
    )
    .unwrap();
    assert_eq!(not_c.code, Form::CNot as u32);
    let mul_c = select(
        p_zcb,
        0x1000,
        "mul",
        &[
            Operand::Reg(REG_A0),
            Operand::Reg(REG_A0),
            Operand::Reg(REG_A1),
        ],
    )
    .unwrap();
    assert_eq!(mul_c.code, Form::CMul as u32);
}

#[test]
fn branch_and_jump_range_checks() {
    assert_eq!(
        select(
            RV64I,
            0x1000,
            "beq",
            &[
                Operand::Reg(REG_A0),
                Operand::Reg(REG_A1),
                Operand::Target(0x1000 + 4096)
            ]
        ),
        Err(Error::Range)
    );
    assert_eq!(
        select(
            RV64I,
            0x1000,
            "beq",
            &[
                Operand::Reg(REG_A0),
                Operand::Reg(REG_A1),
                Operand::Target(0x1001)
            ]
        ),
        Err(Error::Alignment)
    );
    assert!(
        select(
            RV64I,
            0x1000,
            "beq",
            &[
                Operand::Reg(REG_A0),
                Operand::Reg(REG_A1),
                Operand::Target(0x1000 + 4094)
            ]
        )
        .is_ok()
    );
    assert!(
        select(
            RV64I,
            0x1000,
            "beq",
            &[
                Operand::Reg(REG_A0),
                Operand::Reg(REG_A1),
                Operand::Target(0x1000 - 4096)
            ]
        )
        .is_ok()
    );

    // Out of c.j range widens to jal zero, target
    let far_j = select(RV64, 0x1000, "j", &[Operand::Target(0x1000 + 4096)]).unwrap();
    assert_eq!((far_j.code, far_j.advance), (Form::Jal as u32, 4));
    assert_eq!(
        select(RV64, 0x1000, "j", &[Operand::Target(0x1000 + 0x20_0000)]),
        Err(Error::Range)
    );
}

#[test]
fn auipc_addi_and_jalr_signed_rounding() {
    let cases = [
        (0x1000u64, 0x1000u64),
        (0x1000, 0x17ff),
        (0x1000, 0x1800), // negative lo12 rounding boundary!
        (0x1000, 0x1fff),
        (0x1000, 0x1234_5800),
        (0x1000, 0x1234_5fff),
        (0x1000_0000, 0x0fff_f000),
        (0x8000_0000, 0x7fff_f800),
        (0x8000_0000, 0x0000_0800),
        (0x1000, 0x1000 + 0x7fff_f7ff),
        (0x8000_0800, 0),
    ];
    for (ip, target) in cases {
        let [auipc, addi] = auipc_addi(RV64, ip, REG_A0, target).unwrap();
        let Operand::Imm(hi) = auipc.operands[1] else {
            panic!()
        };
        let Operand::Signed(lo) = addi.operands[2] else {
            panic!()
        };
        let page = ip.wrapping_add_signed(((hi << 12) as i32) as i64);
        let computed = page.wrapping_add_signed(lo);
        assert_eq!(
            computed, target,
            "ip={ip:#x} target={target:#x} hi={hi:#x} lo={lo}"
        );

        let [a2, j2] = auipc_jalr(RV64, ip, REG_RA, REG_RA, target).unwrap();
        let Operand::Imm(jhi) = a2.operands[1] else {
            panic!()
        };
        let Operand::Signed(jlo) = j2.operands[2] else {
            panic!()
        };
        assert_eq!((jhi, jlo), (hi, lo));
    }

    // RV64 overflow just past signed 32-bit reach
    assert_eq!(
        auipc_addi(RV64, 0x1000, REG_A0, 0x1000 + 0x7fff_f800),
        Err(Error::Range)
    );
    assert_eq!(auipc_addi(RV64, 0x8000_0801, REG_A0, 0), Err(Error::Range));

    // RV32 wraps cleanly across 32-bit space
    let [a32, d32] = auipc_addi(RV32, 0x1000, REG_A0, 0xffff_f800).unwrap();
    let Operand::Imm(hi) = a32.operands[1] else {
        panic!()
    };
    let Operand::Signed(lo) = d32.operands[2] else {
        panic!()
    };
    let got = (0x1000u32.wrapping_add((hi as u32) << 12) as i32).wrapping_add(lo as i32) as u32;
    assert_eq!(got, 0xffff_f800);

    // Reject FP register
    assert_eq!(
        auipc_addi(RV64, 0x1000, REG_FA0, 0x2000),
        Err(Error::Operand)
    );
}
