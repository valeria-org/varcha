//! POWER10 MMA words from LLVM 23.1.5, powerpc64 -mcpu=pwr10.
//! Overlap and alias rules from Power ISA 3.1C Book I pp. 487–488, 876–906.
use varcha_core::{
    Error, Instruction,
    Operand::{Imm, Reg},
    Profile, State,
};
use varcha_power::{
    mma::{self, Masks, Move, Operation},
    *,
};

const FULL: Profile = PPC64.with_options(POWER10);
const F64: u64 = 0x0790_0098_ed9c_09de;
const SAT: u64 = 0x0790_8056_ef85_a154;

fn read(bytes: &[u8]) -> Instruction<'_> {
    decode(FULL, bytes, 0, State::default(), true).unwrap().0
}

#[test]
fn accumulator_transfers_and_aliases() {
    for (word, op, name) in [
        (0x7d00_0162u32, Move::From, "xxmfacc"),
        (0x7d01_0162, Move::To, "xxmtacc"),
        (0x7d03_0162, Move::Zero, "xxsetaccz"),
    ] {
        let b = word.to_be_bytes();
        let i = read(&b);
        assert_eq!(i.mnemonic, name);
        assert_eq!(i.operands(), &[Reg(ACC + 2)]);
        assert_eq!(i.modifiers, 0);
        let m = mma::info(&i).unwrap();
        assert_eq!(m.operation, Operation::Move(op));
        assert_eq!(m.masks, None);
        if op == Move::From {
            assert_eq!((i.effects.reads, i.effects.writes), (1, 0));
            assert_eq!((m.acc_read, m.acc_written, m.acc_undefined), (4, 0, 4));
            assert_eq!((m.vsr_read, m.vsr_written, m.vsr_undefined), (0, 0xf00, 0));
        } else {
            assert_eq!((i.effects.reads, i.effects.writes), (0, 1));
            assert_eq!((m.acc_read, m.acc_written, m.acc_undefined), (0, 4, 0));
            assert_eq!(m.vsr_read, if op == Move::To { 0xf00 } else { 0 });
            assert_eq!((m.vsr_written, m.vsr_undefined), (0, 0xf00));
        }
        for reserved in [1, 1 << 11, 1 << 15, 1 << 21, 1 << 22] {
            assert_eq!(
                decode(
                    FULL,
                    &(word | reserved).to_be_bytes(),
                    0,
                    State::default(),
                    true
                ),
                Err(Error::Invalid)
            );
        }
    }
    assert_eq!(mma::associated(8), None);
    assert_eq!(mma::accumulator(8), Err(Error::Operand));
    assert_eq!(mma::invalidated_by(0xa000_00c0_8000_0041), 0x83);
    assert_eq!(mma::invalidated_by(u64::MAX), 0xff);
    for reg in 0..64 {
        assert_eq!(
            mma::invalidated_by(1 << reg),
            if reg < 32 { 1 << (reg / 4) } else { 0 }
        );
    }
    // Ordinary VSX definitions also make a previously live ACC undefined.
    let xxlxor = 0xf122_0cd0u32.to_be_bytes();
    let i = read(&xxlxor);
    assert!(mma::info(&i).is_none());
    assert_eq!(
        mma::invalidated_by(vector::effects(&i).unwrap().vsr_written),
        4
    );
}

#[test]
fn precision_masks_and_explicit_dependencies() {
    let b = F64.to_be_bytes();
    let i = read(&b);
    assert_eq!(i.mnemonic, "pmxvf64ger");
    assert_eq!(i.modifiers, PREFIXED | READ_FPSCR | WRITE_FPSCR);
    assert_eq!(
        i.operands(),
        &[Reg(ACC + 3), Reg(VSR + 60), Reg(VSR + 33), Imm(9), Imm(2)]
    );
    let m = mma::info(&i).unwrap();
    assert_eq!(
        m.masks,
        Some(Masks {
            x: 9,
            y: 2,
            products: None
        })
    );
    assert_eq!(m.vsr_read, (3 << 60) | (1 << 33));
    assert_eq!(m.vsr_undefined, 0xf000);
    assert_eq!((m.acc_read, m.acc_written), (0, 8));
    let enc = vector::encoding(&i).unwrap();
    assert_eq!(enc.operand_masks, [0x0380_0000, 0x1f_0004, 0xf802, 0, 0]);
    assert_eq!(enc.prefix_operand_masks, [0, 0, 0, 0xf0, 0xc]);
    assert_eq!(enc.prefix_fixed_bits, 0x0790_0000);

    let b = SAT.to_be_bytes();
    let i = read(&b);
    assert_eq!(i.mnemonic, "pmxvi16ger2spp");
    assert_eq!(
        i.operands(),
        &[
            Reg(ACC + 7),
            Reg(VSR + 37),
            Reg(VSR + 20),
            Imm(0x56),
            Imm(2)
        ]
    );
    assert_eq!(i.modifiers, PREFIXED | READ_VSCR | WRITE_VSCR);
    let enc = vector::encoding(&i).unwrap();
    assert_eq!(enc.prefix_operand_masks, [0, 0, 0, 0xff, 0xc000]);
    let m = mma::info(&i).unwrap();
    assert_eq!(
        m.masks,
        Some(Masks {
            x: 5,
            y: 6,
            products: Some(2)
        })
    );
    assert_eq!(m.vsr_read, (1 << 37) | (1 << 20));
    assert_eq!(m.vsr_undefined, 0xf000_0000);
    assert_eq!((m.acc_read, m.acc_written), (128, 128));
    assert_eq!(
        mma::XVI16GER2SPP.mask_operands(m.masks.unwrap()).unwrap(),
        i.operands()[3..]
    );
}

#[cfg(feature = "format")]
#[test]
fn assembly_order_and_mask_tokens() {
    use varcha_core::printing::{Part, Printer, Role};
    for (word, expected) in [
        (SAT, "pmxvi16ger2spp acc7, vs37, vs20, 5, 6, 2"),
        (F64, "pmxvf64ger acc3, vs60, vs33, 9, 2"),
        (
            0x0790_edd1_ef0b_5112,
            "pmxvi4ger8pp acc6, vs11, vs42, 13, 1, 237",
        ),
        (0x0790_0028_ec81_b6d6, "pmxvf32gernn acc1, vs33, vs54, 2, 8"),
        (
            0x0790_c065_ec82_5d90,
            "pmxvbf16ger2pn acc1, vs2, vs11, 6, 5, 3",
        ),
        (
            0x0790_403a_ec05_5818,
            "pmxvi8ger4 acc0, vs5, vs11, 3, 10, 4",
        ),
    ] {
        let b = word.to_be_bytes();
        let i = read(&b);
        let mut text = String::new();
        let mut parts = Vec::new();
        let mut collect = |t: Part| {
            if matches!(t.role, Role::Register | Role::Immediate) {
                parts.push(t.operand.unwrap());
            }
        };
        render(
            &i,
            &mut Printer::new(&mut text, Default::default(), None, Some(&mut collect)),
        )
        .unwrap();
        assert_eq!(text, expected);
        if expected.matches(',').count() == 5 {
            assert_eq!(parts, [0, 1, 2, 3, 3, 4]);
        } else {
            assert_eq!(parts, [0, 1, 2, 3, 4]);
        }
    }
}

#[test]
fn reserved_prefix_and_suffix_bits_and_boundaries() {
    let b = F64.to_be_bytes();
    for n in 4..8 {
        assert_eq!(
            decode(FULL, &b[..n], 0, State::default(), false),
            Err(Error::NeedMore(8 - n))
        );
        assert_eq!(
            decode(FULL, &b[..n], 0, State::default(), true),
            Err(Error::Truncated)
        );
    }
    assert_eq!(
        decode(FULL, &b, 60, State::default(), true),
        Err(Error::Alignment)
    );
    assert!(decode(FULL, &b, 56, State::default(), true).is_ok());
    for (word, reserved) in [
        (F64, 0x000f_ff03_0060_0001),
        (SAT, 0x000f_3f00_0060_0001),
        (0x0790_403a_ec05_5818, 0x000f_0f00_0060_0001),
        (0x0790_edd1_ef0b_5112, 0x000f_0000_0060_0001),
    ] {
        for bit in (0..64).map(|n| 1u64 << n).filter(|b| reserved & b != 0) {
            assert_eq!(
                decode(FULL, &(word | bit).to_be_bytes(), 0, State::default(), true),
                Err(Error::Invalid),
                "{word:016x} {bit:016x}"
            );
        }
    }
}

#[test]
fn source_pairs_and_overlap_for_every_accumulator() {
    // XVF64GERNN and XVI16GER2 with XA or XB varied against a high VSR.
    for (base, pair) in [(0xed1e_87d4u32, true), (0xef0d_fa5a, false)] {
        for t in 0..8 {
            for r in 0..64 {
                for (shift, high) in [(16, 2), (11, 1)] {
                    let fixed = base & 0xfc00_07f8;
                    let w =
                        fixed | t << 23 | (r & 31) << shift | (r >> 5) << high | (6 & !(1 << high));
                    let valid = r / 4 != t && !(pair && shift == 16 && r & 1 != 0);
                    let b = w.to_be_bytes();
                    let result = decode(FULL, &b, 0, State::default(), true);
                    if valid {
                        let m = mma::info(&result.unwrap().0).unwrap();
                        let (xa, xb) = if shift == 16 { (r, 32) } else { (32, r) };
                        assert_eq!(m.vsr_read, (if pair { 3 } else { 1 }) << xa | 1 << xb);
                    } else {
                        assert_eq!(result, Err(Error::Invalid));
                    }
                }
            }
        }
    }
}

#[cfg(feature = "encode")]
#[test]
fn edit_validation_and_movement() {
    let b = F64.to_be_bytes();
    let mut i = read(&b);
    let mut out = [0xaa; 8];
    assert_eq!(encode(&i, 60, &mut out), Err(Error::Alignment));
    assert_eq!(out, [0xaa; 8]);
    for (n, operand) in [
        (0, Reg(ACC + 8)),
        (0, Reg(VSR)),
        (1, Reg(VSR + 61)),
        (1, Reg(VSR + 12)),
        (2, Reg(VSR + 15)),
        (2, Reg(VSR + 64)),
        (3, Imm(16)),
        (4, Imm(4)),
        (4, Imm(u64::MAX)),
    ] {
        let mut invalid = i;
        invalid.operands[n] = operand;
        assert!(encode(&invalid, 0, &mut out).is_err());
        assert_eq!(out, [0xaa; 8]);
        assert!(mma::info(&invalid).is_none());
    }
    i.operands[4] = Imm(3);
    i.operands[1] = Reg(VSR + 62);
    assert_eq!(encode(&i, 0x1038, &mut out), Ok(8));
    assert_eq!(out, 0x0790_009c_ed9e_09deu64.to_be_bytes());
    assert_eq!(i.bytes, b);
    i.profile = PPC64.with_options(POWER9);
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Unsupported));
    let b = SAT.to_be_bytes();
    let mut i = read(&b);
    i.operands[3] = Imm(0xff);
    i.operands[4] = Imm(3);
    assert_eq!(encode(&i, 0, &mut out), Ok(8));
    assert_eq!(out, 0x0790_c0ff_ef85_a154u64.to_be_bytes());
    i.operands[3] = Imm(256);
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Range));
    i.operands[3] = Imm(0);
    i.operands[4] = Imm(4);
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Range));
}

#[cfg(feature = "asm")]
#[test]
fn typed_masks_and_profile_failures() {
    use mma::*;
    let m = Masks {
        x: 9,
        y: 2,
        products: None,
    };
    let i = ger(FULL, 0, XVF64GER, 3, 60, 33, Some(m)).unwrap();
    assert_eq!(
        i,
        Instruction {
            bytes: &[],
            ..read(&F64.to_be_bytes())
        }
    );
    assert_eq!(
        ger(FULL, 60, XVF64GER, 3, 60, 33, Some(m)),
        Err(Error::Alignment)
    );
    assert!(ger(FULL, 0, XVF64GER, 3, 59, 33, Some(m)).is_err());
    assert!(ger(FULL, 0, XVF64GER, 3, 60, 12, Some(m)).is_err());
    for (op, x, y, products) in [
        (XVF64GER, 9, 4, None),
        (XVF32GERPP, 16, 1, None),
        (XVF32GER, 1, 1, Some(0)),
        (XVI16GER2, 4, 15, Some(4)),
        (XVBF16GER2NP, 0, 0, None),
        (XVI8GER4, 1, 1, Some(16)),
        (XVI4GER8, 15, 16, Some(255)),
    ] {
        let m = Masks { x, y, products };
        assert_eq!(ger(FULL, 0, op, 7, 62, 33, Some(m)), Err(Error::Operand));
    }
    assert!(move_acc(PPC64, 0, Move::From, 2).is_err());
    assert!(move_acc(PPC32.with_options(POWER10), 0, Move::To, 2).is_err());
}
