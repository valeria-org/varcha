//! Operand-sensitive checks across encoding families that share integer effects.
use varcha_core::{Effects, Instruction, Operand};
use varcha_x86::*;

fn read(bytes: &[u8]) -> Instruction<'_> {
    decode_fields(DEFAULT, bytes, 0, true).unwrap().0
}

#[test]
fn arithmetic_immediate_and_register_forms_share_effects() {
    for group in 0..8 {
        let reg = [group << 3, 0xc8]; // AL, CL
        let acc = [(group << 3) | 4, 3]; // AL, 3
        let imm = [0x80, 0xc0 | (group << 3), 3];
        let logical = matches!(group, 1 | 4 | 6);
        let expected = Effects {
            reads: 3,
            writes: u8::from(group != 7),
            read: if matches!(group, 2 | 3) { CF } else { 0 },
            written: if logical { SF | ZF | PF } else { STATUS },
            cleared: if logical { CF | OF } else { 0 },
            undefined: if logical { AF } else { 0 },
            ..Effects::default()
        };
        for b in [&reg[..], &acc, &imm] {
            assert_eq!(read(b).effects, expected, "{b:02x?}");
        }
    }
    let test = read(&[0x84, 0xc8]).effects;
    assert_eq!(
        test,
        Effects {
            writes: 0,
            ..read(&[0x20, 0xc8]).effects
        }
    );
}

#[test]
fn register_edits_change_zero_idioms_with_and_without_apx_destinations() {
    for op in [0x29, 0x31, 0x39] {
        // SUB, XOR, CMP
        let legacy = [op, 0xca];
        let apx = [0x62, 0xf4, 0x7c, 0x18, op, 0xca];
        for b in [&legacy[..], &apx] {
            if op == 0x39 && b.len() > 2 {
                continue; // CMP has no extra destination.
            }
            let mut i = read(b);
            let first = i.operands().len() - 2;
            let source = i.operands[first];
            if first == 1 {
                i.operands[0] = source;
                assert_eq!(analyze(&i, None), i.effects);
            }
            i.operands[first] = i.operands[first + 1];
            let zero = analyze(&i, None);
            assert_eq!(zero.set, ZF | PF);
            assert_eq!(zero.written, 0);
            assert_eq!(zero.writes, u8::from(op != 0x39));
            assert_eq!(zero.undefined, if op == 0x31 { AF } else { 0 });
            i.operands[first] = source;
            assert_eq!(analyze(&i, None), i.effects);
        }
    }
}

#[test]
fn an_edited_count_only_wraps_at_the_carry_width_for_rcl_rcr() {
    for group in 0..8 {
        let raw = [0xc0, 0xc0 | (group << 3), 1];
        let mut i = read(&raw);
        i.operands[1] = Operand::Imm(9);
        let e = analyze(&i, None);
        let cl = [0xd2, raw[1]];
        assert_eq!(e, analyze(&read(&cl), Some(9)));
        assert_eq!(
            flags(&i, None).definitely_overwritten == 0,
            matches!(group, 2 | 3)
        );
        i.operands[1] = Operand::Imm(1);
        assert_eq!(analyze(&i, None), i.effects);
    }
}
