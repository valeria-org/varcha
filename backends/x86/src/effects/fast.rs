//! Direct dispatch for the most common integer forms.
//!
//! `general` and `usage` reach a form's rule through a chain of family
//! checks and, for `usage`, a recipe lookup for its name. For the forms
//! below one table lookup selects the same rule. The kinds are derived from
//! the opcode key alone. Every rule calls or repeats the general arm, and
//! the unit tests compare both paths on every form representative and on
//! operand, prefix, mode and stack-width variants.
use super::*;

/// Modifiers that leave the selected rule unchanged. Instructions with any
/// other modifier, such as APX, EVEX or a writemask, take the general path.
pub(crate) const MODIFIERS: u64 = LOCK
    | ADDR_OVERRIDE
    | REL_IP_OVERRIDE
    | SEGMENT_MASK
    | HINT_F2
    | HINT_F3
    | HINT_66
    | INVALID_LOCK
    | INVALID_ENCODING;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum Kind {
    None,
    /// ADD, OR, ADC, SBB, AND, SUB, XOR and CMP in the primary map.
    Alu,
    /// Group 1 with an immediate.
    Group1,
    /// TEST with a register or immediate source.
    Test,
    /// MOV, MOVSXD, MOVZX and MOVSX.
    Move,
    Lea,
    Pop,
    /// INC and DEC with an embedded register.
    Step,
    /// Two- and three-operand IMUL.
    Product,
    /// Group 3: TEST, NOT, NEG, MUL, IMUL, DIV and IDIV.
    Group3,
    /// Group 4 and 5: INC, DEC, near CALL and JMP, PUSH.
    Group5,
    Shift,
    /// Jcc, CMOVcc and SETcc.
    Condition,
    Nop,
    /// PUSH, CALL, JMP, RET, CBW and CWD forms without flag effects.
    Plain,
    /// MOVUPS, MOVUPD, MOVSS, MOVSD, MOVAPS and MOVAPD without VEX.
    VectorMove,
    /// XORPS and XORPD without VEX.
    VectorXor,
}

const fn kind(op: u16) -> Kind {
    match op {
        0x06 | 0x07 | 0x0e | 0x0f | 0x16 | 0x17 | 0x1e | 0x1f | 0x26 | 0x27 | 0x2e | 0x2f
        | 0x36 | 0x37 | 0x3e | 0x3f => Kind::None,
        0..=0x3d if op & 7 < 6 => Kind::Alu,
        0x40 | 0x48 => Kind::Step,
        0x50 | 0x68 | 0x6a | 0x98 | 0x99 | 0xc2 | 0xc3 | 0xe8 | 0xe9 | 0xeb => Kind::Plain,
        0x58 => Kind::Pop,
        0x63 | 0x88..=0x8b | 0xb0 | 0xb8 | 0xc6 | 0xc7 | 0x1b6 | 0x1b7 | 0x1be | 0x1bf => {
            Kind::Move
        }
        0x69 | 0x6b | 0x1af => Kind::Product,
        0x70..=0x7f | 0x140..=0x14f | 0x180..=0x18f | 0x190..=0x19f => Kind::Condition,
        0x80 | 0x81 | 0x83 => Kind::Group1,
        0x84 | 0x85 | 0xa8 | 0xa9 => Kind::Test,
        0x8d => Kind::Lea,
        0x90 => Kind::Nop,
        0xc0 | 0xc1 | 0xd0..=0xd3 => Kind::Shift,
        0xf6 | 0xf7 => Kind::Group3,
        0xfe | 0xff => Kind::Group5,
        0x210 | 0x211 | 0x228 | 0x229 => Kind::VectorMove,
        0x257 => Kind::VectorXor,
        _ => Kind::None,
    }
}

const KINDS: [Kind; 0x300] = {
    let mut t = [Kind::None; 0x300];
    let mut op = 0;
    while op < 0x300 {
        t[op] = kind(op as u16);
        op += 1;
    }
    t
};

/// The fast kind of an instruction, or `Kind::None`. Group 0xC6/0xC7 is
/// fast only for MOV (/0), not XABORT or XBEGIN. The 8-byte width of a
/// 0F map vector opcode selects MMX rules, which stay general.
#[inline]
pub(crate) fn select(i: &Instruction<'_>) -> Kind {
    let op = forms::key(i.code);
    if op >= 0x300 || i.modifiers & !MODIFIERS != 0 {
        return Kind::None;
    }
    let k = KINDS[op as usize];
    match k {
        Kind::Move if matches!(op, 0xc6 | 0xc7) && (i.code >> 10) & 15 != 0 => Kind::None,
        Kind::VectorMove | Kind::VectorXor if (i.code >> 14) & 15 != 3 => Kind::None,
        _ => k,
    }
}

/// The fast kind of an instruction whose form ID names a recipe, so that
/// `usage` can skip the recipe lookup. `forms::form` accepts these opcode
/// keys with any address size, sub-operation and fast modifier when the
/// group and width below hold. None of their names is special to `usage`.
/// An empty mnemonic, which `usage` resolves from the recipe, is excluded.
#[inline]
pub(crate) fn recipe(i: &Instruction<'_>) -> Kind {
    let k = select(i);
    let g = (i.code >> 10) & 15;
    let grouped = match k {
        // A NOP memory operand is an address only, by name.
        Kind::None | Kind::Nop => return Kind::None,
        Kind::Group1 | Kind::Shift | Kind::Group3 => g < 8,
        Kind::VectorMove => {
            g < if forms::key(i.code) & 0xf0 == 0x10 {
                4
            } else {
                2
            }
        }
        Kind::VectorXor => g < 2,
        Kind::Group5 => g < if forms::key(i.code) == 0xfe { 2 } else { 7 },
        Kind::Move if matches!(forms::key(i.code), 0xc6 | 0xc7) => g == 0,
        _ => g == u32::from(forms::NONE),
    };
    let sized = match k {
        Kind::VectorMove | Kind::VectorXor => true,
        _ => matches!((i.code >> 14) & 15, 1 | 2 | 4 | 8),
    };
    if grouped && sized && !i.mnemonic.is_empty() {
        k
    } else {
        Kind::None
    }
}

/// The result of `general` for a fast form, otherwise `None`.
#[inline]
pub(super) fn analyze(i: &Instruction<'_>, cl: Option<u8>) -> Option<Effects> {
    let k = select(i);
    if k == Kind::None {
        return None;
    }
    Some(effects(i, k, cl))
}

/// The arm of `general` for kind `k`. The instruction has no NDD, NF or
/// EVEX modifier, so the initial masks and the final NF step are trivial.
pub(crate) fn effects(i: &Instruction<'_>, k: Kind, cl: Option<u8>) -> Effects {
    let op = forms::key(i.code);
    let g = ((i.code >> 10) & 15) as u8;
    let n = i.operands().len();
    let all = (1u8 << n) - 1;
    let mut e = Effects {
        reads: all,
        writes: all & 1,
        ..Effects::default()
    };
    match k {
        Kind::Alu => alu(i, &mut e, (op >> 3) as u8, false),
        Kind::Group1 => alu(i, &mut e, g, false),
        Kind::Test => alu(i, &mut e, 4, true),
        Kind::Move => e.reads &= !1,
        Kind::Lea => e.reads = 0,
        Kind::Pop => {
            e.reads = 0;
            e.writes = all;
        }
        Kind::Step => e.written = STATUS & !CF,
        Kind::Product => product(&mut e, n),
        Kind::Group3 => match g {
            0 | 1 => alu(i, &mut e, 4, true),
            2 => {}
            3 => e.written = STATUS,
            4 | 5 => product(&mut e, n),
            6 | 7 => {
                e.writes = 0;
                e.undefined = STATUS
            }
            _ => e.writes = 0,
        },
        Kind::Group5 => match g {
            0 | 1 => e.written = STATUS & !CF,
            _ => e.writes = 0,
        },
        Kind::Shift => shift(i, cl, g, &mut e),
        Kind::Condition => {
            e.read = condition_reads(op as u8);
            if matches!(op, 0x190..=0x19f) {
                e.reads = 0
            }
            if i.flow == Flow::Conditional {
                e.writes = 0
            }
        }
        Kind::Nop => {
            e.reads = 0;
            e.writes = 0
        }
        Kind::Plain | Kind::None => e.writes = 0,
        // The 0F vector arm. g holds the mandatory prefix.
        Kind::VectorMove => {
            let scalar_registers = matches!(op, 0x210 | 0x211)
                && g >= 2
                && matches!(
                    (i.operands[0], i.operands[1]),
                    (Operand::Reg(_), Operand::Reg(_))
                );
            if !scalar_registers {
                e.reads &= !1
            }
        }
        Kind::VectorXor => {
            if equal_registers(i, 0) {
                e.reads = 0
            }
        }
    }
    e
}

/// The operation name `explicit_delta` tests, for a fast form: MOV, INC,
/// DEC, LEA, ADD or SUB. Empty for any other fast form.
pub(crate) fn delta_name(op: u16, g: u8) -> &'static str {
    let alu = |n: u8| match n {
        0 => "add",
        5 => "sub",
        _ => "",
    };
    match (KINDS[op as usize], op, g) {
        (Kind::Alu, ..) => alu((op >> 3) as u8),
        (Kind::Group1, _, g) => alu(g),
        (Kind::Move, 0x88..=0x8b | 0xb0 | 0xb8 | 0xc6 | 0xc7, _) => "mov",
        (Kind::Lea, ..) => "lea",
        (Kind::Step, 0x40, _) | (Kind::Group5, _, 0) => "inc",
        (Kind::Step, 0x48, _) | (Kind::Group5, _, 1) => "dec",
        _ => "",
    }
}

#[cfg(test)]
pub(crate) mod tests;
