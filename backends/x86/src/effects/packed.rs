//! Effects of the packed [`Inst`] record without expanding it.
//!
//! The forms of [`fast`] take their rule from two compile-time tables. The
//! index maps the opcode key and group to a rule and to the conditions of
//! the fast `usage` visit. Each rule is a template of the result of
//! `general`: the flag masks and the explicit read and write masks relative
//! to the operand count, with one operand-dependent fix. Zero idioms and
//! the scalar register moves select the next rule. Shifts, conditions and
//! the product forms adjust the template. Every other form expands the
//! record and takes the general rules, so the result always equals the
//! query on `Inst::to_instruction`. The unit tests compare both on every
//! fast form representative and variant, and the effects digest compares
//! them on every decoded record.
use super::fast::MODIFIERS;
use super::*;

/// No operand-dependent adjustment.
pub(crate) const FIX_NONE: u8 = 0;
/// The next rule applies when operands 0 and 1 are the same register.
pub(crate) const FIX_EQUAL: u8 = 1;
/// The next rule applies when operands 0 and 1 are both registers.
pub(crate) const FIX_REGISTERS: u8 = 2;
/// The flags follow the count of [`shift_by`].
pub(crate) const FIX_SHIFT: u8 = 3;
/// The condition code selects the flags read. A conditional branch writes
/// no operand.
pub(crate) const FIX_CONDITION: u8 = 4;
/// One operand writes none, and three read only the sources.
pub(crate) const FIX_PRODUCT: u8 = 5;

/// Stack uses of the fast `usage` visit.
pub(crate) const STACK_NONE: u8 = 0;
pub(crate) const STACK_PUSH: u8 = 1;
pub(crate) const STACK_POP: u8 = 2;

/// Implicit register uses of the fast `usage` visit.
pub(crate) const IMPLICIT_NONE: u8 = 0;
/// CBW, CWDE and CDQE.
pub(crate) const IMPLICIT_WIDEN: u8 = 1;
/// CWD, CDQ and CQO.
pub(crate) const IMPLICIT_SPLIT: u8 = 2;
/// One-operand MUL and IMUL.
pub(crate) const IMPLICIT_MULTIPLY: u8 = 3;
/// DIV and IDIV.
pub(crate) const IMPLICIT_DIVIDE: u8 = 4;

/// The template of one fast rule. Flag masks hold RFLAGS bits 0 to 15.
/// The explicit masks apply to all operands, `(1 << n) - 1`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Rule {
    pub(crate) read: u16,
    pub(crate) written: u16,
    pub(crate) cleared: u16,
    pub(crate) set: u16,
    pub(crate) undefined: u16,
    pub(crate) reads: u8,
    pub(crate) writes: u8,
    pub(crate) fix: u8,
    pub(crate) stack: u8,
    pub(crate) implicit: u8,
}

const S: u16 = STATUS as u16;
const C: u16 = CF as u16;
const P: u16 = PF as u16;
const A: u16 = AF as u16;
const Z: u16 = ZF as u16;
const N: u16 = SF as u16;
const O: u16 = OF as u16;

// Rule identifiers. Zero is not a fast form. A rule with FIX_EQUAL or
// FIX_REGISTERS is followed by its alternative.
const ADD: u8 = 1;
const LOGIC: u8 = 2;
const CARRY: u8 = 3;
const SUB: u8 = 4;
const XOR: u8 = 6;
const CMP: u8 = 8;
const TEST: u8 = 10;
const MOVE: u8 = 11;
const LEA: u8 = 12;
const POP: u8 = 13;
const STEP: u8 = 14;
const PRODUCT: u8 = 15;
const MULTIPLY: u8 = 16;
const NOT: u8 = 17;
const NEG: u8 = 18;
const DIVIDE: u8 = 19;
const PLAIN: u8 = 20;
const PUSH: u8 = 21;
const RET: u8 = 22;
const WIDEN: u8 = 23;
const SPLIT: u8 = 24;
const SHIFT: u8 = 25;
const NOP: u8 = 26;
const VECTOR_MOVE: u8 = 27;
const SCALAR_MOVE: u8 = 28;
const VECTOR_XOR: u8 = 30;
const JCC: u8 = 32;
const SETCC: u8 = 33;
const RULE_COUNT: usize = 34;

/// Index bit: the fast `usage` visit applies, given a size condition.
pub(crate) const USAGE: u8 = 0x80;
/// Index bit: a 0F vector form, fast only with a 16-byte size tag.
pub(crate) const VECTOR: u8 = 0x40;
const ID: u8 = 0x3f;

const fn rule(id: u8) -> Rule {
    let mut r = Rule {
        read: 0,
        written: 0,
        cleared: 0,
        set: 0,
        undefined: 0,
        reads: 0xff,
        writes: 1,
        fix: FIX_NONE,
        stack: STACK_NONE,
        implicit: IMPLICIT_NONE,
    };
    // The arms repeat `alu`, `product`, the group arms of `fast::effects`
    // and the general arms they call.
    match id {
        ADD => r.written = S,
        LOGIC | XOR | TEST => {
            r.cleared = C | O;
            r.undefined = A;
            r.written = N | Z | P;
            if id == TEST {
                r.writes = 0;
            }
            if id == XOR {
                r.fix = FIX_EQUAL;
            }
        }
        7 => {
            // XOR of a register with itself.
            r.reads = 0;
            r.cleared = C | O | N;
            r.undefined = A;
            r.set = Z | P;
        }
        CARRY => {
            r.read = C;
            r.written = S;
        }
        SUB | CMP => {
            r.written = S;
            r.fix = FIX_EQUAL;
            if id == CMP {
                r.writes = 0;
            }
        }
        5 | 9 => {
            // SUB and CMP of a register with itself.
            if id == 5 {
                r.reads = 0;
            } else {
                r.writes = 0;
            }
            r.cleared = N | O | A | C;
            r.set = P | Z;
        }
        MOVE | VECTOR_MOVE => r.reads = 0xfe,
        LEA => r.reads = 0,
        POP => {
            r.reads = 0;
            r.writes = 0xff;
            r.stack = STACK_POP;
        }
        STEP => r.written = S & !C,
        PRODUCT | MULTIPLY => {
            r.written = C | O;
            r.undefined = S & !(C | O);
            r.fix = FIX_PRODUCT;
            if id == MULTIPLY {
                r.implicit = IMPLICIT_MULTIPLY;
            }
        }
        NOT => {}
        NEG => r.written = S,
        DIVIDE => {
            r.writes = 0;
            r.undefined = S;
            r.implicit = IMPLICIT_DIVIDE;
        }
        PLAIN | PUSH | RET | WIDEN | SPLIT => {
            r.writes = 0;
            r.stack = match id {
                PUSH => STACK_PUSH,
                RET => STACK_POP,
                _ => STACK_NONE,
            };
            r.implicit = match id {
                WIDEN => IMPLICIT_WIDEN,
                SPLIT => IMPLICIT_SPLIT,
                _ => IMPLICIT_NONE,
            };
        }
        SHIFT => r.fix = FIX_SHIFT,
        NOP => {
            r.reads = 0;
            r.writes = 0;
        }
        SCALAR_MOVE => {
            r.reads = 0xfe;
            r.fix = FIX_REGISTERS;
        }
        // Legacy scalar register moves retain the old upper lanes.
        29 => {}
        VECTOR_XOR => r.fix = FIX_EQUAL,
        31 => r.reads = 0,
        JCC => r.fix = FIX_CONDITION,
        SETCC => {
            r.reads = 0;
            r.fix = FIX_CONDITION;
        }
        _ => {}
    }
    r
}

// Padded to 64 entries so `(e & ID)` and `(id + 1) & 63` need no bounds checks.
pub(crate) const RULES: [Rule; 64] = {
    let mut t = [rule(0); 64];
    let mut id = 0;
    while id < RULE_COUNT {
        t[id] = rule(id as u8);
        id += 1;
    }
    t
};

const fn alu(group: u8) -> u8 {
    match group {
        1 | 4 => LOGIC,
        2 | 3 => CARRY,
        5 => SUB,
        6 => XOR,
        7 => CMP,
        _ => ADD,
    }
}

/// The rule of opcode key `op` and group `g`, as `fast::kind` and the
/// group arms of `fast::effects` select it, with the index bits.
const fn entry(op: u16, g: u8) -> u8 {
    let none = super::forms::NONE;
    let (id, usage) = match op {
        0x06 | 0x07 | 0x0e | 0x0f | 0x16 | 0x17 | 0x1e | 0x1f | 0x26 | 0x27 | 0x2e | 0x2f
        | 0x36 | 0x37 | 0x3e | 0x3f => (0, false),
        0..=0x3d if op & 7 < 6 => (alu((op >> 3) as u8), g == none),
        0x40 | 0x48 => (STEP, g == none),
        0x50 | 0x68 | 0x6a | 0xe8 => (PUSH, g == none),
        0x98 => (WIDEN, g == none),
        0x99 => (SPLIT, g == none),
        0xc2 | 0xc3 => (RET, g == none),
        0xe9 | 0xeb => (PLAIN, g == none),
        0x58 => (POP, g == none),
        0xc6 | 0xc7 if g != 0 => (0, false),
        0x63 | 0x88..=0x8b | 0xb0 | 0xb8 | 0xc6 | 0xc7 | 0x1b6 | 0x1b7 | 0x1be | 0x1bf => (
            MOVE,
            if op == 0xc6 || op == 0xc7 {
                g == 0
            } else {
                g == none
            },
        ),
        0x69 | 0x6b | 0x1af => (PRODUCT, g == none),
        0x70..=0x7f | 0x140..=0x14f | 0x180..=0x18f => (JCC, g == none),
        0x190..=0x19f => (SETCC, g == none),
        0x80 | 0x81 | 0x83 => (alu(g), g < 8),
        0x84 | 0x85 | 0xa8 | 0xa9 => (TEST, g == none),
        0x8d => (LEA, g == none),
        // A NOP memory operand is an address only, by name.
        0x90 => (NOP, false),
        0xc0 | 0xc1 | 0xd0..=0xd3 => (SHIFT, g < 8),
        0xf6 | 0xf7 => (
            match g {
                0 | 1 => TEST,
                2 => NOT,
                3 => NEG,
                4 | 5 => MULTIPLY,
                6 | 7 => DIVIDE,
                _ => PLAIN,
            },
            g < 8,
        ),
        // Far CALL and JMP (FF /3 and /5) take the general visit.
        0xfe | 0xff => (
            match g {
                0 | 1 => STEP,
                2 | 6 if op == 0xff => PUSH,
                _ => PLAIN,
            },
            if op == 0xfe {
                g < 2
            } else {
                g < 7 && g != 3 && g != 5
            },
        ),
        0x210 | 0x211 => (if g >= 2 { SCALAR_MOVE } else { VECTOR_MOVE }, g < 4),
        0x228 | 0x229 => (VECTOR_MOVE, g < 2),
        0x257 => (VECTOR_XOR, g < 2),
        _ => (0, false),
    };
    if id == 0 {
        return 0;
    }
    let vector = matches!(op, 0x210 | 0x211 | 0x228 | 0x229 | 0x257);
    id | if usage { USAGE } else { 0 } | if vector { VECTOR } else { 0 }
}

const INDEX: [u8; 0x3000] = {
    let mut t = [0u8; 0x3000];
    let mut k = 0;
    while k < 0x3000 {
        t[k] = entry((k >> 4) as u16, (k & 15) as u8);
        k += 1;
    }
    t
};

/// The index entry of a form: zero when the general rules apply, else the
/// rule in the low bits with [USAGE] when the fast `usage` visit applies.
/// Equals `fast::select` for the rule and `fast::recipe` for [USAGE].
#[inline(always)]
pub(crate) fn select(code: u32, modifiers: u64) -> u8 {
    let op = code & 0xc000_03ff;
    if op >= 0x300 || modifiers & !MODIFIERS != 0 {
        return 0;
    }
    let e = INDEX[(op as usize) << 4 | ((code >> 10) & 15) as usize];
    let tag = (code >> 14) & 15;
    if e & VECTOR != 0 {
        if tag != 3 {
            return 0;
        }
        e
    } else if matches!(tag, 1 | 2 | 4 | 8) {
        e
    } else {
        e & !USAGE
    }
}

/// Fast `usage` entry: nonzero iff `select(code, modifiers) & USAGE != 0`,
/// computed without branching on the vector bit.
#[inline(always)]
pub(crate) fn select_usage(code: u32, modifiers: u64) -> u8 {
    let op = code & 0xc000_03ff;
    if op >= 0x300 || modifiers & !MODIFIERS != 0 {
        return 0;
    }
    let e = INDEX[(op as usize) << 4 | ((code >> 10) & 15) as usize];
    let tag = (code >> 14) & 15;
    let mask = if e & VECTOR != 0 {
        0x0008u32
    } else {
        0x0116u32
    };
    let ok = ((e & USAGE) != 0) & (((mask >> tag) & 1) != 0);
    if ok { e } else { 0 }
}

/// Pre-baked effects and visit tags for one `(rule, operand_count)` pair.
/// 24 bytes (padded to 32) so `[id][n]` is a pure shift and carries `stack`
/// and `implicit` in the same cache line, with `FIX_PRODUCT` resolved.
#[derive(Clone, Copy)]
#[repr(align(32))]
pub(crate) struct Row {
    pub(crate) read: u32,
    pub(crate) written: u32,
    pub(crate) cleared: u32,
    pub(crate) set: u32,
    pub(crate) undefined: u32,
    pub(crate) reads: u8,
    pub(crate) writes: u8,
    pub(crate) stack: u8,
    pub(crate) implicit: u8,
}

const EFFECTS: [[Row; 4]; 64] = {
    let empty = Row {
        read: 0,
        written: 0,
        cleared: 0,
        set: 0,
        undefined: 0,
        reads: 0,
        writes: 0,
        stack: STACK_NONE,
        implicit: IMPLICIT_NONE,
    };
    let mut t = [[empty; 4]; 64];
    let mut id = 0;
    while id < RULE_COUNT {
        let r = RULES[id];
        let mut n = 0;
        while n < 4 {
            let all = (1u8 << n) - 1;
            let mut reads = all & r.reads;
            let mut writes = all & r.writes;
            if r.fix == FIX_PRODUCT {
                if n == 1 {
                    writes = 0;
                }
                if n == 3 {
                    reads = 6;
                }
            }
            t[id][n] = Row {
                read: r.read as u32,
                written: r.written as u32,
                cleared: r.cleared as u32,
                set: r.set as u32,
                undefined: r.undefined as u32,
                reads,
                writes,
                stack: r.stack,
                implicit: r.implicit,
            };
            n += 1;
        }
        id += 1;
    }
    t
};

/// Bitmask of rule IDs whose `fix` is `FIX_EQUAL`.
const FIX_EQUAL_MASK: u64 = {
    let mut m = 0u64;
    let mut id = 0;
    while id < RULE_COUNT {
        if RULES[id].fix == FIX_EQUAL {
            m |= 1u64 << id;
        }
        id += 1;
    }
    m
};

/// The effects of fast entry `e` on a packed record with `n` operands (at most
/// three), together with the rule's stack and implicit-use tags. Every
/// adjustment except the rare shift rule is branchless and avoids any serial
/// `RULES` load before `EFFECTS`.
#[inline(always)]
pub(crate) fn effects_inst(e: u8, i: &Inst, n: usize, cl: Option<u8>) -> (Effects, u8, u8) {
    let base_id = (e & ID) as usize;
    let both = (i.raw_kinds() & 0o77) == 0o11;
    let same = both & (i.raw_slot(0) == i.raw_slot(1));
    let is_eq = ((FIX_EQUAL_MASK >> base_id) & 1) != 0;
    let is_reg = base_id == usize::from(SCALAR_MOVE);
    let id = (base_id + usize::from((is_eq & same) | (is_reg & both))) & 63;
    let t = &EFFECTS[id][n & 3];
    if base_id == usize::from(SHIFT) {
        return (shift_inst(t.reads, t.writes, i, n, cl), t.stack, t.implicit);
    }
    let is_cond = (base_id & !1) == usize::from(JCC);
    let cond_read = u32::from(CONDITION_READS[((i.code() & 15) >> 1) as usize]);
    let read = if is_cond { cond_read } else { t.read };
    let writes = if is_cond & (i.flow() == Flow::Conditional) {
        0
    } else {
        t.writes
    };
    (
        Effects {
            read,
            written: t.written,
            cleared: t.cleared,
            set: t.set,
            undefined: t.undefined,
            reads: t.reads,
            writes,
            pop: None,
            push: None,
        },
        t.stack,
        t.implicit,
    )
}

#[cold]
#[inline(never)]
fn shift_inst(reads: u8, writes: u8, i: &Inst, n: usize, cl: Option<u8>) -> Effects {
    let mut out = Effects {
        reads,
        writes,
        ..Effects::default()
    };
    let code = i.code();
    let last = n.checked_sub(1).map(|k| i.operand(k));
    let g = ((code >> 10) & 15) as u8;
    shift_by(count_of(code, last, cl), width_of(code), g, &mut out);
    out
}

/// [condition_reads] by condition code pair.
const CONDITION_READS: [u16; 8] = [O, C, Z, C | Z, N, P, N | O, N | O | Z];

/// Effects of a packed record. Equals [analyze] on
/// `i.to_instruction(profile, &[])`: `profile` supplies the decoding
/// options and mode, as for the expanded record. The common integer and
/// SSE move forms are computed from the packed fields. The others expand
/// the record.
#[inline]
pub fn analyze_inst(i: &Inst, profile: Profile, cl: Option<u8>) -> Effects {
    let code = i.code();
    let e = select(code, i.modifiers());
    // The templates hold up to three operands.
    let kinds = i.raw_kinds();
    if e == 0 || kinds >= 512 {
        return expanded(i, profile, cl);
    }
    let n = usize::from(kinds & 7 != 0)
        + usize::from((kinds >> 3) & 7 != 0)
        + usize::from(kinds >> 6 != 0);
    effects_inst(e, i, n, cl).0
}

#[cold]
#[inline(never)]
fn expanded(i: &Inst, profile: Profile, cl: Option<u8>) -> Effects {
    analyze(&i.to_instruction(profile, &[]), cl)
}

#[cfg(test)]
mod tests;
