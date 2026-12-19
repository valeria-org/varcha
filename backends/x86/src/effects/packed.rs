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
use super::fast::{
    MODIFIERS, is_simd0f_fast, simd0f_reads_dst, vector_is_move, vector_is_zero_idiom,
};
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
/// INT3 (dynamic stack and unknown registers and memory).
pub(crate) const IMPLICIT_INT3: u8 = 5;

/// The template of one fast rule.
/// The explicit masks apply to all operands, `(1 << n) - 1` (except fixed `reads == 2`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Rule {
    pub(crate) read: u32,
    pub(crate) written: u32,
    pub(crate) cleared: u32,
    pub(crate) set: u32,
    pub(crate) undefined: u32,
    pub(crate) reads: u8,
    pub(crate) writes: u8,
    pub(crate) fix: u8,
    pub(crate) stack: u8,
    pub(crate) implicit: u8,
}

const S: u32 = STATUS;
const C: u32 = CF;
const P: u32 = PF;
const A: u32 = AF;
const Z: u32 = ZF;
const N: u32 = SF;
const O: u32 = OF;

// Rule identifiers. Zero is not a fast form. A rule with FIX_EQUAL or
// FIX_REGISTERS is followed by its alternative. JCC/SETCC form an aligned
// pair, and cold rules (SHIFT, INT3) sit at the top so one compare checks both.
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
const NOP: u8 = 25;
const VECTOR_MOVE: u8 = 26;
const UCOMI: u8 = 27;
const SCALAR_MOVE: u8 = 28;
const VECTOR_XOR: u8 = 30;
const JCC: u8 = 32;
const SETCC: u8 = 33;
const BT: u8 = 34;
const BT_WRITE: u8 = 35;
const BITSCAN: u8 = 36;
const POPCNT: u8 = 37;
const TZCNT: u8 = 38;
const SHIFT: u8 = 39;
const INT3: u8 = 40;
const RULE_COUNT: usize = 41;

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
        UCOMI => {
            r.writes = 0;
            r.written = C | P | Z;
            r.cleared = O | N | A;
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
        BT | BT_WRITE => {
            if id == BT {
                r.writes = 0;
            }
            r.written = C;
            r.undefined = O | N | A | P;
        }
        BITSCAN => {
            r.reads = 2;
            r.written = Z;
            r.undefined = S & !Z;
        }
        POPCNT => {
            r.reads = 2;
            r.written = Z;
            r.cleared = S & !Z;
        }
        TZCNT => {
            r.reads = 2;
            r.written = C | Z;
            r.undefined = S & !(C | Z);
        }
        INT3 => {
            r.writes = 0;
            r.read = S | IF | DF | AC;
            r.cleared = IF;
            r.implicit = IMPLICIT_INT3;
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
        0x90 | 0x10b => (NOP, g == none),
        0x11f if g == 0 => (NOP, true),
        0xc0 | 0xc1 | 0xd0..=0xd3 => (SHIFT, g < 8),
        0xcc => (INT3, g == none),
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
        0x1a3 => (BT, g == none),
        0x1ab | 0x1b3 | 0x1bb => (BT_WRITE, g == none),
        0x1ba if g >= 4 && g < 8 => (if g == 4 { BT } else { BT_WRITE }, true),
        0x1bc | 0x1bd => (BITSCAN, g == none),
        0x1c8 => (NOT, g == none),
        forms::POP_COUNT => (POPCNT, g == none),
        forms::TRAILING | forms::LEADING => (TZCNT, g == none),
        0x200..=0x2ff
            if vector::is_vector(op) && vector::basic_recipe(op, g, 16, false).is_ok() =>
        {
            let id = if matches!(op, 0x22e | 0x22f) {
                UCOMI
            } else if vector_is_zero_idiom(op) {
                VECTOR_XOR
            } else if matches!(op, 0x210 | 0x211) && g >= 2 {
                SCALAR_MOVE
            } else if vector_is_move(op, g) {
                VECTOR_MOVE
            } else {
                NOT
            };
            (id, true)
        }
        0x200..=0x2ff if is_simd0f_fast(op, g) => (
            if simd0f_reads_dst(op) {
                NOT
            } else {
                VECTOR_MOVE
            },
            true,
        ),
        _ => (0, false),
    };
    if id == 0 {
        return 0;
    }
    let vector = op >= 0x200 && !matches!(op, forms::POP_COUNT | forms::TRAILING | forms::LEADING);
    id | if usage { USAGE } else { 0 } | if vector { VECTOR } else { 0 }
}

static INDEX: [u8; 0x3000] = {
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
    let scalar_mask = if op == 0x11f { 0x0114u32 } else { 0x0116u32 };
    let e = INDEX[(op as usize) << 4 | ((code >> 10) & 15) as usize];
    let tag = (code >> 14) & 15;
    let subop0 = (code >> 27) & 7 == 0;
    if e & VECTOR != 0 {
        if tag != 3 {
            return 0;
        }
        if subop0 { e } else { e & !USAGE }
    } else if ((scalar_mask >> tag) & 1) != 0 && subop0 {
        e
    } else {
        e & !USAGE
    }
}

/// Fast `usage` entry: nonzero iff `select(code, modifiers) & USAGE != 0`,
/// computed without branching on the vector bit.
#[inline(always)]
pub(crate) fn select_usage(code: u32, modifiers: u64) -> u8 {
    let op = code & 0xf800_03ff;
    if op >= 0x300 || modifiers & !MODIFIERS != 0 {
        return 0;
    }
    let scalar_mask = if op == 0x11f { 0x0114u32 } else { 0x0116u32 };
    let e = INDEX[(op as usize) << 4 | ((code >> 10) & 15) as usize];
    let tag = (code >> 14) & 15;
    let mask = if e & VECTOR != 0 {
        0x0008u32
    } else {
        scalar_mask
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

static EFFECTS: [[Row; 4]; 64] = {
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
            let mut reads = if r.reads == 2 { 2 } else { all & r.reads };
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
                read: r.read,
                written: r.written,
                cleared: r.cleared,
                set: r.set,
                undefined: r.undefined,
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
pub(crate) fn effects_inst(
    e: u8,
    i: &Inst,
    n: usize,
    mode: u32,
    cl: Option<u8>,
) -> (Effects, u8, u8) {
    let base_id = (e & ID) as usize;
    let both = (i.raw_kinds() & 0o77) == 0o11;
    let same = both & (i.raw_slot(0) == i.raw_slot(1));
    let is_eq = ((FIX_EQUAL_MASK >> base_id) & 1) != 0;
    let is_reg = base_id == usize::from(SCALAR_MOVE);
    let id = (base_id + usize::from((is_eq & same) | (is_reg & both))) & 63;
    let t = &EFFECTS[id][n & 3];
    if base_id >= usize::from(SHIFT) {
        return cold_effects(base_id, t, i, n, mode, cl);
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
fn cold_effects(
    base_id: usize,
    t: &Row,
    i: &Inst,
    n: usize,
    mode: u32,
    cl: Option<u8>,
) -> (Effects, u8, u8) {
    let out = if base_id == usize::from(SHIFT) {
        let mut out = Effects {
            reads: t.reads,
            writes: t.writes,
            ..Effects::default()
        };
        let code = i.code();
        let last = n.checked_sub(1).map(|k| i.operand(k));
        let g = ((code >> 10) & 15) as u8;
        shift_by(count_of(code, last, cl), width_of(code), g, &mut out);
        out
    } else {
        Effects {
            read: t.read,
            cleared: t.cleared | if mode == 16 { AC } else { 0 },
            reads: t.reads,
            ..Effects::default()
        }
    };
    (out, t.stack, t.implicit)
}

/// [condition_reads] by condition code pair.
const CONDITION_READS: [u16; 8] = [
    O as u16,
    C as u16,
    Z as u16,
    (C | Z) as u16,
    N as u16,
    P as u16,
    (N | O) as u16,
    (N | O | Z) as u16,
];

/// Effects of a packed record. Equals [analyze] on
/// `i.to_instruction(profile, &[])`: `profile` supplies the decoding
/// options and mode, as for the expanded record. The common integer and
/// SSE forms are computed from the packed fields. The others expand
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
    effects_inst(e, i, n, profile.mode, cl).0
}

#[cold]
#[inline(never)]
fn expanded(i: &Inst, profile: Profile, cl: Option<u8>) -> Effects {
    analyze(&i.to_instruction(profile, &[]), cl)
}

#[cfg(test)]
mod tests;
