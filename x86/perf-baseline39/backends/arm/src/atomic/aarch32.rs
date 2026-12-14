//! A32 synchronization primitives and Thumb load/store exclusive, acquire
//! and release transfers. Arm DDI 0597, ID032524, A1 and T1 encodings.
use super::*;
use Size::{Byte, Half, PairWord, Word};

struct Entry {
    form: Form,
    name: &'static str,
    arm: u32,
    thumb: u32,
}

const fn op(
    name: &'static str,
    operation: Operation,
    order: Order,
    size: Size,
    arm: u32,
    thumb: u32,
) -> Entry {
    Entry {
        form: Form {
            operation,
            order,
            size,
        },
        name,
        arm,
        thumb,
    }
}

// Fields that Should Be One are included in the canonical codes. The A32
// condition field and Thumb IT state live in instruction modifiers.
static OPS: [Entry; 22] = [
    op("lda", Load, Acquire, Word, 0x0190_0c9f, 0xe8d0_0faf),
    op("ldab", Load, Acquire, Byte, 0x01d0_0c9f, 0xe8d0_0f8f),
    op("ldah", Load, Acquire, Half, 0x01f0_0c9f, 0xe8d0_0f9f),
    op("stl", Store, Release, Word, 0x0180_fc90, 0xe8c0_0faf),
    op("stlb", Store, Release, Byte, 0x01c0_fc90, 0xe8c0_0f8f),
    op("stlh", Store, Release, Half, 0x01e0_fc90, 0xe8c0_0f9f),
    op(
        "ldrex",
        LoadExclusive,
        Relaxed,
        Word,
        0x0190_0f9f,
        0xe850_0f00,
    ),
    op(
        "ldrexb",
        LoadExclusive,
        Relaxed,
        Byte,
        0x01d0_0f9f,
        0xe8d0_0f4f,
    ),
    op(
        "ldrexh",
        LoadExclusive,
        Relaxed,
        Half,
        0x01f0_0f9f,
        0xe8d0_0f5f,
    ),
    op(
        "ldrexd",
        LoadExclusive,
        Relaxed,
        PairWord,
        0x01b0_0f9f,
        0xe8d0_007f,
    ),
    op(
        "strex",
        StoreExclusive,
        Relaxed,
        Word,
        0x0180_0f90,
        0xe840_0000,
    ),
    op(
        "strexb",
        StoreExclusive,
        Relaxed,
        Byte,
        0x01c0_0f90,
        0xe8c0_0f40,
    ),
    op(
        "strexh",
        StoreExclusive,
        Relaxed,
        Half,
        0x01e0_0f90,
        0xe8c0_0f50,
    ),
    op(
        "strexd",
        StoreExclusive,
        Relaxed,
        PairWord,
        0x01a0_0f90,
        0xe8c0_0070,
    ),
    op(
        "ldaex",
        LoadExclusive,
        Acquire,
        Word,
        0x0190_0e9f,
        0xe8d0_0fef,
    ),
    op(
        "ldaexb",
        LoadExclusive,
        Acquire,
        Byte,
        0x01d0_0e9f,
        0xe8d0_0fcf,
    ),
    op(
        "ldaexh",
        LoadExclusive,
        Acquire,
        Half,
        0x01f0_0e9f,
        0xe8d0_0fdf,
    ),
    op(
        "ldaexd",
        LoadExclusive,
        Acquire,
        PairWord,
        0x01b0_0e9f,
        0xe8d0_00ff,
    ),
    op(
        "stlex",
        StoreExclusive,
        Release,
        Word,
        0x0180_0e90,
        0xe8c0_0fe0,
    ),
    op(
        "stlexb",
        StoreExclusive,
        Release,
        Byte,
        0x01c0_0e90,
        0xe8c0_0fc0,
    ),
    op(
        "stlexh",
        StoreExclusive,
        Release,
        Half,
        0x01e0_0e90,
        0xe8c0_0fd0,
    ),
    op(
        "stlexd",
        StoreExclusive,
        Release,
        PairWord,
        0x01a0_0e90,
        0xe8c0_00f0,
    ),
];

impl Entry {
    fn code(&self, mode: u32) -> u32 {
        if mode == 32 { self.arm } else { self.thumb }
    }
}

pub(super) fn code(f: Form, mode: u32) -> Result<u32> {
    let entry = OPS.iter().find(|e| e.form == f).ok_or(Error::Operand)?;
    Ok(entry.code(mode))
}

pub(super) fn form(i: &Instruction<'_>) -> Option<Form> {
    OPS.iter()
        .find(|e| e.code(i.profile.mode) == i.code)
        .map(|e| e.form)
}

pub(crate) fn matches_arm(w: u32) -> bool {
    w & 0xff80_00f0 == 0x0180_0090
}

pub(crate) fn matches_thumb(w: u32) -> bool {
    // Leave table branches and the adjacent wide load/store space alone.
    w & 0xffe0_0000 == 0xe840_0000 || w & 0xffe0_0000 == 0xe8c0_0000 && w & 0xc0 != 0
}

fn has_offset(f: Form) -> bool {
    f.size == Word && f.order == Relaxed
}

fn allowed(p: Profile, f: Form) -> bool {
    p.options & M_PROFILE == 0 || f.size != PairWord
}

pub(super) fn constrained(i: &Instruction<'_>, f: Form) -> bool {
    let [a, b, c, ..] = i.operands;
    // R13 is allowed in Armv8-A, but only as Rn for these Armv8-M
    // transfers. Status and base aliasing uses the same register bank.
    if i.modifiers & ATOMIC_SBO != 0
        || i.operands().iter().any(|op| match op {
            Reg(r) => *r == 15 || *r == 13 && i.profile.options & M_PROFILE != 0,
            Mem(m) => m.base == 15 || f.operation == StoreExclusive && a == Reg(m.base),
            _ => false,
        })
    {
        return true;
    }
    let status = f.operation == StoreExclusive;
    let first = if status { b } else { a };
    status && (a == b || f.size == PairWord && a == c)
        || f.size == PairWord
            && (!status && a == b
                || i.profile.mode == 32 && matches!(first, Reg(t) if t & 1 != 0 || t >= 14))
}

pub(crate) fn decode(i: &mut Instruction<'_>, word: u32) -> Result<()> {
    let p = i.profile;
    let arm = p.mode == 32;
    let mask = if arm {
        0x0ff0_03f0
    } else if word & 0x0080_0000 == 0 {
        // With Rt=15 the Armv8-M space includes TT, TTA, TTT and TTAT.
        if p.options & M_PROFILE != 0 && word & 0xfff0_f000 == 0xe840_f000 {
            return Err(Error::Unsupported);
        }
        0xfff0_0000
    } else {
        0xfff0_00f0
    };
    let entry = OPS
        .iter()
        .find(|e| e.code(p.mode) & mask == word & mask)
        .ok_or(Error::Unsupported)?;
    let f = entry.form;
    let code = entry.code(p.mode);
    let load = matches!(f.operation, Load | LoadExclusive);
    let n = (word >> 16 & 15) as u16;
    let high = (word >> 12 & 15) as u16;
    let middle = (word >> 8 & 15) as u16;
    let low = (word & 15) as u16;
    let t = if arm && !load { low } else { high };
    let status = Reg(if arm {
        high
    } else if has_offset(f) {
        middle
    } else {
        low
    });
    let off = if !arm && has_offset(f) {
        i64::from(word & 255) * 4
    } else {
        0
    };
    if code & word != code {
        i.modifiers |= ATOMIC_SBO;
    }
    let name = entry.name;
    if f.size == PairWord {
        // R15 as an A32 pair start has no representable successor.
        if arm && t == 15 {
            return Err(Error::Invalid);
        }
        let second = Reg(if arm { t + 1 } else { middle });
        let mem = Mem(memory(n, 0, 64));
        if load {
            set(i, code, name, &[Reg(t), second, mem], 4, 3);
        } else {
            set(i, code, name, &[status, Reg(t), second, mem], 6, 9);
        }
    } else {
        let mem = Mem(memory(n, off, u16::from(f.size.bits())));
        if load {
            set(i, code, name, &[Reg(t), mem], 2, 1);
        } else if f.operation == Store {
            set(i, code, name, &[Reg(t), mem], 1, 2);
        } else {
            set(i, code, name, &[status, Reg(t), mem], 2, 5);
        }
    }
    i.available = allowed(p, f) && !constrained(i, f);
    Ok(())
}

#[cfg(feature = "encode")]
pub(crate) fn encode(i: &Instruction<'_>) -> Result<u32> {
    let f = form(i).ok_or(Error::Unsupported)?;
    if !allowed(i.profile, f) {
        return Err(Error::Profile);
    }
    if constrained(i, f) {
        return Err(Error::Operand);
    }
    let status = f.operation == StoreExclusive;
    let pair = f.size == PairWord;
    let start = usize::from(status);
    let register = |op| match op {
        Reg(id @ 0..=14) => Ok(u32::from(id)),
        _ => Err(Error::Operand),
    };
    let t = register(i.operands[start])?;
    let Mem(m) = i.operands[start + 1 + usize::from(pair)] else {
        return Err(Error::Operand);
    };
    if m.base >= 15 {
        return Err(Error::Operand);
    }
    let mut word = i.code | u32::from(m.base) << 16;
    if i.profile.mode == 32 {
        let cond = u32::from(condition(i).unwrap_or(14));
        word |= cond << 28;
        if matches!(f.operation, Load | LoadExclusive) {
            word |= t << 12;
        } else {
            word |= t;
            if status {
                word |= register(i.operands[0])? << 12;
            }
        }
        // The shared final decode checks the implied successor in A32 pairs.
    } else {
        word |= t << 12;
        if has_offset(f) {
            if m.displacement & 3 != 0 {
                return Err(Error::Alignment);
            }
            if !(0..=1020).contains(&m.displacement) {
                return Err(Error::Range);
            }
            word |= m.displacement as u32 >> 2;
            if status {
                word |= register(i.operands[0])? << 8;
            }
        } else {
            if status {
                word |= register(i.operands[0])?;
            }
            if pair {
                word |= register(i.operands[start + 1])? << 8;
            }
        }
    }
    Ok(word)
}
