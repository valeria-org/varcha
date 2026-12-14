//! A64 literal, single and pair transfers using the FP register bank.
use super::*;
use float::FpView;
pub(super) mod structure;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Layout {
    Literal,
    Pair,
    Register,
    Scaled,
    Immediate,
}

#[inline]
fn layout(w: u32) -> Option<Layout> {
    match w >> 24 & 63 {
        0x1c => Some(Layout::Literal),
        0x2c | 0x2d => Some(Layout::Pair),
        0x3c if w & (1 << 21) == 0 => Some(Layout::Immediate),
        0x3c if w & 0x0c00 == 0x0800 => Some(Layout::Register),
        0x3d => Some(Layout::Scaled),
        _ => None,
    }
}

pub(super) fn matches(w: u32) -> bool {
    layout(w).is_some() || fp_structure(w)
}

fn writeback(mode: u32) -> u64 {
    match mode {
        1 => WRITEBACK | POST_INDEX,
        3 => WRITEBACK,
        _ => 0,
    }
}

// Use the same class and validation for the editable and compact readers.
// LSUI owns size 3 in the pair class. Structures, LRCPC3 and the adjacent
// LSFE atomic class have different addressing and extension checks.
pub(super) fn select(p: &Profile, w: u32) -> Result<Option<base::Head>> {
    let Some(form) = layout(w) else {
        return Ok(None);
    };
    let mut available = p.options & NO_FP == 0;
    let (mask, modifiers) = match form {
        Layout::Literal => {
            if w >> 30 == 3 {
                return Err(Error::Invalid);
            }
            (0xff00_0000, 0)
        }
        Layout::Pair => {
            if w >> 30 == 3 {
                return Ok(None);
            }
            // Equal load destinations are constrained unpredictable,
            // including LDNP. Preserve operands and nominal access.
            available &= w & (1 << 22) == 0 || w >> 10 & 31 != w & 31;
            (0xffc0_0000, writeback(w >> 23 & 3))
        }
        Layout::Register => {
            if w & (1 << 14) == 0 {
                return Err(Error::Invalid);
            }
            fp_size(w)?;
            (0xffe0_fc00, INDEXED)
        }
        Layout::Scaled => {
            fp_size(w)?;
            (0xffc0_0000, 0)
        }
        Layout::Immediate => {
            fp_size(w)?;
            let mode = w >> 10 & 3;
            if mode == 2 {
                return Err(Error::Invalid);
            }
            (0xffe0_0c00, writeback(mode))
        }
    };
    Ok(Some(base::Head {
        code: w & mask,
        modifiers,
        flow: Flow::Next,
        kind: base::Kind::FpTransfer,
        available,
    }))
}

pub(super) fn name(w: u32) -> &'static str {
    let load = usize::from(w & (1 << 22) != 0);
    match layout(w).expect("validated FP transfer") {
        Layout::Literal => "ldr",
        Layout::Pair if w >> 23 & 3 == 0 => ["stnp", "ldnp"][load],
        Layout::Pair => ["stp", "ldp"][load],
        Layout::Immediate if w >> 10 & 3 == 0 => ["stur", "ldur"][load],
        _ => ["str", "ldr"][load],
    }
}

pub(super) fn access(w: u32) -> (u8, u8) {
    match layout(w).expect("validated FP transfer") {
        Layout::Literal => (2, 1),
        Layout::Pair if w & (1 << 22) != 0 => (4, 3),
        Layout::Pair => (3, 4),
        _ if w & (1 << 22) != 0 => (2, 1),
        _ => (1, 2),
    }
}

pub(super) fn write_operands(w: u32, ip: u64, out: &mut [Operand<'_>; 5]) {
    let form = layout(w).expect("validated FP transfer");
    let size = match form {
        Layout::Literal | Layout::Pair => (w >> 30) + 2,
        _ => fp_size(w).expect("validated FP size"),
    };
    let view = FpView::scalar(size);
    out[0] = view.op(w);
    let base = gp(w >> 5 & 31, true, true);
    let width = 8 << size;
    let mem = match form {
        Layout::Literal => Memory {
            target: Some(ip.wrapping_add_signed(sign(w >> 5, 19) * 4)),
            ..memory(PC, 0, width)
        },
        Layout::Pair => {
            out[1] = view.op(w >> 10);
            memory(base, sign(w >> 15, 7) << size, width)
        }
        Layout::Register => Memory {
            index: gp(w >> 16 & 31, w & 1 << 13 != 0, false),
            scale: if w & 1 << 12 != 0 { 1 << size } else { 1 },
            ..memory(base, 0, width)
        },
        Layout::Scaled => memory(base, ((w >> 10 & 4095) << size) as i64, width),
        Layout::Immediate => memory(base, sign(w >> 12, 9), width),
    };
    out[1 + usize::from(form == Layout::Pair)] = Mem(mem);
}

#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>, ip: u64) -> Result<u32> {
    let op = i.code;
    let [a, b, c, ..] = i.operands;
    if fp_structure(op) {
        return structure::encode(i);
    }
    let fields = if op & 0x3f20_0c00 == 0x3c20_0800 {
        let Mem(mem) = b else {
            return Err(Error::Operand);
        };
        r(Reg(mem.index))? << 16 | r(Reg(mem.base))? << 5
    } else if op & 0x3f00_0000 == 0x1c00_0000 {
        let Mem(mem) = b else {
            return Err(Error::Operand);
        };
        let target = mem.target.ok_or(Error::Operand)?;
        offset(target.wrapping_sub(ip) as i64, 2, 19)? << 5
    } else if fp_pair(op) {
        let Mem(mem) = c else {
            return Err(Error::Operand);
        };
        if op & (1 << 22) != 0 && a == b {
            return Err(Error::Operand);
        }
        r(b)? << 10 | r(Reg(mem.base))? << 5 | offset(mem.displacement, (op >> 30) + 2, 7)? << 15
    } else {
        let Mem(mem) = b else {
            return Err(Error::Operand);
        };
        let bits = if op >> 24 & 1 != 0 {
            let size = fp_size(op)?;
            if !(0..=4095 << size).contains(&mem.displacement) {
                return Err(Error::Range);
            }
            if mem.displacement & ((1 << size) - 1) != 0 {
                return Err(Error::Alignment);
            }
            ((mem.displacement as u32) >> size) << 10
        } else {
            offset(mem.displacement, 0, 9)? << 12
        };
        bits | r(Reg(mem.base))? << 5
    };
    Ok(op | r(a)? | fields)
}
