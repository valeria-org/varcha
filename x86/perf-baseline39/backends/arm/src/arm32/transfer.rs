//! A32 register lists and immediate, literal and register-offset transfers.
use super::*;

pub(super) fn block(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let special = w & 0x0040_0000 != 0;
    let base = w >> 16 & 15;
    let list = w & 0xffff;
    let wb = w >> 21 & 1 != 0;
    let load = w >> 20 & 1 != 0;
    let addr = w >> 23 & 3;
    let thumb = i.profile.mode == 16;
    if base == 15 || list == 0 || wb && (load || thumb) && list & (1 << base) != 0 {
        return Err(Error::Invalid);
    }
    if thumb && !load && list & 0x8000 != 0 {
        return Err(Error::Invalid);
    }
    if special {
        if load && list & 0x8000 != 0 {
            i.modifiers |= EXCEPTION_RETURN;
            i.effects.written = NZCV;
            i.flow = Flow::Return;
        } else {
            if wb {
                return Err(Error::Invalid);
            }
            i.modifiers |= USER_BANK;
        }
    }
    if wb {
        i.modifiers |= WRITEBACK
    }
    let code = w & 0x0ff0_0000;
    let regs = Imm(list.into());
    let stack = !special && base == 13 && wb && (load && addr == 1 || !load && addr == 2);
    if stack {
        set(
            i,
            code | 0xd0000,
            if load { "pop" } else { "push" },
            &[regs],
            (!load) as u8,
            load as u8,
        );
    } else {
        let name = if load {
            ["ldmda", "ldm", "ldmdb", "ldmib"]
        } else {
            ["stmda", "stm", "stmdb", "stmib"]
        };
        set(
            i,
            code,
            name[addr as usize],
            &[g(base), regs],
            if load { 1 } else { 3 },
            u8::from(wb) | u8::from(load) << 1,
        );
    }
    if !special && load && list & 0x8000 != 0 {
        i.flow = if stack { Flow::Return } else { Flow::Indirect };
        i.modifiers |= INTERWORK;
    }
    Ok(())
}

pub(super) fn single(i: &mut Instruction<'_>, w: u32, pc: u32) -> Result<()> {
    let pre = w >> 24 & 1 != 0;
    let add = w >> 23 & 1 != 0;
    let wb = w >> 21 & 1 != 0;
    let l = w >> 20 & 1 != 0;
    let n = w >> 16 & 15;
    let d = w >> 12 & 15;
    let m = w & 15;
    let extra = w >> 26 & 1 == 0;
    let indexed = if extra {
        w >> 22 & 1 == 0
    } else {
        w >> 25 & 1 != 0
    };
    let (name, width, load, pair) = if extra {
        match (w >> 5 & 3, l) {
            (1, false) => ("strh", 16, false, false),
            (1, true) => ("ldrh", 16, true, false),
            (2, true) => ("ldrsb", 8, true, false),
            (3, true) => ("ldrsh", 16, true, false),
            (2, false) => ("ldrd", 64, true, true),
            (3, false) => ("strd", 64, false, true),
            _ => return Err(Error::Unsupported),
        }
    } else {
        let byte = w >> 22 & 1 != 0;
        (
            ["str", "ldr", "strb", "ldrb"][byte as usize * 2 + l as usize],
            if byte { 8 } else { 32 },
            l,
            false,
        )
    };
    let name = if !pre && wb {
        i.modifiers |= UNPRIVILEGED;
        crate::transfer::unprivileged(name)?
    } else {
        name
    };
    if n == 15 && (wb || !pre || pair && (!load || indexed)) {
        return Err(Error::Unsupported);
    }
    if (!pre || wb) && (n == d || pair && n == d + 1)
        || pair && (d & 1 != 0 || d >= 14)
        || indexed && (m == 15 || extra && w & 0xf00 != 0 || pair && load && (m == d || m == d + 1))
    {
        return Err(Error::Invalid);
    }
    // A32 STR (immediate) can store PCStoreValue(), including the
    // deprecated single-register PUSH {pc}. It does not branch.
    if d == 15 && name != "strt" && (name != "str" || indexed) {
        if name == "ldrt" {
            return Err(Error::Invalid);
        }
        if width != 32 || !load {
            return Err(Error::Unsupported);
        }
        i.flow = if n == 13 && !pre && !indexed && add && w & 4095 == 4 {
            Flow::Return
        } else {
            Flow::Indirect
        };
        i.modifiers |= INTERWORK;
    }
    if !pre || wb {
        i.modifiers |= WRITEBACK;
        if !pre {
            i.modifiers |= POST_INDEX
        }
    }
    let mut mem = memory(n as u16, 0, width);
    if indexed {
        mem.index = m as u16;
        i.modifiers |= INDEXED;
        if !add {
            i.modifiers |= SUBTRACT_INDEX
        }
    } else {
        let abs = if extra { w >> 4 & 240 | m } else { w & 4095 };
        let off = i64::from(abs) * if add { 1 } else { -1 };
        if n == 15 {
            mem.target = Some(addr(pc, off))
        } else {
            mem.displacement = off
        }
    }
    let code = w & if extra { 0x0f70_00f0 } else { 0x0f70_0000 };
    if pair {
        set(
            i,
            code,
            name,
            &[g(d), g(d + 1), Mem(mem)],
            if load { 4 } else { 3 },
            if load { 3 } else { 4 },
        );
    } else {
        set(
            i,
            code,
            name,
            &[g(d), Mem(mem)],
            if load { 2 } else { 1 },
            if load { 1 } else { 2 },
        );
    }
    if indexed && !extra {
        data::shift(i, w, false)
    }
    Ok(())
}

#[cfg(feature = "encode")]
pub(super) fn encode_single(i: &Instruction<'_>, pc: u32) -> Result<u32> {
    let [a, b, c, d, ..] = i.operands;
    let extra = i.code >> 26 & 1 == 0;
    let Mem(mem) = (if matches!(b, Mem(_)) { b } else { c }) else {
        return Err(Error::Operand);
    };
    let regs = r(a)? << 12 | u32::from(mem.base) << 16;
    if i.modifiers & INDEXED != 0 {
        let shift = if extra { 0 } else { data::encode_shift(c, d)? };
        if shift & 16 != 0 {
            return Err(Error::Operand);
        }
        return Ok(regs
            | u32::from(i.modifiers & SUBTRACT_INDEX == 0) << 23
            | u32::from(mem.index)
            | shift);
    }
    let off = if let Some(t) = mem.target {
        delta(To(t), pc)?
    } else {
        mem.displacement
    };
    if off.unsigned_abs() > if extra { 255 } else { 4095 } {
        return Err(Error::Range);
    }
    let abs = off.unsigned_abs() as u32;
    // The sign of a zero displacement is meaningful to exact round trips.
    let original_negative = if let Ok(bytes) = <[u8; 4]>::try_from(i.bytes) {
        let w = if i.profile.options & BIG_ENDIAN != 0 {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        };
        w & 0x0080_0000 == 0
    } else {
        false
    };
    let add = off > 0 || off == 0 && !original_negative;
    Ok(regs
        | u32::from(add) << 23
        | if extra {
            (abs & 240) << 4 | abs & 15
        } else {
            abs
        })
}

#[cfg(feature = "encode")]
pub(super) fn encode_block(i: &Instruction<'_>) -> Result<u32> {
    let [a, b, ..] = i.operands;
    let (base, list) = if i.code >> 16 & 15 == 13 {
        (0, imm(a)?)
    } else {
        (r(a)? << 16, imm(b)?)
    };
    if list > 0xffff {
        return Err(Error::Range);
    }
    Ok(base | list)
}
