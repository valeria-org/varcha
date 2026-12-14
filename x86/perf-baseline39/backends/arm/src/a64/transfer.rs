//! A64 literal, single and pair transfers using the FP register bank.
use super::*;
use float::FpView;
mod structure;

pub(super) fn matches(w: u32) -> bool {
    w & 0x3f00_0000 == 0x1c00_0000
        || w & 0xbf00_0000 == 0x0c00_0000
        || w & 0xbf00_0000 == 0x0d00_0000
        || w & 0x3f20_0c00 == 0x3c20_0800
        || w & 0x3e00_0000 == 0x2c00_0000
        || w & 0x3f00_0000 == 0x3d00_0000
        || w & 0x3f20_0000 == 0x3c00_0000
}

fn scale(w: u32) -> Result<u32> {
    let size = w >> 30 | (w >> 21 & 4);
    if size > 4 {
        return Err(Error::Invalid);
    }
    Ok(size)
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    if i.profile.options & NO_FP != 0 {
        return Err(Error::Unsupported);
    }
    let base = gp(w >> 5 & 31, true, true);
    let load = w >> 22 & 1 != 0;
    if w & 0xbe00_0000 == 0x0c00_0000 {
        return structure::decode(i, w, base, load);
    }
    if w & 0x3f20_0c00 == 0x3c20_0800 {
        if w & 1 << 14 == 0 {
            return Err(Error::Invalid);
        }
        let size = scale(w)?;
        let index = gp(w >> 16 & 31, w & 1 << 13 != 0, false);
        let scale = if w & 1 << 12 != 0 { 1 << size } else { 1 };
        let mem = Memory {
            index,
            scale,
            ..memory(base, 0, 8 << size)
        };
        i.modifiers |= INDEXED;
        set(
            i,
            w & 0xffe0_fc00,
            if load { "ldr" } else { "str" },
            &[FpView::scalar(size).op(w), Mem(mem)],
            if load { 2 } else { 1 },
            if load { 1 } else { 2 },
        );
    } else if w & 0x3f00_0000 == 0x1c00_0000 {
        let size = (w >> 30) + 2;
        if size > 4 {
            return Err(Error::Invalid);
        }
        let mut mem = memory(PC, 0, 8 << size);
        mem.target = Some(i.ip.wrapping_add_signed(sign(w >> 5, 19) * 4));
        set(
            i,
            w & 0xff00_0000,
            "ldr",
            &[FpView::scalar(size).op(w), Mem(mem)],
            2,
            1,
        );
    } else if w & 0x3e00_0000 == 0x2c00_0000 {
        let size = (w >> 30) + 2;
        let mode = w >> 23 & 3;
        let t = w >> 10 & 31;
        if size > 4 || load && t == w & 31 {
            return Err(Error::Invalid);
        }
        let view = FpView::scalar(size);
        if mode & 1 != 0 {
            i.modifiers |= WRITEBACK;
            if mode == 1 {
                i.modifiers |= POST_INDEX
            }
        }
        let mem = memory(base, sign(w >> 15, 7) << size, 8 << size);
        let name = match (mode, load) {
            (0, false) => "stnp",
            (0, true) => "ldnp",
            (_, false) => "stp",
            (_, true) => "ldp",
        };
        set(
            i,
            w & 0xffc0_0000,
            name,
            &[view.op(w), view.op(t), Mem(mem)],
            if load { 4 } else { 3 },
            if load { 3 } else { 4 },
        );
    } else {
        let size = scale(w)?;
        let scaled = w >> 24 & 1 != 0;
        let mode = if scaled { 0 } else { w >> 10 & 3 };
        if mode == 2 {
            return Err(Error::Invalid);
        }
        if mode != 0 {
            i.modifiers |= WRITEBACK;
            if mode == 1 {
                i.modifiers |= POST_INDEX
            }
        }
        let displacement = if scaled {
            ((w >> 10 & 4095) << size) as i64
        } else {
            sign(w >> 12, 9)
        };
        let mem = memory(base, displacement, 8 << size);
        let name = match (!scaled && mode == 0, load) {
            (true, false) => "stur",
            (true, true) => "ldur",
            (false, false) => "str",
            (false, true) => "ldr",
        };
        set(
            i,
            w & if scaled { 0xffc0_0000 } else { 0xffe0_0c00 },
            name,
            &[FpView::scalar(size).op(w), Mem(mem)],
            if load { 2 } else { 1 },
            if load { 1 } else { 2 },
        );
    }
    Ok(())
}

#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>, ip: u64) -> Result<u32> {
    let op = i.code;
    let [a, b, c, ..] = i.operands;
    if op & 0xbe00_0000 == 0x0c00_0000 {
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
    } else if op & 0x3e00_0000 == 0x2c00_0000 {
        let Mem(mem) = c else {
            return Err(Error::Operand);
        };
        r(b)? << 10 | r(Reg(mem.base))? << 5 | offset(mem.displacement, (op >> 30) + 2, 7)? << 15
    } else {
        let Mem(mem) = b else {
            return Err(Error::Operand);
        };
        let bits = if op >> 24 & 1 != 0 {
            let size = scale(op)?;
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
