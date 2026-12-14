//! Single and multiple Advanced SIMD structures. Structure count and
//! vector-list length differ for LD1/ST1 with a multi-register list.
use super::super::simd::fields::{Row, Slots, set};
use super::*;

pub(in crate::a64) fn decode(i: &mut Row<impl Slots>, w: u32, base: u16, load: bool) -> Result<()> {
    let q = w >> 30 & 1;
    let size = w >> 10 & 3;
    let post = w & 1 << 23 != 0;
    let rm = w >> 16 & 31;
    if !post && rm != 0 {
        return Err(Error::Invalid);
    }
    let mut code = w & 0xffe0_fc00;
    let mut lane = Operand::None;
    let mut replicate = false;
    let (view, count, structures, bytes) = if w & 1 << 24 == 0 {
        if w & 1 << 21 != 0 {
            return Err(Error::Invalid);
        }
        let (count, structures) = match w >> 12 & 15 {
            0 => (4, 4),
            2 => (4, 1),
            4 => (3, 3),
            6 => (3, 1),
            7 => (1, 1),
            8 => (2, 2),
            10 => (2, 1),
            _ => return Err(Error::Invalid),
        };
        if q == 0 && size == 3 && structures != 1 {
            return Err(Error::Invalid);
        }
        (
            FpView::vector(size, q != 0),
            count,
            structures,
            count * (8 << q),
        )
    } else {
        let count = 1 + (w >> 12 & 2) + (w >> 21 & 1);
        let s = w >> 12 & 1;
        let mut scale = w >> 14 & 3;
        let view = if scale == 3 {
            if !load || s != 0 {
                return Err(Error::Invalid);
            }
            replicate = true;
            scale = size;
            FpView::vector(size, q != 0)
        } else {
            match scale {
                1 if size & 1 != 0 => return Err(Error::Invalid),
                2 if size & 2 != 0 || size == 1 && s != 0 => return Err(Error::Invalid),
                2 if size == 1 => scale = 3,
                _ => {}
            }
            let index = (q << 3 | s << 2 | size) >> scale;
            lane = Imm(index.into());
            code &= !(1 << 30 | ((15 << scale) & 7) << 10);
            FpView::vector(scale, true)
        };
        (view, count, count, count << scale)
    };
    let mut mem = memory(base, 0, (bytes * 8) as u16);
    if post {
        i.modifiers |= WRITEBACK | POST_INDEX;
        if rm == 31 {
            mem.displacement = bytes.into()
        } else {
            i.modifiers |= INDEXED;
            mem.index = 32 + rm as u16;
            mem.scale = 1;
        }
    }
    let names = if replicate {
        ["ld1r", "ld2r", "ld3r", "ld4r"]
    } else if load {
        ["ld1", "ld2", "ld3", "ld4"]
    } else {
        ["st1", "st2", "st3", "st4"]
    };
    set(
        i,
        code,
        names[structures as usize - 1],
        &[view.op(w), Imm(count.into()), Mem(mem), lane],
        if load {
            4 | u8::from(lane != Operand::None)
        } else {
            1
        },
        if load { 1 } else { 4 },
    );
    Ok(())
}

#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>) -> Result<u32> {
    let [first, _, Mem(mem), lane, ..] = i.operands else {
        return Err(Error::Operand);
    };
    let mut word = i.code | r(first)? | r(Reg(mem.base))? << 5;
    if i.code & 1 << 23 != 0 {
        let m = if i.modifiers & INDEXED != 0 {
            r(Reg(mem.index))?
        } else {
            31
        };
        word |= m << 16;
    }
    if i.code & 1 << 24 != 0 && i.code >> 14 & 3 != 3 {
        let mut scale = i.code >> 14 & 3;
        if scale == 2 && i.code & 1 << 10 != 0 {
            scale = 3
        }
        let n = imm(lane)?;
        if n >= 16 >> scale {
            return Err(Error::Range);
        }
        let k = n << scale;
        word |= (k >> 3) << 30 | (k & 7) << 10;
    }
    Ok(word)
}
