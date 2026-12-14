//! Thumb 32-bit data processing, register lists and transfers.
use super::*;

fn single(i: &mut Instruction<'_>, w: u32, pc: u32) -> Result<()> {
    let base = w >> 16 & 15;
    let d = w >> 12 & 15;
    let key = w & 0xff70_0000;
    let (mut name, width, load) = match key {
        0xf8000000 => ("strb.w", 8, false),
        0xf8100000 => ("ldrb.w", 8, true),
        0xf8200000 => ("strh.w", 16, false),
        0xf8300000 => ("ldrh.w", 16, true),
        0xf8400000 => ("str.w", 32, false),
        0xf8500000 => ("ldr.w", 32, true),
        0xf9100000 => ("ldrsb.w", 8, true),
        0xf9300000 => ("ldrsh.w", 16, true),
        _ => return Err(Error::Unsupported),
    };
    let up = w & 0x0080_0000 != 0;
    let mut mem = memory(base as u16, 0, width);
    let code;
    if key == 0xf930_0000 && d == 15 && (base == 15 || up || w & 0x800 == 0 || w & 0xf00 == 0xc00) {
        // Reserved hint in the signed-halfword space.
        return Err(Error::Unsupported);
    }
    if base == 15 {
        if !load {
            return Err(Error::Invalid);
        }
        code = key | 0xf0000;
        mem.target = Some(addr(pc & !3, i64::from(w & 4095) * if up { 1 } else { -1 }));
    } else if up {
        code = key | 0x0080_0000;
        mem.displacement = i64::from(w & 4095);
    } else if w & 0x800 != 0 {
        let p = w & 1024 != 0;
        let u = w & 512 != 0;
        let wb = w & 256 != 0;
        if !wb && !p {
            return Err(Error::Unsupported);
        }
        if !wb && u {
            i.modifiers |= UNPRIVILEGED;
            name = crate::transfer::unprivileged(name)?;
        }
        if wb {
            i.modifiers |= WRITEBACK
        }
        if !p {
            i.modifiers |= POST_INDEX
        }
        mem.displacement = i64::from(w & 255) * if u { 1 } else { -1 };
        code = key | w & 0xf00;
    } else {
        if w & 0xfc0 != 0 {
            return Err(Error::Invalid);
        }
        code = key;
        mem.index = (w & 15) as u16;
        i.modifiers |= INDEXED;
    }
    set(
        i,
        code,
        name,
        &[g(d), Mem(mem)],
        if load { 2 } else { 1 },
        if load { 1 } else { 2 },
    );
    i.available = thumb_mem::constraint(i.profile, w, pc).is_none();
    if d == 15 && load && width == 32 && i.modifiers & UNPRIVILEGED == 0 {
        i.flow = if thumb_mem::stack(i) == Some(thumb_mem::Stack::Pop) {
            Flow::Return
        } else {
            Flow::Indirect
        };
        i.modifiers |= INTERWORK;
    }
    if i.modifiers & INDEXED != 0 {
        data::shift(i, (w >> 4 & 3) << 7, false)
    }
    Ok(())
}

fn dual(i: &mut Instruction<'_>, w: u32, pc: u32) -> Result<()> {
    let base = w >> 16 & 15;
    let first = w >> 12 & 15;
    let second = w >> 8 & 15;
    let wb = w & 1 << 21 != 0;
    let load = w & 1 << 20 != 0;
    let post = w & 1 << 24 == 0;
    let offset = i64::from(w & 255) * if w & 1 << 23 == 0 { -4 } else { 4 };
    // The A-profile literal diagram includes W=1 as a constrained
    // encoding. Preserve raw indexing without claiming a literal target.
    // The M-profile table instead reserves these slots for SG or leaves
    // them unassigned. STRD never has a literal diagram.
    if base == 15 && (!load || wb && i.profile.options & M_PROFILE != 0) {
        return Err(Error::Invalid);
    }
    i.available = thumb_mem::constraint(i.profile, w, pc).is_none();
    let mut m = memory(base as u16, 0, 64);
    if base == 15 && !wb {
        m.target = Some(addr(pc & !3, offset))
    } else {
        m.displacement = offset;
    }
    if wb {
        i.modifiers |= WRITEBACK;
    }
    if post {
        i.modifiers |= POST_INDEX;
    }
    let code = w & 0xff70_0000 | if base == 15 { 0xf0000 } else { 0 };
    set(
        i,
        code,
        if load { "ldrd" } else { "strd" },
        &[g(first), g(second), Mem(m)],
        if load { 4 } else { 3 },
        if load { 3 } else { 4 },
    );
    Ok(())
}

fn table(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let n = (w >> 16 & 15) as u16;
    let m = (w & 15) as u16;
    if m == 15 || i.profile.options & M_PROFILE != 0 && (m == 13 || n == 13) {
        return Err(Error::Invalid);
    }
    let half = w & 16 != 0;
    let mut mem = memory(n, 0, if half { 16 } else { 8 });
    mem.index = m;
    mem.scale = if half { 2 } else { 1 };
    set(
        i,
        w & 0xfff0_fff0,
        if half { "tbh" } else { "tbb" },
        &[Mem(mem)],
        1,
        0,
    );
    i.flow = Flow::Indirect;
    i.modifiers |= INDEXED;
    Ok(())
}

fn is_dual(w: u32) -> bool {
    w & 0xfe40_0000 == 0xe840_0000 && w & 0x0120_0000 != 0
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32, pc: u32, it: bool) -> Result<()> {
    if w & 0xfe00_8000 == 0xea00_0000 {
        thumb_shift::decode(i, w)?;
    } else if w & 0xfe00_0000 == 0xf800_0000 {
        single(i, w, pc)?;
    } else if is_dual(w) {
        dual(i, w, pc)?;
    } else if w & 0xfff0_ffe0 == 0xe8d0_f000 {
        table(i, w)?;
    } else if matches!(w & 0xffc0_0000, 0xe880_0000 | 0xe900_0000) {
        let list = w & 0xffff;
        if list.count_ones() < 2 || list & 0x2000 != 0 || list & 0xc000 == 0xc000 {
            return Err(Error::Invalid);
        }
        transfer::block(i, w)?;
        i.code |= 0xe000_0000;
        i.mnemonic = match i.mnemonic {
            "ldm" => "ldm.w",
            "stm" => "stm.w",
            "push" => "push.w",
            "pop" => "pop.w",
            name => name,
        };
    } else if w & 0xf800_d000 == 0xf000_8000 && w >> 22 & 15 < 14 {
        if it {
            return Err(Error::Context);
        }
        pred(i, w >> 22 & 15);
        let bits = (w >> 26 & 1) << 20
            | (w >> 11 & 1) << 19
            | (w >> 13 & 1) << 18
            | (w >> 16 & 63) << 12
            | (w & 2047) << 1;
        set(i, 0xf000_8000, "b.w", &[To(addr(pc, sign(bits, 21)))], 0, 0);
        branch(i, false);
    } else {
        return Err(Error::Unsupported);
    }
    Ok(())
}

#[cfg(feature = "encode")]
pub(super) fn encode_bits(i: &Instruction<'_>, pc: u32) -> Result<u32> {
    let [a, ..] = i.operands;
    let code = i.code;
    if is_dual(code) || code & 0xfe00_0000 == 0xf800_0000 {
        let w = thumb_mem::encode(i, pc)?;
        // The form key includes the sign of a single-register imm8.
        if w & code != code {
            return Err(Error::Operand);
        }
        return Ok(w);
    }
    if matches!(code, 0xe8d0_f000 | 0xe8d0_f010) {
        let Mem(m) = a else {
            return Err(Error::Operand);
        };
        return Ok(u32::from(m.base) << 16 | u32::from(m.index));
    }
    if code & 0xfe00_0000 == 0xea00_0000 {
        return thumb_shift::encode_bits(i);
    }
    if code == 0xf000_8000 {
        let f = offset(delta(a, pc)?, 1, 20)?;
        let cc = u32::from(condition(i).ok_or(Error::Operand)?);
        return Ok(cc << 22
            | (f >> 19) << 26
            | (f >> 18 & 1) << 11
            | (f >> 17 & 1) << 13
            | (f >> 11 & 63) << 16
            | f & 2047);
    }
    if matches!(code & 0xffc0_0000, 0xe880_0000 | 0xe900_0000) {
        return transfer::encode_block(i);
    }
    Err(Error::Unsupported)
}
