use super::*;
use atomic::aarch32 as atom;
mod data;
#[cfg(feature = "encode")]
pub(super) use data::rotated;
mod integer;
mod narrow;
pub mod prefetch;
pub mod thumb_imm;
pub mod thumb_mem;
pub mod thumb_shift;
mod transfer;
mod wide;
#[cfg(feature = "format")]
pub(crate) use data::render_adr;
pub use data::{A32Data, A32Op, A32Rhs, Condition32, Shift32};
#[cfg(feature = "asm")]
pub use data::{adr32, recondition};
fn g(n: u32) -> Operand<'static> {
    Reg((n & 15) as u16)
}
fn addr(pc: u32, d: i64) -> u64 {
    pc.wrapping_add(d as u32) as u64
}
fn branch(i: &mut Instruction<'_>, link: bool) {
    i.flow = if link {
        i.modifiers |= LINK;
        Flow::Call
    } else if condition(i).is_some_and(|c| c < 14) {
        Flow::Conditional
    } else {
        Flow::Branch
    };
}
fn exchange(i: &mut Instruction<'_>, link: bool, r: u32, code: u32) {
    i.modifiers |= INTERWORK;
    set(i, code, if link { "blx" } else { "bx" }, &[g(r)], 1, 0);
    i.flow = if link {
        i.modifiers |= LINK;
        Flow::Call
    } else if r == 14 {
        Flow::Return
    } else {
        Flow::Indirect
    };
}
pub(super) fn arm(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    if prefetch::matches(i.profile, w) {
        return prefetch::decode(i, w);
    }
    if structure::matches(i.profile, w) {
        return structure::decode(i, w);
    }
    if let Some(result) = vfp::decode(i, w) {
        return result;
    }
    if let Some(result) = coprocessor::decode(i, w) {
        return result;
    }
    if let Some(result) = control32::decode(i, w) {
        return result;
    }
    if let Some(result) = status::decode(i, w) {
        return result;
    }
    if let Some(result) = system::decode32(i, w) {
        return result;
    }
    if let Some(result) = crypto::decode(i, w) {
        return result;
    }
    if let Some(result) = neon::decode(i, w) {
        return result;
    }
    let pc = (i.ip as u32).wrapping_add(8);
    let cond = w >> 28;
    let d = w >> 12 & 15;
    let n = w >> 16 & 15;
    let m = w & 15;
    if cond == 15 {
        if crate::transfer::return_state(w) {
            return crate::transfer::decode_state(i, w);
        }
        if w & 0x0e000000 != 0x0a000000 {
            return Err(Error::Unsupported);
        }
        let target = addr(pc, sign(w, 24) * 4 + ((w >> 23) & 2) as i64);
        set(i, 0xfa000000, "blx", &[To(target)], 0, 0);
        branch(i, true);
        i.modifiers |= INTERWORK;
        return Ok(());
    }
    if cond < 14 {
        pred(i, cond)
    }
    let w = w & 0x0fffffff;
    if atom::matches_arm(w) {
        return atom::decode(i, w);
    }
    if w & 0x0e000000 == 0x0a000000 {
        let link = w >> 24 & 1 != 0;
        set(
            i,
            w & 0x0f000000,
            if link { "bl" } else { "b" },
            &[To(addr(pc, sign(w, 24) * 4))],
            0,
            0,
        );
        branch(i, link);
    } else if matches!(w & 0x0ffffff0, 0x012fff10 | 0x012fff30) {
        if m == 15 {
            return Err(Error::Invalid);
        }
        exchange(i, w & 32 != 0, m, w & !15)
    } else if matches!(w & 0x0ff00000, 0x03000000 | 0x03400000) {
        if d == 15 {
            return Err(Error::Invalid);
        }
        let top = w >> 22 & 1 != 0;
        set(
            i,
            w & 0x0ff00000,
            if top { "movt" } else { "movw" },
            &[g(d), Imm(((n << 12) | (w & 4095)) as u64)],
            top as u8,
            1,
        )
    } else if w & 0x0e000000 == 0x08000000 {
        transfer::block(i, w)?;
    } else if w & 0x0f000000 == 0x0f000000 {
        set(i, 0x0f000000, "svc", &[Imm((w & 0xffffff).into())], 0, 0);
        i.flow = Flow::Trap;
    } else if w & 0x0ff000f0 == 0x01200070 && cond == 14 {
        set(
            i,
            0x01200070,
            "bkpt",
            &[Imm((w >> 4 & 0xfff0 | m).into())],
            0,
            0,
        );
        i.flow = Flow::Trap;
    } else if w & 0x0f0000f0 == 0x00000090 {
        integer::multiply(i, w)?;
    } else if let Some(result) = media::decode(i, w) {
        result?;
    } else if w & 0x0e000010 == 0x06000010 {
        return Err(Error::Unsupported);
    } else if w & 0x0c000000 == 0x04000000 || w & 0x0e000090 == 0x90 && w & 0x60 != 0 {
        transfer::single(i, w, pc)?;
    } else if w & 0x0e000000 == 0x02000000 || w & 0x0e000090 == 0x10 || w & 0x0e000010 == 0 {
        data::decode(i, w, pc)?;
    } else {
        return Err(Error::Unsupported);
    }
    Ok(())
}
#[cfg(feature = "encode")]
pub(super) fn delta(o: Operand<'_>, pc: u32) -> Result<i64> {
    let target = u32::try_from(to(o)?).map_err(|_| Error::Range)?;
    Ok(target.wrapping_sub(pc) as i32 as i64)
}
#[cfg(feature = "encode")]
pub(super) fn encode_arm(i: &Instruction<'_>, ip: u64) -> Result<u32> {
    if prefetch::matches(i.profile, i.code) {
        return prefetch::encode(i, ip);
    }
    if structure::matches(i.profile, i.code) {
        return structure::encode(i);
    }
    if let Some(result) = neon::encode(i) {
        return result;
    }
    if let Some(result) = vfp::encode(i, ip) {
        return result;
    }
    if i.code >> 28 == 15 && crate::transfer::return_state(i.code) {
        return crate::transfer::encode_state(i);
    }
    if atom::matches_arm(i.code) {
        return atom::encode(i);
    }
    if let Some(result) = coprocessor::encode(i, ip) {
        return result;
    }
    if let Some(result) = control32::encode(i) {
        return result;
    }
    if let Some(result) = status::encode(i) {
        return result;
    }
    if let Some(result) = system::encode32(i) {
        return result;
    }
    if let Some(result) = crypto::encode(i) {
        return result;
    }
    if let Some(result) = media::pack(i) {
        return result;
    }
    let pc = (ip as u32).wrapping_add(8);
    let [a, b, ..] = i.operands;
    let code = i.code;
    let cond = u32::from(condition(i).unwrap_or(14));
    let bits = match code {
        0x0a000000 | 0x0b000000 => offset(delta(a, pc)?, 2, 24)?,
        0xfa000000 => {
            let f = offset(delta(a, pc)?, 1, 25)?;
            return Ok(code | f >> 1 | (f & 1) << 24);
        }
        0x012fff10 | 0x012fff30 => r(a)?,
        0x03000000 | 0x03400000 => r(a)? << 12 | (imm(b)? & 4095) | (imm(b)? & 0xf000) << 4,
        0x0f000000 => imm(a)?,
        0x01200070 => (imm(a)? & 0xfff0) << 4 | imm(a)? & 15,
        _ if code & 0x0e000000 == 0x08000000 => transfer::encode_block(i)?,
        _ if code & 0x0f0000f0 == 0x90 => integer::encode_mul(i)?,
        _ if code & 0x0c000000 == 0x04000000 || code & 0x0e000090 == 0x90 && code & 0x60 != 0 => {
            transfer::encode_single(i, pc)?
        }
        _ if code & 0xfc000000 == 0 => return Ok(cond << 28 | data::encode_data(i, pc)?),
        _ => return Err(Error::Unsupported),
    };
    Ok(cond << 28 | code | bits)
}
pub(super) fn advance_it(s: u32) -> u32 {
    if s & 7 == 0 {
        0
    } else {
        s & 0xe0 | (s << 1) & 31
    }
}
pub(super) fn advance_vpt(s: u32) -> u32 {
    if s & 7 == 0 {
        0
    } else {
        (s ^ (s << 1)) & 16 | (s << 1) & 15
    }
}
pub(super) fn thumb(i: &mut Instruction<'_>, w: u32, s: State) -> Result<State> {
    let pc = (i.ip as u32).wrapping_add(4);
    if s.a > 0xdf && !matches!(s.a, 0xe1 | 0xe2 | 0xe4 | 0xe8)
        || s.a != 0 && s.a & 15 == 0
        || s.b > 31
        || s.b != 0 && (s.b & 15 == 0 || s.a != 0 || i.profile.options & MVE == 0)
    {
        return Err(Error::Context);
    }
    if thumb16::baseline(i.profile) {
        if s.a != 0 {
            return Err(Error::Context);
        }
        if w > 0xffff && !thumb16::baseline_wide(w) {
            return Err(Error::Profile);
        }
    }
    let it = s.a as u32;
    let vpt = s.b as u32;
    if it != 0 {
        pred(i, it >> 4);
        i.modifiers |= IN_IT | s.a << 16
    }
    if vpt != 0 {
        i.modifiers |= IN_VPT | s.b << 16
    }
    let mut next = State {
        a: advance_it(it) as u64,
        b: advance_vpt(vpt) as u64,
    };
    if i.profile.extensions_hi & cde::MASK != 0 && cde::decode(i, w)? {
        return Ok(next);
    }
    if i.profile.options & M_PROFILE != 0
        && let Some(op) = mve::identify(w)
        && op.supports(i.profile)
    {
        next.b = op.unpack(i, w)?.into();
        return Ok(next);
    }
    if vpt != 0 {
        return Err(Error::Context);
    }
    if i.profile.options & M_PROFILE != 0 && mcp::decode(i, w)? {
        return Ok(next);
    }
    if i.profile.options & M_PROFILE != 0
        && (i.profile.options & MVE != 0 || i.profile.extensions_hi & mve::MAIN != 0)
        && let Some(op) = loops::identify(w)
    {
        op.unpack(i, w)?;
    } else if prefetch::matches(i.profile, w) {
        prefetch::decode(i, w)?;
    } else if structure::matches(i.profile, w) {
        structure::decode(i, w)?;
    } else if let Some(result) = mstate::decode(i, w) {
        result?;
    } else if let Some(result) = vfp::decode(i, w) {
        result?;
    } else if let Some(result) = control32::decode(i, w) {
        result?;
    } else if atom::matches_thumb(w) {
        atom::decode(i, w)?;
    } else if w >> 28 == 14 && crate::transfer::return_state(w) {
        crate::transfer::decode_state(i, w)?;
    } else if let Some(result) = coprocessor::decode(i, w) {
        result?;
    } else if let Some(result) = status::decode(i, w) {
        result?;
    } else if let Some(result) = system::decode32(i, w) {
        result?;
    } else if let Some(result) = crypto::decode(i, w) {
        result?;
    } else if let Some(result) = neon::decode(i, w) {
        result?;
    } else if w > 65535
        && let Some(result) = media::decode(i, w)
    {
        result?;
    } else if w & 0xff00 == 0xbf00 && w < 65536 && w & 15 != 0 {
        if it != 0 {
            return Err(Error::Context);
        }
        if thumb16::baseline(i.profile) {
            return Err(Error::Profile);
        }
        let first = w >> 4 & 15;
        if first == 15 || first == 14 && (w & 15).count_ones() != 1 {
            return Err(Error::Invalid);
        }
        next.a = (w & 255) as u64;
        set(i, 0xbf00, "it", &[Imm(next.a >> 4), Imm(next.a & 15)], 0, 0);
        // IT and NOP share a prefix. A distinct form ID keeps encoding unambiguous.
        i.code = 0xbf01;
    } else if w > 65535 {
        if thumb_imm::matches(w) {
            thumb_imm::decode(i, w, pc)?;
        } else if matches!(w & 0xf800d000, 0xf0009000 | 0xf000d000 | 0xf000c000) {
            let code = w & 0xf800d000;
            let blx = code == 0xf000c000;
            let link = code != 0xf0009000;
            if blx && (i.profile.options & M_PROFILE != 0 || w & 1 != 0) {
                return Err(Error::Invalid);
            }
            let s = w >> 26 & 1;
            let i1 = 1 ^ s ^ (w >> 13 & 1);
            let i2 = 1 ^ s ^ (w >> 11 & 1);
            let imm = s << 24 | i1 << 23 | i2 << 22 | (w >> 16 & 1023) << 12 | (w & 2047) << 1;
            let base = if blx {
                i.modifiers |= INTERWORK;
                pc & !3
            } else {
                pc
            };
            set(
                i,
                code,
                if blx {
                    "blx"
                } else if link {
                    "bl"
                } else {
                    "b.w"
                },
                &[To(addr(base, sign(imm, 25)))],
                0,
                0,
            );
            branch(i, link)
        } else {
            wide::decode(i, w, pc, it != 0)?;
        }
    } else if w & 0xff07 == 0x4700 {
        let reg = w >> 3 & 15;
        let link = w & 128 != 0;
        if reg == 15 && link || matches!(reg, 13 | 15) && i.profile.options & M_PROFILE != 0 {
            return Err(Error::Invalid);
        }
        // A-profile BX PC can exchange into A32 at the next word. A
        // halfword-aligned PC would supply the forbidden low bits 10.
        if reg == 15 && pc & 3 != 0 {
            return Err(Error::Alignment);
        }
        exchange(i, link, reg, w & 0xff87)
    } else if w & 0xff00 == 0x4600 {
        let d = w & 7 | (w >> 4 & 8);
        let m = w >> 3 & 15;
        if d == 15 {
            i.flow = if m == 14 {
                Flow::Return
            } else {
                Flow::Indirect
            };
        }
        set(i, 0x4600, "mov", &[g(d), g(m)], 2, 1)
    } else if w & 0xe000 == 0x2000 {
        let op = (w >> 11 & 3) as usize;
        let name = if it == 0 {
            ["movs", "cmp", "adds", "subs"][op]
        } else {
            ["mov", "cmp", "add", "sub"][op]
        };
        set(
            i,
            w & 0xf800,
            name,
            &[g(w >> 8 & 7), Imm((w & 255) as u64)],
            (op != 0) as u8,
            (op != 1) as u8,
        );
        if it == 0 || op == 1 {
            i.effects.written = if op == 0 { N | Z } else { NZCV }
        }
    } else if w & 0xf800 == 0x4800 {
        let mut mem = memory(15, 0, 32);
        mem.target = Some(addr(pc & !3, (w & 255) as i64 * 4));
        set(i, 0x4800, "ldr", &[g(w >> 8 & 7), Mem(mem)], 2, 1)
    } else if w & 0xe000 == 0x6000 || w & 0xf000 == 0x8000 {
        let idx = (w >> 11 & 7) as usize;
        let scale = if w >> 15 == 1 {
            1
        } else if w >> 12 == 6 {
            2
        } else {
            0
        };
        let load = w >> 11 & 1 != 0;
        let mem = memory(
            (w >> 3 & 7) as u16,
            ((w >> 6 & 31) << scale) as i64,
            8 << scale,
        );
        set(
            i,
            w & 0xf800,
            ["strh", "ldrh", "", "", "str", "ldr", "strb", "ldrb"][idx],
            &[g(w & 7), Mem(mem)],
            if load { 2 } else { 1 },
            if load { 1 } else { 2 },
        )
    } else if w & 0xfe00 == 0xb400 || w & 0xfe00 == 0xbc00 {
        let pop = w >> 11 & 1 != 0;
        i.modifiers |= WRITEBACK;
        let list = w & 255 | (w & 256) << if pop { 7 } else { 6 };
        if list == 0 {
            return Err(Error::Invalid);
        }
        set(
            i,
            w & 0xfe00,
            if pop { "pop" } else { "push" },
            &[Imm(list as u64)],
            (!pop) as u8,
            pop as u8,
        );
        if list >> 15 == 1 {
            i.flow = Flow::Return;
            i.modifiers |= INTERWORK;
        }
    } else if w & 0xf800 == 0xe000 || w & 0xf000 == 0xd000 && w >> 8 & 15 < 14 {
        let cond = w >> 12 == 13;
        if cond {
            if it != 0 {
                return Err(Error::Context);
            }
            pred(i, w >> 8 & 15)
        }
        set(
            i,
            if cond { 0xd000 } else { 0xe000 },
            "b",
            &[To(addr(pc, sign(w, if cond { 8 } else { 11 }) * 2))],
            0,
            0,
        );
        branch(i, false)
    } else if matches!(w & 0xff00, 0xdf00 | 0xbe00) {
        // BKPT is unconditional, even in an IT block. Keep the saved IT
        // mask for grouped relocation without assigning a condition.
        if w >> 8 == 0xbe {
            i.modifiers &= !(PRED | 15);
            i.effects.read &= !NZCV;
        }
        set(
            i,
            w & 0xff00,
            if w >> 8 == 0xdf { "svc" } else { "bkpt" },
            &[Imm((w & 255) as u64)],
            0,
            0,
        );
        i.flow = Flow::Trap
    } else {
        narrow::decode(i, w, pc, it != 0)?;
    }
    // SVC, UDF and BKPT do not explicitly write PC. They may occupy
    // nonfinal IT slots even though the facade classifies them as traps.
    if next.a != 0
        && i.flow != Flow::Next
        && !matches!(i.code, 0xbe00 | 0xde00 | 0xdf00 | 0xf7f0_a000)
    {
        return Err(Error::Context);
    }
    Ok(next)
}
#[cfg(feature = "encode")]
pub(super) fn encode_thumb(i: &Instruction<'_>, ip: u64) -> Result<(u32, usize)> {
    if let Some(op) = loops::Op::of(i) {
        return op.pack(i, ip).map(|w| (w, 4));
    }
    if let Some(op) = mstate::Op::of(i) {
        return op.pack(i).map(|w| (w, 4));
    }
    if let Some(op) = mcp::Op::of(i) {
        return op.pack(i, ip).map(|w| (w, 4));
    }
    if i.profile.options & M_PROFILE != 0
        && let Some(op) = cde::Op::from_code(i.code)
    {
        return op.pack(i).map(|w| (w, 4));
    }
    if let Some(op) = mve::Op::of(i) {
        return op.pack(i).map(|w| (w, 4));
    }
    if prefetch::matches(i.profile, i.code) {
        return prefetch::encode(i, ip).map(|w| (w, 4));
    }
    if structure::matches(i.profile, i.code) {
        return structure::encode(i).map(|w| (w, 4));
    }
    if let Some(result) = neon::encode(i) {
        return result.map(|w| (w, 4));
    }
    if let Some(result) = vfp::encode(i, ip) {
        return result.map(|w| (w, 4));
    }
    if i.code >> 28 == 14 && crate::transfer::return_state(i.code) {
        return crate::transfer::encode_state(i).map(|w| (w, 4));
    }
    if let Some(result) = control32::encode(i) {
        return result.map(|w| (w, if w <= 65535 { 2 } else { 4 }));
    }
    if atom::matches_thumb(i.code) {
        return atom::encode(i).map(|word| (word, 4));
    }
    if let Some(result) = coprocessor::encode(i, ip) {
        return result.map(|w| (w, 4));
    }
    if let Some(result) = status::encode(i) {
        return result.map(|w| (w, 4));
    }
    if let Some(result) = system::encode32(i) {
        return result.map(|w| (w, 4));
    }
    if let Some(result) = crypto::encode(i) {
        return result.map(|w| (w, 4));
    }
    if let Some(result) = media::pack(i) {
        return result.map(|w| (w, 4));
    }
    let pc = (ip as u32).wrapping_add(4);
    let [a, b, ..] = i.operands;
    let code = i.code;
    let bits = match code {
        0xbf01 => return Ok((0xbf00 | imm(a)? << 4 | imm(b)?, 2)),
        0xbf60 => return Ok((0xbf00 | imm(a)? << 4, 2)),
        _ if thumb_imm::matches(code) => thumb_imm::encode_bits(i, pc)?,
        0xf0009000 | 0xf000d000 | 0xf000c000 => {
            let blx = code == 0xf000c000;
            let d = delta(a, if blx { pc & !3 } else { pc })?;
            if blx && d & 3 != 0 {
                return Err(Error::Alignment);
            }
            let u = offset(d, 1, 24)?;
            let s = u >> 23;
            let j1 = 1 ^ s ^ (u >> 22 & 1);
            let j2 = 1 ^ s ^ (u >> 21 & 1);
            s << 26 | (u >> 11 & 1023) << 16 | j1 << 13 | j2 << 11 | (u & 2047)
        }
        0x4700 | 0x4780 => r(a)? << 3,
        0x4600 => r(a)? & 7 | (r(a)? & 8) << 4 | r(b)? << 3,
        0x2000 | 0x2800 | 0x3000 | 0x3800 => r(a)? << 8 | imm(b)?,
        0x4800 => {
            let Mem(mem) = b else {
                return Err(Error::Operand);
            };
            let d = delta(To(mem.target.ok_or(Error::Operand)?), pc & !3)?;
            if !(0..=1020).contains(&d) {
                return Err(Error::Range);
            }
            if d & 3 != 0 {
                return Err(Error::Alignment);
            }
            r(a)? << 8 | (d as u32) >> 2
        }
        0x6000 | 0x6800 | 0x7000 | 0x7800 | 0x8000 | 0x8800 => {
            let Mem(mem) = b else {
                return Err(Error::Operand);
            };
            let scale = match code >> 12 {
                6 => 2,
                7 => 0,
                _ => 1,
            };
            r(a)? | u32::from(mem.base) << 3 | ((mem.displacement as u32) >> scale) << 6
        }
        0xb400 | 0xbc00 => imm(a)? & 255 | (imm(a)? >> if code == 0xb400 { 6 } else { 7 } & 256),
        0xe000 => offset(delta(a, pc)?, 1, 11)?,
        0xd000 => {
            u32::from(condition(i).ok_or(Error::Operand)?) << 8 | offset(delta(a, pc)?, 1, 8)?
        }
        0xdf00 | 0xbe00 => imm(a)?,
        _ if code > 65535 => wide::encode_bits(i, pc)?,
        _ => narrow::encode_bits(i, pc)?,
    };
    Ok((code | bits, if code > 65535 { 4 } else { 2 }))
}
