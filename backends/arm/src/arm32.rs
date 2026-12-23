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
        // BX A1 permits PC, which reads the aligned instruction address
        // plus eight. BLX (register) A1 prohibits this operand.
        if m == 15 && w & 32 != 0 {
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
#[inline(never)]
fn recognize_fallback(
    p: &Profile,
    ip: u64,
    w: u32,
    state: State,
) -> Result<(u32, u64, Flow, bool, State)> {
    let mut i = Instruction::new(*p, ip, &[], 0, "");
    let next = legacy(&mut i, w, state)?;
    Ok((i.code, i.modifiers, i.flow, i.available, next))
}

#[inline(always)]
pub(crate) fn recognize_legacy(
    p: &Profile,
    ip: u64,
    w: u32,
    len: usize,
    state: State,
) -> Result<Recognized> {
    if p.mode == 32 {
        recognize_a32(p, ip, w)
    } else if len == 2 {
        recognize_thumb16(p, ip, w, state)
    } else {
        recognize_t32(p, ip, w, state)
    }
}

#[inline(always)]
pub(crate) fn recognize_thumb16(p: &Profile, ip: u64, w: u32, state: State) -> Result<Recognized> {
    predication::validate_state(*p, state)?;
    if state.b != 0 {
        return recognize_fallback(p, ip, w, state);
    }
    let it = state.a as u32;
    let mut modifiers = if it != 0 {
        PRED | (it >> 4) as u64 | IN_IT | state.a << 16
    } else {
        0
    };
    let next = State {
        a: advance_it(it) as u64,
        b: 0,
    };
    let pc = (ip as u32).wrapping_add(4);
    let mut flow = Flow::Next;
    let code = match w {
        0x0000..=0x17ff => {
            if w < 64 && it != 0 {
                return Err(Error::Context);
            }
            w & 0xf800
        }
        0x1800..=0x1fff => w & 0xfe00,
        0x2000..=0x3fff => w & 0xf800,
        0x4000..=0x43ff => w & 0xffc0,
        0x4400..=0x45ff => {
            let d = w & 7 | (w >> 4 & 8);
            let m = w >> 3 & 15;
            let cmp = w & 256 != 0;
            if cmp && (m == 15 || d == 15 || (m < 8 && d < 8)) || (m == 15 && d == 15) {
                return Err(Error::Unsupported);
            }
            if d == 15 {
                flow = Flow::Indirect;
            }
            if !cmp && m == 13 { 0x4400 } else { w & 0xff00 }
        }
        0x4600..=0x46ff => {
            let d = w & 7 | (w >> 4 & 8);
            let m = w >> 3 & 15;
            if d == 15 {
                flow = if m == 14 {
                    Flow::Return
                } else {
                    Flow::Indirect
                };
            }
            0x4600
        }
        0x4700..=0x47ff if w & 0xff07 == 0x4700 => {
            let reg = w >> 3 & 15;
            let link = w & 128 != 0;
            if reg == 15 && link || matches!(reg, 13 | 15) && p.options & M_PROFILE != 0 {
                return Err(Error::Invalid);
            }
            if reg == 15 && pc & 3 != 0 {
                return Err(Error::Alignment);
            }
            modifiers |= INTERWORK | if link { LINK } else { 0 };
            flow = if link {
                Flow::Call
            } else if reg == 14 {
                Flow::Return
            } else {
                Flow::Indirect
            };
            w & 0xff87
        }
        0x4800..=0x4fff => 0x4800,
        0x5000..=0x5fff => {
            modifiers |= INDEXED;
            w & 0xfe00
        }
        0x6000..=0xafff => w & 0xf800,
        0xb000..=0xb0ff => w & 0xff80,
        _ if w & 0xf500 == 0xb100 => {
            if it != 0 {
                return Err(Error::Context);
            }
            flow = Flow::Conditional;
            w & 0xfd00
        }
        0xb200..=0xb2ff | 0xba00..=0xba7f | 0xbac0..=0xbaff => w & 0xffc0,
        0xb400..=0xb5ff | 0xbc00..=0xbdff => {
            let pop = w >> 11 & 1 != 0;
            let list = w & 255 | (w & 256) << if pop { 7 } else { 6 };
            if list == 0 {
                return Err(Error::Invalid);
            }
            modifiers |= WRITEBACK;
            if list >> 15 == 1 {
                flow = Flow::Return;
                modifiers |= INTERWORK;
            }
            w & 0xfe00
        }
        0xbf00 | 0xbf10 | 0xbf20 | 0xbf30 | 0xbf40 => w,
        0xbf50 if p.options & M_PROFILE == 0 => w,
        0xc000..=0xcfff => {
            let list = w & 255;
            let base = w >> 8 & 7;
            let load = w & 0x800 != 0;
            if list == 0 {
                return Err(Error::Invalid);
            }
            if !load || list & (1 << base) == 0 {
                modifiers |= WRITEBACK;
            }
            w & 0xf800
        }
        0xd000..=0xddff => {
            if it != 0 {
                return Err(Error::Context);
            }
            modifiers |= PRED | (w >> 8 & 15) as u64;
            flow = Flow::Conditional;
            0xd000
        }
        0xe000..=0xe7ff => {
            flow = if it != 0 && (it >> 4) < 14 {
                Flow::Conditional
            } else {
                Flow::Branch
            };
            0xe000
        }
        _ => return recognize_fallback(p, ip, w, state),
    };
    if next.a != 0 && flow != Flow::Next {
        return Err(Error::Context);
    }
    Ok((code, modifiers, flow, true, next))
}

type Recognized = (u32, u64, Flow, bool, State);

#[inline(always)]
fn recognize_vfp_common(
    mode: u32,
    ew: u32,
    modifiers: u64,
    state: State,
) -> Option<Result<Recognized>> {
    let cp = ew >> 8 & 15;
    if cp != 10 && cp != 11 {
        return None;
    }
    let norm = |c: u32| {
        if mode == 32 && c >> 28 == 14 {
            c & 0x0fff_ffff
        } else {
            c
        }
    };
    if ew >> 24 == 0xed && ew & 0x0020_0000 == 0 {
        let load = ew & 0x0010_0000 != 0;
        if mode == 16 && !load && (ew >> 16 & 15) == 15 {
            return Some(Err(Error::Invalid));
        }
        return Some(Ok((
            norm(0xed00_0000 | (ew & 0x0010_0f00)),
            modifiers,
            Flow::Next,
            true,
            state,
        )));
    }
    if ew >> 24 == 0xee {
        if ew & 16 == 0 {
            let three = ew & !0x004f_f0af;
            if matches!(
                three & !0xf00,
                0xee00_0000
                    | 0xee00_0040
                    | 0xee20_0000
                    | 0xee20_0040
                    | 0xee30_0000
                    | 0xee30_0040
                    | 0xee80_0000
            ) {
                return Some(Ok((norm(three), modifiers, Flow::Next, true, state)));
            }
            let base = ew & !0x0040_f02f;
            let key = base & !0xf00;
            if matches!(key, 0xeeb0_0040 | 0xeeb4_0040 | 0xeeb4_00c0) {
                return Some(Ok((norm(base), modifiers, Flow::Next, true, state)));
            }
            if matches!(key, 0xeeb5_0040 | 0xeeb5_00c0) && ew & 0x2f == 0 {
                return Some(Ok((norm(base), modifiers, Flow::Next, true, state)));
            }
        } else if cp == 10 {
            let rt = ew >> 12 & 15;
            if ew & 0x00ef_00ff == 0x00e1_0010 {
                let load = ew & 0x0010_0000 != 0;
                if rt == 15 && !load {
                    return Some(Err(Error::Invalid));
                }
                return Some(Ok((
                    norm(ew & 0xfff1_0fff),
                    modifiers,
                    Flow::Next,
                    true,
                    state,
                )));
            }
            if ew & 0x00e0_007f == 0x10 {
                if rt == 15 {
                    return Some(Err(Error::Invalid));
                }
                return Some(Ok((
                    norm(0xee00_0a10 | (ew & 0x0010_0000)),
                    modifiers,
                    Flow::Next,
                    true,
                    state,
                )));
            }
        }
    }
    None
}

#[inline(always)]
pub(crate) fn recognize_a32(p: &Profile, ip: u64, w: u32) -> Result<Recognized> {
    let cond = w >> 28;
    let state = State::default();
    if cond == 15 {
        if w & 0xffff_ff00 == 0xf57f_f000 {
            if w == 0xf57f_f01f {
                return Ok((w, 0, Flow::Next, true, state));
            }
            if matches!(w >> 4 & 15, 4..=6) {
                return Ok((w & !15, 0, Flow::Next, true, state));
            }
        } else if w & 0xfe00_0000 == 0xfa00_0000 {
            return Ok((0xfa00_0000, INTERWORK | LINK, Flow::Call, true, state));
        }
        return recognize_fallback(p, ip, w, state);
    }
    let mut modifiers = (PRED | u64::from(cond)).wrapping_mul(u64::from(cond < 14));
    let uw = w & 0x0fff_ffff;
    if uw & 0x0800_0000 == 0 {
        if uw & 0x0400_0000 == 0 {
            let immediate = uw >> 25 & 1 != 0;
            if !immediate && uw & 16 != 0 {
                if uw & 0x0fff_ffd0 == 0x012f_ff10 {
                    let m = uw & 15;
                    let link = uw & 32 != 0;
                    if m == 15 && link {
                        return Err(Error::Invalid);
                    }
                    modifiers |= INTERWORK | if link { LINK } else { 0 };
                    let flow = if link {
                        Flow::Call
                    } else if m == 14 {
                        Flow::Return
                    } else {
                        Flow::Indirect
                    };
                    return Ok((uw & !15, modifiers, flow, true, state));
                }
                if uw & 0x0fff_0ff0 == 0x016f_0f10 {
                    if (uw >> 12 & 15) == 15 || (uw & 15) == 15 {
                        return Err(Error::Invalid);
                    }
                    return Ok((0x016f_0f10, modifiers, Flow::Next, true, state));
                }
                if uw & 0x0f00_00f0 == 0x0000_0090 {
                    let op = uw >> 20 & 15;
                    if matches!(op, 5 | 7) {
                        return Err(Error::Unsupported);
                    }
                    let n = uw >> 16 & 15;
                    let d = uw >> 12 & 15;
                    let s = uw >> 8 & 15;
                    let m = uw & 15;
                    if n == 15 || d == 15 || s == 15 || m == 15 {
                        return Err(Error::Invalid);
                    }
                    if op <= 1 && d != 0 || op >= 4 && op != 6 && n == d {
                        return Err(Error::Invalid);
                    }
                    return Ok((uw & 0x0ff0_00f0, modifiers, Flow::Next, true, state));
                }
                if uw & 0x0e00_0090 == 0x0000_0090 && uw & 0x60 != 0 {
                    let pre = uw >> 24 & 1 != 0;
                    let add = uw >> 23 & 1 != 0;
                    let indexed = uw >> 22 & 1 == 0;
                    let wb = uw >> 21 & 1 != 0;
                    let l = uw >> 20 & 1 != 0;
                    let sh = uw >> 5 & 3;
                    if !pre && wb {
                        return recognize_fallback(p, ip, w, state);
                    }
                    let (pair, load) = match (sh, l) {
                        (1, false) => (false, false),
                        (1, true) => (false, true),
                        (2, true) => (false, true),
                        (3, true) => (false, true),
                        (2, false) => (true, true),
                        (3, false) => (true, false),
                        _ => return Err(Error::Unsupported),
                    };
                    let n = uw >> 16 & 15;
                    let d = uw >> 12 & 15;
                    let m = uw & 15;
                    if n == 15 && (wb || !pre || pair && (!load || indexed)) {
                        return Err(Error::Unsupported);
                    }
                    if (!pre || wb) && (n == d || pair && n == d + 1)
                        || pair && (d & 1 != 0 || d >= 14)
                        || indexed
                            && (m == 15
                                || uw & 0xf00 != 0
                                || pair && load && (m == d || m == d + 1))
                    {
                        return Err(Error::Invalid);
                    }
                    if d == 15 {
                        return Err(Error::Unsupported);
                    }
                    if !pre || wb {
                        modifiers |= WRITEBACK;
                        if !pre {
                            modifiers |= POST_INDEX;
                        }
                    }
                    if indexed {
                        modifiers |= INDEXED;
                        if !add {
                            modifiers |= SUBTRACT_INDEX;
                        }
                    }
                    return Ok((uw & 0x0f70_00f0, modifiers, Flow::Next, true, state));
                }
                return recognize_fallback(p, ip, w, state);
            }
            let op = uw >> 21 & 15;
            let s = uw >> 20 & 1 != 0;
            let d = uw >> 12 & 15;
            let n = uw >> 16 & 15;
            let test = (8..=11).contains(&op);
            let mov = matches!(op, 13 | 15);
            if test && !s {
                if immediate {
                    if matches!(uw & 0x0ff0_0000, 0x0300_0000 | 0x0340_0000) {
                        if d == 15 {
                            return Err(Error::Invalid);
                        }
                        return Ok((uw & 0x0ff0_0000, modifiers, Flow::Next, true, state));
                    }
                    if uw & 0x0fff_ff00 == 0x0320_f000 && (uw & 255) <= 5 {
                        return Ok((uw, modifiers, Flow::Next, true, state));
                    }
                }
                return recognize_fallback(p, ip, w, state);
            }
            if test && d != 0 || mov && n != 0 {
                return recognize_fallback(p, ip, w, state);
            }
            if immediate && n == 15 && !s && matches!(op, 2 | 4) && d != 15 {
                return Ok((0x028f_0000, modifiers, Flow::Next, true, state));
            }
            let mut flow = Flow::Next;
            if d == 15 {
                if s {
                    return Err(Error::Unsupported);
                }
                flow = if op == 13 && uw & 0x0200_0fff == 14 {
                    Flow::Return
                } else {
                    Flow::Indirect
                };
                modifiers |= INTERWORK;
            }
            if immediate {
                modifiers |= ((uw >> 8 & 15) as u64) << 24;
            }
            Ok((uw & 0x0ff0_0000, modifiers, flow, true, state))
        } else {
            if uw & 0x0200_0010 == 0x0200_0010 {
                let d = uw >> 12 & 15;
                let m = uw & 15;
                if matches!(
                    uw & 0x0fff_0ff0,
                    0x06bf_0f30 | 0x06bf_0fb0 | 0x06ff_0f30 | 0x06ff_0fb0
                ) {
                    if d == 15 || m == 15 {
                        return Err(Error::Invalid);
                    }
                    return Ok((uw & 0x0fff_0ff0, modifiers, Flow::Next, true, state));
                }
                if matches!(
                    uw & 0x0fff_03f0,
                    0x06af_0070 | 0x06bf_0070 | 0x06ef_0070 | 0x06ff_0070
                ) {
                    if d == 15 || m == 15 {
                        return Err(Error::Invalid);
                    }
                    return Ok((uw & 0x0fff_03f0, modifiers, Flow::Next, true, state));
                }
                if matches!(uw & 0x0fe0_0070, 0x07a0_0050 | 0x07e0_0050) {
                    let lsb = uw >> 7 & 31;
                    let field = uw >> 16 & 31;
                    if field + lsb >= 32 || d == 15 || m == 15 {
                        return Err(Error::Invalid);
                    }
                    return Ok((uw & 0x0fe0_0070, modifiers, Flow::Next, true, state));
                }
                if uw & 0x0fe0_0070 == 0x07c0_0010 {
                    let lsb = uw >> 7 & 31;
                    let field = uw >> 16 & 31;
                    if field < lsb || d == 15 {
                        return Err(Error::Invalid);
                    }
                    let code = if m == 15 { 0x07c0_001f } else { 0x07c0_0010 };
                    return Ok((code, modifiers, Flow::Next, true, state));
                }
                return recognize_fallback(p, ip, w, state);
            }
            let pre = uw >> 24 & 1 != 0;
            let add = uw >> 23 & 1 != 0;
            let byte = uw >> 22 & 1 != 0;
            let wb = uw >> 21 & 1 != 0;
            let l = uw >> 20 & 1 != 0;
            let n = uw >> 16 & 15;
            let d = uw >> 12 & 15;
            let m = uw & 15;
            let indexed = uw >> 25 & 1 != 0;
            let unpriv = !pre && wb;
            if unpriv {
                modifiers |= UNPRIVILEGED;
            }
            if n == 15 && (wb || !pre) {
                return Err(Error::Unsupported);
            }
            if (!pre || wb) && n == d || indexed && m == 15 {
                return Err(Error::Invalid);
            }
            let mut flow = Flow::Next;
            if d == 15 && !(!l && !byte && unpriv) && (l || byte || indexed) {
                if l && !byte && unpriv {
                    return Err(Error::Invalid);
                }
                if byte || !l {
                    return Err(Error::Unsupported);
                }
                flow = if n == 13 && !pre && !indexed && add && uw & 4095 == 4 {
                    Flow::Return
                } else {
                    Flow::Indirect
                };
                modifiers |= INTERWORK;
            }
            if !pre || wb {
                modifiers |= WRITEBACK;
                if !pre {
                    modifiers |= POST_INDEX;
                }
            }
            if indexed {
                modifiers |= INDEXED;
                if !add {
                    modifiers |= SUBTRACT_INDEX;
                }
            }
            Ok((uw & 0x0f70_0000, modifiers, flow, true, state))
        }
    } else if uw & 0x0400_0000 == 0 {
        if uw & 0x0200_0000 != 0 {
            let link = uw >> 24 & 1 != 0;
            let flow = if link {
                modifiers |= LINK;
                Flow::Call
            } else if cond < 14 {
                Flow::Conditional
            } else {
                Flow::Branch
            };
            Ok((uw & 0x0f00_0000, modifiers, flow, true, state))
        } else {
            let special = uw & 0x0040_0000 != 0;
            let base = uw >> 16 & 15;
            let list = uw & 0xffff;
            let wb = uw >> 21 & 1 != 0;
            let load = uw >> 20 & 1 != 0;
            let addr = uw >> 23 & 3;
            if special
                || base == 15
                || list == 0
                || list & 0x8000 != 0
                || (wb && load && list & (1 << base) != 0)
            {
                return recognize_fallback(p, ip, w, state);
            }
            if wb {
                modifiers |= WRITEBACK;
            }
            let stack = base == 13 && wb && ((load && addr == 1) || (!load && addr == 2));
            let code = (uw & 0x0ff0_0000) | if stack { 0xd0000 } else { 0 };
            Ok((code, modifiers, Flow::Next, true, state))
        }
    } else {
        if p.options & NO_FP == 0
            && p.extensions_1 == 0
            && let Some(res) = recognize_vfp_common(32, uw | 0xe000_0000, modifiers, state)
        {
            return res;
        }
        recognize_fallback(p, ip, w, state)
    }
}

#[inline(never)]
pub(crate) fn recognize_t32(p: &Profile, ip: u64, w: u32, state: State) -> Result<Recognized> {
    predication::validate_state(*p, state)?;
    if state != State::default() || thumb16::baseline(*p) {
        return recognize_fallback(p, ip, w, state);
    }
    if thumb_imm::matches(w) {
        let code = thumb_imm::recognize(*p, w)?;
        return Ok((code, 0, Flow::Next, true, state));
    }
    if matches!(w & 0xf800_d000, 0xf000_9000 | 0xf000_d000) {
        let code = w & 0xf800_d000;
        let link = code != 0xf000_9000;
        let (modifiers, flow) = if link {
            (LINK, Flow::Call)
        } else {
            (0, Flow::Branch)
        };
        return Ok((code, modifiers, flow, true, state));
    }
    if w & 0xfe00_8000 == 0xea00_0000 {
        if (p.options & M_PROFILE != 0 && w >> 20 == 0xea5) || w >> 20 == 0xeac {
            return recognize_fallback(p, ip, w, state);
        }
        let code = thumb_shift::recognize(*p, w)?;
        return Ok((code, 0, Flow::Next, true, state));
    }
    if w & 0xfe00_0000 == 0xf800_0000 {
        let key = w & 0xff70_0000;
        let (width, load) = match key {
            0xf800_0000 => (8, false),
            0xf810_0000 => (8, true),
            0xf820_0000 => (16, false),
            0xf830_0000 => (16, true),
            0xf840_0000 => (32, false),
            0xf850_0000 => (32, true),
            0xf910_0000 => (8, true),
            0xf930_0000 => (16, true),
            _ => return recognize_fallback(p, ip, w, state),
        };
        let d = w >> 12 & 15;
        if d == 15 && matches!(key, 0xf810_0000 | 0xf830_0000 | 0xf910_0000) {
            return recognize_fallback(p, ip, w, state);
        }
        let base = w >> 16 & 15;
        let up = w & 0x0080_0000 != 0;
        if key == 0xf930_0000
            && d == 15
            && (base == 15 || up || w & 0x800 == 0 || w & 0xf00 == 0xc00)
        {
            return Err(Error::Unsupported);
        }
        let mut modifiers = 0u64;
        let code = if base == 15 {
            if !load {
                return Err(Error::Invalid);
            }
            key | 0xf0000
        } else if up {
            key | 0x0080_0000
        } else if w & 0x800 != 0 {
            let pre = w & 1024 != 0;
            let u = w & 512 != 0;
            let wb = w & 256 != 0;
            if !wb && !pre {
                return Err(Error::Unsupported);
            }
            if !wb && u {
                return recognize_fallback(p, ip, w, state);
            }
            if wb {
                modifiers |= WRITEBACK;
            }
            if !pre {
                modifiers |= POST_INDEX;
            }
            key | w & 0xf00
        } else {
            if w & 0xfc0 != 0 {
                return Err(Error::Invalid);
            }
            modifiers |= INDEXED;
            key
        };
        let pc = (ip as u32).wrapping_add(4);
        let available = thumb_mem::constraint(*p, w, pc).is_none();
        let mut flow = Flow::Next;
        if d == 15 && load && width == 32 {
            flow = if code == 0xf850_0b00 && base == 13 && (w & 255) == 4 {
                Flow::Return
            } else {
                Flow::Indirect
            };
            modifiers |= INTERWORK;
        }
        return Ok((code, modifiers, flow, available, state));
    }
    if p.options & M_PROFILE == 0 {
        if matches!(w & 0xffc0_0000, 0xe880_0000 | 0xe900_0000) {
            let list = w & 0xffff;
            let base = w >> 16 & 15;
            let wb = w >> 21 & 1 != 0;
            let load = w >> 20 & 1 != 0;
            let addr = w >> 23 & 3;
            if list.count_ones() < 2
                || list & 0x2000 != 0
                || list & 0xc000 == 0xc000
                || base == 15
                || wb && list & (1 << base) != 0
                || !load && list & 0x8000 != 0
            {
                return Err(Error::Invalid);
            }
            let mut modifiers = if wb { WRITEBACK } else { 0 };
            let stack = base == 13 && wb && ((load && addr == 1) || (!load && addr == 2));
            let code = (w & 0x0ff0_0000) | 0xe000_0000 | if stack { 0xd0000 } else { 0 };
            let mut flow = Flow::Next;
            if load && list & 0x8000 != 0 {
                flow = if stack { Flow::Return } else { Flow::Indirect };
                modifiers |= INTERWORK;
            }
            return Ok((code, modifiers, flow, true, state));
        }
        if w & 0xfe40_0000 == 0xe840_0000 && w & 0x0120_0000 != 0 {
            let base = w >> 16 & 15;
            let wb = w & (1 << 21) != 0;
            let load = w & (1 << 20) != 0;
            let post = w & (1 << 24) == 0;
            if base == 15 && !load {
                return Err(Error::Invalid);
            }
            let pc = (ip as u32).wrapping_add(4);
            let available = thumb_mem::constraint(*p, w, pc).is_none();
            let modifiers = (if wb { WRITEBACK } else { 0 }) | (if post { POST_INDEX } else { 0 });
            let code = (w & 0xff70_0000) | if base == 15 { 0xf0000 } else { 0 };
            return Ok((code, modifiers, Flow::Next, available, state));
        }
        if w & 0xffff_ff00 == 0xf3bf_8f00 {
            if w == 0xf3bf_8f2f {
                return Ok((w, 0, Flow::Next, true, state));
            }
            if matches!(w >> 4 & 15, 4..=6) {
                return Ok((w & !15, 0, Flow::Next, true, state));
            }
        }
        match w >> 24 {
            0xfb => {
                let n = w >> 16 & 15;
                let a = w >> 12 & 15;
                let d = w >> 8 & 15;
                let m = w & 15;
                if w & 0xfff0_f0f0 == 0xfb00_f000 {
                    if d == 15 || n == 15 || m == 15 {
                        return Err(Error::Invalid);
                    }
                    return Ok((0xfb00_f000, 0, Flow::Next, true, state));
                }
                if matches!(w & 0xfff0_00f0, 0xfb00_0000 | 0xfb00_0010) {
                    if d == 15 || n == 15 || m == 15 || a == 15 {
                        return Err(Error::Invalid);
                    }
                    return Ok((w & 0xfff0_00f0, 0, Flow::Next, true, state));
                }
                if matches!(w & 0xfff0_00f0, 0xfba0_0000 | 0xfb80_0000) {
                    if a == d || a == 15 || d == 15 || n == 15 || m == 15 {
                        return Err(Error::Invalid);
                    }
                    return Ok((w & 0xfff0_00f0, 0, Flow::Next, true, state));
                }
            }
            0xfa => {
                if matches!(
                    w & 0xfff0_f0f0,
                    0xfab0_f080 | 0xfa90_f080 | 0xfa90_f090 | 0xfa90_f0a0 | 0xfa90_f0b0
                ) {
                    let n = w >> 16 & 15;
                    let d = w >> 8 & 15;
                    let m = w & 15;
                    if n != m || d == 15 || m == 15 {
                        return Err(Error::Invalid);
                    }
                    return Ok((w & 0xfff0_f0f0, 0, Flow::Next, true, state));
                }
            }
            0xf3 => {
                let d = w >> 8 & 15;
                let n = w >> 16 & 15;
                let lsb = (w >> 10 & 28) | (w >> 6 & 3);
                let field = w & 31;
                if matches!(w & 0xfff0_8020, 0xf3c0_0000 | 0xf340_0000) {
                    if field + lsb >= 32 || d == 15 || n == 15 {
                        return Err(Error::Invalid);
                    }
                    return Ok((w & 0xfff0_8020, 0, Flow::Next, true, state));
                }
                if w & 0xffff_8020 == 0xf36f_0000 {
                    if field < lsb || d == 15 {
                        return Err(Error::Invalid);
                    }
                    return Ok((0xf36f_0000, 0, Flow::Next, true, state));
                }
                if w & 0xfff0_8020 == 0xf360_0000 {
                    if field < lsb || d == 15 {
                        return Err(Error::Invalid);
                    }
                    return Ok((0xf360_0000, 0, Flow::Next, true, state));
                }
            }
            0xed | 0xee if p.options & NO_FP == 0 && p.extensions_1 == 0 => {
                if let Some(res) = recognize_vfp_common(16, w, 0, state) {
                    return res;
                }
            }
            _ => {}
        }
    }
    recognize_fallback(p, ip, w, state)
}

pub(super) fn thumb(i: &mut Instruction<'_>, w: u32, s: State) -> Result<State> {
    let pc = (i.ip as u32).wrapping_add(4);
    predication::validate_state(i.profile, s)?;
    if thumb16::baseline(i.profile) && w > 0xffff && !thumb16::baseline_wide(w) {
        return Err(Error::Profile);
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
    if i.profile.extensions_1 & cde::MASK != 0 && cde::decode(i, w)? {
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
        && (i.profile.options & MVE != 0 || i.profile.extensions_1 & mve::MAIN != 0)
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
        if !predication::valid_it(first as u64, u64::from(w & 15)) {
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
            i.effects.written = if op == 0 { NF | ZF } else { NZCV }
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
