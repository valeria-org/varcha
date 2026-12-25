//! Compact borrowed MIPS instruction views and streaming scanner.
//!
//! [`CompactDecoder`] validates and reads 16-bit and 32-bit MIPS, microMIPS,
//! and MIPS16e/MIPS16e2 instructions into a 32-byte [`CompactInstruction`]
//! view while preserving exact delay-slot [`State`] transitions.

use crate::{
    check_profile, decode_checked, decode_inst_subisa,
    fast::{
        CFG_ALT_FR, CFG_BE, CFG_R6, CFG_SUBISA, CFG_WIDE, RF_DELAYED, RF_LIKELY, cold_ip_err,
        cold_short, fast_cfg_of, flat_lookup, ip_bad_mask_of, recognize_std_ext_compact,
        recognize_std_ext_inst_packed, restricted_follower_fast, slot_a_base_of, slot_check,
        unavail_mask_u16, unpack_err, unpack_zf_head,
    },
    pack_profile_slot, scan_subisa, unpack_profile, unpack_state,
};
use varcha_core::{Error, Flow, Instruction, Operand, Profile, Result, State, Summary};

/// Reusable compact decoder for a validated MIPS [`Profile`].
#[derive(Clone, Debug)]
pub struct CompactDecoder {
    options: u64,
    ip_bad_mask: u64,
    slot_a_base: u64,
    mode: u32,
    base_meta: u32,
    unavail_mask: u16,
    fast_cfg: u8,
}

const _: () = assert!(core::mem::size_of::<CompactDecoder>() <= 40);

/// Borrowed 32-byte view of one decoded 2-byte or 4-byte MIPS instruction.
///
/// Stores the borrowed wire slice, address, packed profile/slot/flow/availability
/// metadata, and form ID without building a full [`Instruction`] record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactInstruction<'a> {
    bytes: &'a [u8],
    ip: u64,
    // Bits 0..18: packed options; bit 18: mode == 64; bits 19..24: incoming
    // delay-slot descriptor; bits 24..27: Flow; bit 27: available; 28..32: 0.
    meta: u32,
    code: u32,
}

const _: () = assert!(core::mem::size_of::<CompactInstruction<'_>>() == 32);

const FLOW_SHIFT: u32 = 24;
const AVAIL_BIT: u32 = 1 << 27;
const READ_ERR_BIT: u32 = 1 << 31;

#[inline(always)]
const fn flow_from_bits(bits: u8) -> Flow {
    match bits {
        0 => Flow::Next,
        1 => Flow::Branch,
        2 => Flow::Conditional,
        3 => Flow::Call,
        4 => Flow::Return,
        5 => Flow::Indirect,
        6 => Flow::Trap,
        _ => Flow::Stop,
    }
}

#[inline(always)]
fn next_slot_state(slot_a_base: u64, ip: u64, rf: u8) -> State {
    let delayed = rf & RF_DELAYED != 0;
    State {
        a: if delayed {
            slot_a_base | (u64::from(rf & RF_LIKELY) << 3)
        } else {
            0
        },
        b: if delayed { ip } else { 0 },
    }
}

#[cold]
#[inline(never)]
fn pack_read_err(e: Error) -> (u64, u64) {
    let (tag, payload): (u32, usize) = match e {
        Error::NeedMore(n) => (0, n),
        Error::Truncated => (1, 0),
        Error::Invalid => (2, 0),
        Error::Unsupported => (3, 0),
        Error::Profile => (4, 0),
        Error::Operand => (5, 0),
        Error::Range => (6, 0),
        Error::Capacity(n) => (7, n),
        Error::Scratch(n) => (8, n),
        Error::Context => (9, 0),
        Error::Unbound => (10, 0),
        Error::Overlap => (11, 0),
        Error::Alignment => (12, 0),
        Error::Overflow => (13, 0),
    };
    (u64::from(READ_ERR_BIT | tag) | ((payload as u64) << 32), 0)
}

#[cold]
#[inline(never)]
fn unpack_read_err(raw: u64) -> Error {
    let tag = (raw as u32) & 0x0f;
    let payload = (raw >> 32) as usize;
    match tag {
        0 => Error::NeedMore(payload),
        1 => Error::Truncated,
        2 => Error::Invalid,
        3 => Error::Unsupported,
        4 => Error::Profile,
        5 => Error::Operand,
        6 => Error::Range,
        7 => Error::Capacity(payload),
        8 => Error::Scratch(payload),
        9 => Error::Context,
        10 => Error::Unbound,
        11 => Error::Overlap,
        12 => Error::Alignment,
        _ => Error::Overflow,
    }
}

#[inline(never)]
fn read_subisa_slow(
    dec: &CompactDecoder,
    bytes: &[u8],
    ip: u64,
    state: State,
    final_input: bool,
) -> (u64, u64) {
    let p = dec.profile();
    let res = if dec.options & crate::MICROMIPS != 0 {
        crate::micro::decode(p, bytes, ip, state, final_input)
    } else {
        crate::mips16::decode(p, bytes, ip, state, final_input)
    };
    match res {
        Ok((inst, next)) => {
            debug_assert!((next.a == 0 && next.b == 0) || (next.a != 0 && next.b == ip));
            let slot_desc = crate::slot_desc_from_mods(inst.modifiers);
            let len4 = u32::from(inst.bytes.len() == 4);
            let avail = if inst.available { AVAIL_BIT } else { 0 };
            let meta = dec.base_meta
                | (u32::from(slot_desc) << 19)
                | (u32::from(inst.flow as u8) << FLOW_SHIFT)
                | avail
                | (len4 << 28);
            (u64::from(meta) | (u64::from(inst.code) << 32), next.a)
        }
        Err(e) => pack_read_err(e),
    }
}

#[inline(always)]
fn micro32_compact_fast(dec: &CompactDecoder, w: u32) -> Option<u64> {
    let op = w >> 26;
    let r6 = dec.fast_cfg & CFG_R6 != 0;
    let wide = dec.fast_cfg & CFG_WIDE != 0;
    let base4 = dec.base_meta | AVAIL_BIT | (1 << 28);
    match op {
        0 => {
            let k = w & 0x7ff;
            match k {
                0x00 | 0x40 | 0x80 | 0xc0 | 0x10 | 0x50 | 0x90 | 0xd0 | 0x110 | 0x150 | 0x190
                | 0x1d0 | 0x250 | 0x290 | 0x2d0 | 0x310 | 0x350 | 0x390 => {
                    Some(u64::from(base4) | (u64::from(k) << 32))
                }
                0x18 | 0x58 | 0x98 | 0xd8 | 0x118 | 0x158 | 0x198 | 0x1d8 | 0x140 | 0x180 if r6 => {
                    Some(u64::from(base4) | (u64::from(k) << 32))
                }
                0x18 | 0x58 | 0x118 | 0x210 if !r6 => Some(u64::from(base4) | (u64::from(k) << 32)),
                _ if matches!(k & 63, 12 | 44) => {
                    let insert = (k & 63) == 12;
                    let sa = (w >> 11) & 31;
                    let lsb = k >> 6;
                    if (insert && sa < lsb) || (!insert && sa + lsb >= 32) {
                        None
                    } else {
                        Some(u64::from(base4) | (u64::from(k & 63) << 32))
                    }
                }
                _ => {
                    let low = w & 0xffff;
                    if matches!(low, 0x2b3c | 0x3b3c | 0x7b3c | 0x4b3c | 0x5b3c) {
                        Some(u64::from(base4) | (u64::from(low) << 32))
                    } else {
                        None
                    }
                }
            }
        }
        4 => {
            let code = if r6 && ((w >> 16) & 31) == 0 {
                (w & 0xfc00_0000) | 1
            } else {
                w & 0xfc00_0000
            };
            Some(u64::from(base4) | (u64::from(code) << 32))
        }
        5..=7 | 12..=15 | 20 | 28 | 36 | 44 | 52 | 62 | 63 => {
            Some(u64::from(base4) | (u64::from(w & 0xfc00_0000) << 32))
        }
        23 | 54 | 55 if wide => Some(u64::from(base4) | (u64::from(w & 0xfc00_0000) << 32)),
        21 | 38 | 39 | 46 | 47 if dec.fast_cfg & CFG_ALT_FR == 0 => {
            let (fixed_code, std_w) = crate::micro::cop1::project_nonbranch(dec.profile(), w)?;
            let (e, _) = flat_lookup(dec.fast_cfg, std_w);
            let flags = (e >> 32) as u32;
            if (flags as i32) >= 0 && (std_w & (e as u32)) == 0 {
                let flow = flags & 7;
                let avail = u32::from((flags & u32::from(dec.unavail_mask)) == 0);
                let meta = dec.base_meta | (flow << FLOW_SHIFT) | (avail << 27) | (1 << 28);
                Some(u64::from(meta) | (u64::from(fixed_code) << 32))
            } else {
                None
            }
        }
        _ => None,
    }
}

#[inline(never)]
fn read_subisa_packed(
    dec: &CompactDecoder,
    bytes: &[u8],
    ip: u64,
    state: State,
    final_input: bool,
) -> (u64, u64) {
    if (ip & dec.ip_bad_mask) != 0 {
        return pack_read_err(cold_ip_err(&dec.profile(), ip));
    }
    if (state.a | state.b) == 0
        && let Some(c2) = bytes.first_chunk::<2>()
    {
        let first = if dec.fast_cfg & CFG_BE != 0 {
            u16::from_be_bytes(*c2)
        } else {
            u16::from_le_bytes(*c2)
        };
        if dec.options & crate::MICROMIPS != 0 {
            if crate::micro::length(first) == 2 {
                if let Some(head) = crate::micro16_head(first) {
                    let meta =
                        dec.base_meta | (u32::from(head.flow as u8) << FLOW_SHIFT) | AVAIL_BIT;
                    return (u64::from(meta) | (u64::from(head.code) << 32), 0);
                }
            } else if let Some(c4) = bytes.first_chunk::<4>() {
                let second = if dec.fast_cfg & CFG_BE != 0 {
                    u16::from_be_bytes([c4[2], c4[3]])
                } else {
                    u16::from_le_bytes([c4[2], c4[3]])
                };
                let w = (u32::from(first) << 16) | u32::from(second);
                if let Some(raw) = micro32_compact_fast(dec, w) {
                    return (raw, 0);
                }
            }
        } else if let Some((code, flow, _)) = crate::mips16_head(first) {
            let meta = dec.base_meta | (u32::from(flow as u8) << FLOW_SHIFT) | AVAIL_BIT;
            return (u64::from(meta) | (u64::from(code) << 32), 0);
        }
    }
    read_subisa_slow(dec, bytes, ip, state, final_input)
}

#[inline(never)]
fn read_std_non_le(
    dec: &CompactDecoder,
    bytes: &[u8],
    ip: u64,
    state: State,
    final_input: bool,
) -> (u64, u64) {
    let res = if dec.fast_cfg & CFG_ALT_FR != 0 {
        read_std_alt_fr(dec, bytes, ip, state, final_input)
    } else {
        read_std_inner::<true>(dec, bytes, ip, state, final_input)
    };
    match res {
        Ok((v, next)) => {
            debug_assert!((next.a == 0 && next.b == 0) || (next.a != 0 && next.b == ip));
            (
                u64::from(v.meta | (1 << 28)) | (u64::from(v.code) << 32),
                next.a,
            )
        }
        Err(e) => pack_read_err(e),
    }
}

#[inline(never)]
fn read_std_alt_fr<'a>(
    dec: &'a CompactDecoder,
    bytes: &'a [u8],
    ip: u64,
    state: State,
    final_input: bool,
) -> Result<(CompactInstruction<'a>, State)> {
    if (ip & dec.ip_bad_mask) != 0 {
        return Err(cold_ip_err(&dec.profile(), ip));
    }
    let (slot_bad, slot_bits) = slot_check(dec.fast_cfg, dec.slot_a_base, ip, state);
    if slot_bad {
        return Err(Error::Context);
    }
    let Some(chunk4) = bytes.first_chunk::<4>() else {
        return Err(cold_short(bytes, final_input));
    };
    let w = if dec.fast_cfg & CFG_BE != 0 {
        u32::from_be_bytes(*chunk4)
    } else {
        u32::from_le_bytes(*chunk4)
    };
    let packed = recognize_std_ext_compact(&dec.profile(), dec.fast_cfg, w);
    if (packed as i64) < 0 {
        return Err(unpack_err(packed));
    }
    let code = packed as u32;
    let flow = ((packed >> 32) & 7) as u32;
    let avail = ((packed >> 35) & 1) as u32;
    let rf = ((packed >> 36) & 15) as u8;
    if slot_bits != 0 && restricted_follower_fast(w, rf) {
        return Err(Error::Context);
    }
    let next = next_slot_state(dec.slot_a_base, ip, rf);
    let meta = dec.base_meta | slot_bits | (flow << FLOW_SHIFT) | (avail << 27);
    Ok((
        CompactInstruction {
            bytes: &chunk4[..],
            ip,
            meta,
            code,
        },
        next,
    ))
}

#[inline(never)]
fn scan_non_le(
    dec: &CompactDecoder,
    bytes: &[u8],
    ip: u64,
    state: State,
    position: usize,
    final_input: bool,
) -> Result<(Summary, State)> {
    if dec.fast_cfg & CFG_SUBISA != 0 {
        return scan_subisa(&dec.profile(), bytes, ip, state, position, final_input);
    }
    scan_std_inner::<true>(dec, bytes, ip, state, position, final_input)
}

#[inline(never)]
fn decode_inst_non_le_packed(
    dec: &CompactDecoder,
    bytes: &[u8],
    ip: u64,
    state: State,
    final_input: bool,
    out_next_a: &mut u64,
) -> (u64, u64) {
    let res = if dec.fast_cfg & CFG_SUBISA != 0 {
        decode_inst_subisa(&dec.profile(), bytes, ip, state, final_input)
    } else if dec.fast_cfg & CFG_ALT_FR != 0 {
        decode_inst_alt_fr(dec, bytes, ip, state, final_input)
    } else {
        decode_inst_std_inner::<true>(dec, bytes, ip, state, final_input)
    };
    match res {
        Ok((inst, next)) => {
            debug_assert!((next.a == 0 && next.b == 0) || (next.a != 0 && next.b == ip));
            *out_next_a = next.a;
            let slot_and_flags = inst.raw_slot_bits() | inst.raw_flags();
            (
                u64::from(slot_and_flags) | (u64::from(inst.code()) << 32),
                inst.modifiers(),
            )
        }
        Err(e) => pack_read_err(e),
    }
}

#[inline(never)]
fn decode_inst_alt_fr(
    dec: &CompactDecoder,
    bytes: &[u8],
    ip: u64,
    state: State,
    final_input: bool,
) -> Result<(crate::Inst, State)> {
    if (ip & dec.ip_bad_mask) != 0 {
        return Err(cold_ip_err(&dec.profile(), ip));
    }
    let (slot_bad, slot_bits) = slot_check(dec.fast_cfg, dec.slot_a_base, ip, state);
    if slot_bad {
        return Err(Error::Context);
    }
    let Some(chunk4) = bytes.first_chunk::<4>() else {
        return Err(cold_short(bytes, final_input));
    };
    let w = if dec.fast_cfg & CFG_BE != 0 {
        u32::from_be_bytes(*chunk4)
    } else {
        u32::from_le_bytes(*chunk4)
    };
    let (meta_rf, base_mods) = recognize_std_ext_inst_packed(&dec.profile(), dec.fast_cfg, w);
    if (meta_rf as i64) < 0 {
        return Err(unpack_err(meta_rf));
    }
    let code = meta_rf as u32;
    let inst_flags = (meta_rf >> 32) as u8 as u32;
    let rf = ((meta_rf >> 40) & 15) as u8;
    if slot_bits != 0 && restricted_follower_fast(w, rf) {
        return Err(Error::Context);
    }
    let next = next_slot_state(dec.slot_a_base, ip, rf);
    let slot_mods = u64::from((slot_bits >> 19) & 3) << 2;
    Ok((
        crate::Inst::from_raw(
            ip,
            base_mods | slot_mods,
            *chunk4,
            code,
            dec.base_meta | slot_bits,
            inst_flags | (1 << 4),
        ),
        next,
    ))
}

#[inline(always)]
fn read_std_inner<'a, const BE: bool>(
    dec: &'a CompactDecoder,
    bytes: &'a [u8],
    ip: u64,
    state: State,
    final_input: bool,
) -> Result<(CompactInstruction<'a>, State)> {
    if (ip & dec.ip_bad_mask) != 0 {
        return Err(cold_ip_err(&dec.profile(), ip));
    }
    let (slot_bad, slot_bits) = slot_check(dec.fast_cfg, dec.slot_a_base, ip, state);
    if slot_bad {
        return Err(Error::Context);
    }
    let Some(chunk4) = bytes.first_chunk::<4>() else {
        return Err(cold_short(bytes, final_input));
    };
    let w = if BE {
        u32::from_be_bytes(*chunk4)
    } else {
        u32::from_le_bytes(*chunk4)
    };
    let (e, mask) = flat_lookup(dec.fast_cfg, w);
    let flags = (e >> 32) as u32;
    if (flags as i32) >= 0 && (w & (e as u32)) == 0 {
        let code = w & mask;
        let flow = flags & 7;
        let avail = u32::from((flags & u32::from(dec.unavail_mask)) == 0);
        let delayed = flags & 8 != 0;
        let restr = (flags & 0x68 != 0) || w == 0x0000_0140;
        if slot_bits != 0 && restr {
            return Err(Error::Context);
        }
        let next = if delayed {
            let likely = (flags & 16) | (((flags >> 7) & (w >> 17) & 1) << 4);
            State {
                a: dec.slot_a_base | u64::from(likely),
                b: ip,
            }
        } else {
            State::default()
        };
        let meta = dec.base_meta | slot_bits | (flow << FLOW_SHIFT) | (avail << 27);
        return Ok((
            CompactInstruction {
                bytes: &chunk4[..],
                ip,
                meta,
                code,
            },
            next,
        ));
    }
    let packed = recognize_std_ext_compact(&dec.profile(), dec.fast_cfg, w);
    if (packed as i64) < 0 {
        return Err(unpack_err(packed));
    }
    let code = packed as u32;
    let flow = ((packed >> 32) & 7) as u32;
    let avail = ((packed >> 35) & 1) as u32;
    let rf = ((packed >> 36) & 15) as u8;
    if slot_bits != 0 && restricted_follower_fast(w, rf) {
        return Err(Error::Context);
    }
    let next = next_slot_state(dec.slot_a_base, ip, rf);
    let meta = dec.base_meta | slot_bits | (flow << FLOW_SHIFT) | (avail << 27);
    Ok((
        CompactInstruction {
            bytes: &chunk4[..],
            ip,
            meta,
            code,
        },
        next,
    ))
}

#[inline(always)]
fn scan_std_inner<const BE: bool>(
    dec: &CompactDecoder,
    bytes: &[u8],
    ip: u64,
    state: State,
    position: usize,
    final_input: bool,
) -> Result<(Summary, State)> {
    if (ip & dec.ip_bad_mask) != 0 {
        return Err(cold_ip_err(&dec.profile(), ip));
    }
    let (slot_bad, slot_bits) = slot_check(dec.fast_cfg, dec.slot_a_base, ip, state);
    if slot_bad {
        return Err(Error::Context);
    }
    let Some(chunk4) = bytes.first_chunk::<4>() else {
        return Err(cold_short(bytes, final_input));
    };
    let w = if BE {
        u32::from_be_bytes(*chunk4)
    } else {
        u32::from_le_bytes(*chunk4)
    };
    let (e, mask) = flat_lookup(dec.fast_cfg, w);
    let flags = (e >> 32) as u32;
    if (flags as i32) >= 0 && (w & (e as u32)) == 0 && (dec.fast_cfg & CFG_ALT_FR == 0) {
        let code = w & mask;
        let flow = (flags & 7) as u8;
        let avail = (flags & u32::from(dec.unavail_mask)) == 0;
        let delayed = flags & 8 != 0;
        let restr = (flags & 0x68 != 0) || w == 0x0000_0140;
        if slot_bits != 0 && restr {
            return Err(Error::Context);
        }
        let next = if delayed {
            let likely = (flags & 16) | (((flags >> 7) & (w >> 17) & 1) << 4);
            State {
                a: dec.slot_a_base | u64::from(likely),
                b: ip,
            }
        } else {
            State::default()
        };
        return Ok((
            Summary {
                position,
                ip,
                len: 4,
                advance: 4,
                code,
                flow: flow_from_bits(flow),
                available: avail,
            },
            next,
        ));
    }
    let packed = recognize_std_ext_compact(&dec.profile(), dec.fast_cfg, w);
    if (packed as i64) < 0 {
        return Err(unpack_err(packed));
    }
    let code = packed as u32;
    let flow = ((packed >> 32) & 7) as u8;
    let avail = ((packed >> 35) & 1) != 0;
    let rf = ((packed >> 36) & 15) as u8;
    if slot_bits != 0 && restricted_follower_fast(w, rf) {
        return Err(Error::Context);
    }
    let next = next_slot_state(dec.slot_a_base, ip, rf);
    Ok((
        Summary {
            position,
            ip,
            len: 4,
            advance: 4,
            code,
            flow: flow_from_bits(flow),
            available: avail,
        },
        next,
    ))
}

#[inline(always)]
fn decode_inst_std_inner<const BE: bool>(
    dec: &CompactDecoder,
    bytes: &[u8],
    ip: u64,
    state: State,
    final_input: bool,
) -> Result<(crate::Inst, State)> {
    if (ip & dec.ip_bad_mask) != 0 {
        return Err(cold_ip_err(&dec.profile(), ip));
    }
    let (slot_bad, slot_bits) = slot_check(dec.fast_cfg, dec.slot_a_base, ip, state);
    if slot_bad {
        return Err(Error::Context);
    }
    let Some(chunk4) = bytes.first_chunk::<4>() else {
        return Err(cold_short(bytes, final_input));
    };
    let w = if BE {
        u32::from_be_bytes(*chunk4)
    } else {
        u32::from_le_bytes(*chunk4)
    };
    let (e, mask) = flat_lookup(dec.fast_cfg, w);
    let flags = (e >> 32) as u32;
    let (code, base_mods, raw_flags, next) = if (flags & 0xc000_0000) == 0 && (w & (e as u32)) == 0
    {
        let delayed = flags & 8 != 0;
        let restr = (flags & 0x68 != 0) || w == 0x0000_0140;
        if slot_bits != 0 && restr {
            return Err(Error::Context);
        }
        let next = if delayed {
            let likely = (flags & 16) | (((flags >> 7) & (w >> 17) & 1) << 4);
            State {
                a: dec.slot_a_base | u64::from(likely),
                b: ip,
            }
        } else {
            State::default()
        };
        let avail = u32::from((flags & u32::from(dec.unavail_mask)) == 0);
        let (base_mods, ops) = unpack_zf_head(flags, w);
        let raw_flags = (flags & 7) | (avail << 3) | (ops << 5);
        (w & mask, base_mods, raw_flags, next)
    } else {
        let (meta_rf, base_mods) = recognize_std_ext_inst_packed(&dec.profile(), dec.fast_cfg, w);
        if (meta_rf as i64) < 0 {
            return Err(unpack_err(meta_rf));
        }
        let code = meta_rf as u32;
        let raw_flags = (meta_rf >> 32) as u8 as u32;
        let rf = ((meta_rf >> 40) & 15) as u8;
        if slot_bits != 0 && restricted_follower_fast(w, rf) {
            return Err(Error::Context);
        }
        let next = next_slot_state(dec.slot_a_base, ip, rf);
        (code, base_mods, raw_flags, next)
    };
    let inst_flags = (raw_flags & !0x10) | 0x10;
    let slot_mods = u64::from((slot_bits >> 19) & 3) << 2;
    Ok((
        crate::Inst::from_raw(
            ip,
            base_mods | slot_mods,
            *chunk4,
            code,
            dec.base_meta | slot_bits,
            inst_flags,
        ),
        next,
    ))
}

impl CompactDecoder {
    /// Construct a compact decoder for `profile`.
    #[inline]
    pub fn new(profile: Profile) -> Result<Self> {
        check_profile(profile)?;
        let fast_cfg = fast_cfg_of(&profile);
        Ok(Self {
            options: profile.options,
            ip_bad_mask: ip_bad_mask_of(&profile),
            slot_a_base: slot_a_base_of(&profile),
            mode: profile.mode,
            base_meta: pack_profile_slot(&profile, 0),
            unavail_mask: unavail_mask_u16(&profile, fast_cfg),
            fast_cfg,
        })
    }

    /// Return the profile configured on this decoder.
    #[inline(always)]
    pub const fn profile(&self) -> Profile {
        Profile::new(varcha_core::Target::Mips, self.mode).with_options(self.options)
    }

    /// Scan one instruction without returning a full [`Instruction`] record.
    ///
    /// Matches [`crate::decode`] identically on all boundary checks, errors,
    /// and delay-slot [`State`] transitions.
    #[inline(always)]
    pub fn scan(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        position: usize,
        final_input: bool,
    ) -> Result<(Summary, State)> {
        if self.fast_cfg & (CFG_SUBISA | CFG_BE) != 0 {
            return scan_non_le(self, bytes, ip, state, position, final_input);
        }
        scan_std_inner::<false>(self, bytes, ip, state, position, final_input)
    }

    /// Decode one instruction into a borrowed 32-byte [`CompactInstruction`].
    ///
    /// Matches [`crate::decode`] identically on all boundary checks, errors,
    /// and delay-slot [`State`] transitions.
    #[inline(always)]
    pub fn read<'a>(
        &'a self,
        bytes: &'a [u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(CompactInstruction<'a>, State)> {
        if self.fast_cfg & (CFG_SUBISA | CFG_BE | CFG_ALT_FR) == 0 {
            return read_std_inner::<false>(self, bytes, ip, state, final_input);
        }
        let (raw, next_a) = if self.fast_cfg & CFG_SUBISA != 0 {
            read_subisa_packed(self, bytes, ip, state, final_input)
        } else {
            read_std_non_le(self, bytes, ip, state, final_input)
        };
        if (raw as i32) < 0 {
            return Err(unpack_read_err(raw));
        }
        let len = if raw & (1 << 28) != 0 { 4 } else { 2 };
        let meta = (raw as u32) & !(1 << 28);
        let code = (raw >> 32) as u32;
        let next = State {
            a: next_a,
            b: if next_a != 0 { ip } else { 0 },
        };
        Ok((
            CompactInstruction {
                bytes: &bytes[..len],
                ip,
                meta,
                code,
            },
            next,
        ))
    }

    /// Decode one instruction with explicit incoming delay-slot `state` into
    /// an owned 32-byte [`crate::Inst`] and next [`State`].
    #[inline(always)]
    pub fn decode_inst_state(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(crate::Inst, State)> {
        if self.fast_cfg & (CFG_SUBISA | CFG_BE | CFG_ALT_FR) == 0 {
            return decode_inst_std_inner::<false>(self, bytes, ip, state, final_input);
        }
        let mut next_a = 0u64;
        let (raw, modifiers) =
            decode_inst_non_le_packed(self, bytes, ip, state, final_input, &mut next_a);
        if (raw as i32) < 0 {
            return Err(unpack_read_err(raw));
        }
        let slot_bits = (raw as u32) & 0x00f8_0000;
        let inst_flags = (raw as u32) & 0xff;
        let code = (raw >> 32) as u32;
        let mut wire = [0u8; 4];
        if inst_flags & 0x10 != 0 {
            wire.copy_from_slice(&bytes[..4]);
        } else {
            wire[0] = bytes[0];
            wire[1] = bytes[1];
        }
        let next = State {
            a: next_a,
            b: if next_a != 0 { ip } else { 0 },
        };
        Ok((
            crate::Inst::from_raw(
                ip,
                modifiers,
                wire,
                code,
                self.base_meta | slot_bits,
                inst_flags,
            ),
            next,
        ))
    }

    /// Decode one instruction from default state into an owned 32-byte [`crate::Inst`].
    #[inline(always)]
    pub fn decode_inst(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<crate::Inst> {
        self.decode_inst_state(bytes, ip, State::default(), final_input)
            .map(|(inst, _)| inst)
    }
}

impl<'a> CompactInstruction<'a> {
    /// Return the profile used to decode this instruction.
    #[inline]
    pub const fn profile(&self) -> Profile {
        unpack_profile(self.meta & 0x0007_ffff)
    }

    #[inline]
    const fn slot_desc(&self) -> u8 {
        ((self.meta >> 19) & 0x1f) as u8
    }

    /// Return the exact incoming delay-slot [`State`] active before this instruction.
    #[inline]
    pub fn state(&self) -> State {
        unpack_state(self.profile(), self.ip, self.slot_desc())
    }

    /// Return the borrowed wire bytes (`2` or `4` bytes).
    #[inline]
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Return the instruction address.
    #[inline]
    pub const fn ip(&self) -> u64 {
        self.ip
    }

    /// Return the encoded length in bytes (`2` or `4`).
    #[inline]
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Return whether the borrowed slice is empty (always `false` for decoded views).
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Return the distance in bytes to the next sequential instruction (`2` or `4`).
    #[inline]
    pub const fn advance(&self) -> u64 {
        self.bytes.len() as u64
    }

    /// Return the opcode byte offset (always `0` for MIPS).
    #[inline]
    pub const fn opcode_offset(&self) -> usize {
        0
    }

    /// Return the form ID matching [`Instruction::code`].
    #[inline]
    pub const fn code(&self) -> u32 {
        self.code
    }

    /// Return the structural control-flow class.
    #[inline]
    pub const fn flow(&self) -> Flow {
        flow_from_bits(((self.meta >> FLOW_SHIFT) & 7) as u8)
    }

    /// Return whether this instruction is available under its profile.
    #[inline]
    pub const fn is_available(&self) -> bool {
        self.meta & AVAIL_BIT != 0
    }

    /// Return the modifier bitmask matching [`Instruction::modifiers`].
    pub fn modifiers(&self) -> u64 {
        self.expand().modifiers
    }

    /// Return the canonical mnemonic.
    pub fn mnemonic(&self) -> &'static str {
        self.expand().mnemonic
    }

    /// Return the five-slot operand array matching [`crate::decode`].
    pub fn operands(&self) -> [Operand<'a>; 5] {
        self.expand().operands
    }

    /// Return the [`Summary`] matching [`CompactDecoder::scan`] at `position`.
    #[inline]
    pub const fn summary(&self, position: usize) -> Summary {
        Summary {
            position,
            ip: self.ip,
            len: self.bytes.len(),
            advance: self.bytes.len() as u64,
            code: self.code,
            flow: self.flow(),
            available: self.is_available(),
        }
    }

    /// Convert this view into an owned 32-byte [`crate::Inst`].
    pub fn inst(&self) -> crate::Inst {
        let full = self.expand();
        crate::inst::from_decoded(&self.profile(), self.ip, self.slot_desc(), &full)
    }

    /// Alias for [`Self::inst`].
    #[inline]
    pub fn to_inst(&self) -> crate::Inst {
        self.inst()
    }

    /// Convert this borrowed view into its owned 32-byte [`crate::Inst`] record.
    #[inline]
    pub fn try_inst(&self) -> Result<crate::Inst> {
        Ok(self.inst())
    }

    /// Expand this compact view into a full [`Instruction`] matching [`crate::decode`].
    pub fn expand(&self) -> Instruction<'a> {
        decode_checked(self.profile(), self.bytes, self.ip, self.state(), true)
            .expect("validated compact MIPS instruction")
            .0
    }

    /// Format this compact view without constructing a `304`-byte [`Instruction`].
    #[cfg(feature = "format")]
    #[inline]
    pub fn format(
        &self,
        syntax: varcha_core::Syntax,
        out: &mut dyn core::fmt::Write,
    ) -> core::fmt::Result {
        <Self as varcha_core::CompactRecordView<'_>>::format_view(self, syntax, out)
    }
}

impl<'a> varcha_core::CompactRecordView<'a> for CompactInstruction<'a> {
    type Record = crate::Inst;

    #[inline]
    fn profile(&self) -> Profile {
        self.profile()
    }

    #[inline]
    fn ip(&self) -> u64 {
        self.ip()
    }

    #[inline]
    fn bytes(&self) -> &'a [u8] {
        self.bytes()
    }

    #[inline]
    fn advance(&self) -> u64 {
        self.advance()
    }

    #[inline]
    fn code(&self) -> u32 {
        self.code()
    }

    #[inline]
    fn modifiers(&self) -> u64 {
        self.modifiers()
    }

    #[inline]
    fn flow(&self) -> Flow {
        self.flow()
    }

    #[inline]
    fn is_available(&self) -> bool {
        self.is_available()
    }

    #[inline]
    fn mnemonic(&self) -> &'static str {
        self.mnemonic()
    }

    #[inline]
    fn operands(&self) -> [varcha_core::Operand<'a>; 5] {
        self.operands()
    }

    #[inline]
    fn expand(&self) -> Instruction<'a> {
        self.expand()
    }

    #[inline]
    fn try_record(&self) -> Result<Self::Record> {
        self.try_inst()
    }

    #[cfg(feature = "format")]
    #[inline]
    fn format_view(
        &self,
        syntax: varcha_core::Syntax,
        out: &mut dyn core::fmt::Write,
    ) -> core::fmt::Result {
        let slot = self.meta & 0x0007_ffff;
        if syntax == varcha_core::Syntax::Default
            && slot & crate::SUBISA_PACKED_MASK == 0
            && self.bytes.len() == 4
        {
            let raw = [self.bytes[0], self.bytes[1], self.bytes[2], self.bytes[3]];
            let w = if slot & 1 != 0 {
                u32::from_be_bytes(raw)
            } else {
                u32::from_le_bytes(raw)
            };
            let r6 = slot & 2 != 0;
            let wide = slot & (1 << 18) != 0;
            let mut buf = crate::StdBuf::new();
            if crate::format_standard_fast_raw(r6, wide, self.ip, w, &mut buf) {
                return out.write_str(buf.as_str());
            }
        }
        crate::format(&self.expand(), syntax, out)
    }
}

impl varcha_core::CompactBackend for CompactDecoder {
    const TARGET: varcha_core::Target = varcha_core::Target::Mips;
    type View<'a>
        = CompactInstruction<'a>
    where
        Self: 'a;
    type Record = crate::Inst;

    #[inline]
    fn new(profile: Profile) -> Result<Self> {
        Self::new(profile)
    }

    #[inline]
    fn profile(&self) -> Profile {
        self.profile()
    }

    #[inline(always)]
    fn read_view<'a>(
        &'a self,
        bytes: &'a [u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(Self::View<'a>, State)> {
        self.read(bytes, ip, state, final_input)
    }

    #[inline]
    fn scan_summary(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        position: usize,
        final_input: bool,
    ) -> Result<(Summary, State)> {
        self.scan(bytes, ip, state, position, final_input)
    }

    #[inline(always)]
    fn decode_record(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(Self::Record, usize, u64, State)> {
        let (inst, next) = self.decode_inst_state(bytes, ip, state, final_input)?;
        let len = inst.len();
        Ok((inst, len, len as u64, next))
    }
}
