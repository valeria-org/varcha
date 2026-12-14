//! Scalar legacy recognition. The form index and ordinary memory reader are
//! shared with long mode. Operand and address size are independent in legacy mode.
use super::*;

// Two widths indexed by effective operand size. A bare NOP has a distinct
// implicit width and is handled separately below. Avoid duplicating the keys,
// group offsets, flow fields or layouts from CACHE.
static WIDTHS: [[Width; 2]; CAPACITY] = {
    let mut table = [[Width(0); 2]; CAPACITY];
    let mut n = 0;
    while n < CAPACITY {
        let e = CACHE[n];
        if let Some(layout) = e.layout {
            let op = e.key & 0x3ff;
            let g = (e.key >> 10) as u8;
            if op >= 0x200 {
                table[n] = [e.widths[0]; 2];
            } else {
                table[n] = [
                    Width::new(forms::integer_size(32, op, g, true, false), layout),
                    Width::new(forms::integer_size(16, op, g, true, false), layout),
                ];
            }
        }
        n += 1;
    }
    table
};

// Keep the instruction-wide prefix rules in the existing form entry.
// A lock still needs a writable memory slot and a memory ModRM byte.
const LOCKABLE: u8 = 1;
const HLE: u8 = 2;
const BND: u8 = 4;
pub(super) const fn prefix_policy(op: u16, g: u8, name: &str) -> u8 {
    ((forms::lockable(name) as u8) * LOCKABLE)
        | ((hints::hle_opcode(op) as u8) * HLE)
        | ((hints::bnd_form(op, g) as u8) * BND)
}

static ADDRESS16: [u8; 256] = {
    let mut table = [1; 256];
    let mut mr = 0;
    while mr < 0xc0 {
        table[mr] += if mr & 0xc7 == 6 { 2 } else { (mr >> 6) as u8 };
        mr += 1;
    }
    table
};

// The low half sets the current prefix, the high half clears earlier
// members of the same group. F2 and F3 occupy two private bits until
// the last selector is known. A zero entry terminates the prefix run.
const OS: u32 = 4;
const REPEAT: u32 = 3;
const _: () = assert!(HINT_F3 == HINT_F2 << 1);
static PREFIX: [u32; 256] = {
    let mut table = [0; 256];
    table[0x66] = OS;
    table[0x67] = ADDR_OVERRIDE as u32;
    table[0xf0] = LOCK as u32;
    table[0xf2] = (REPEAT << 16) | 1;
    table[0xf3] = (REPEAT << 16) | 2;
    let mut i = 0;
    while i < 256 {
        if matches!(i, 0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65) {
            table[i] = ((SEGMENT_MASK as u32) << 16) | ((i as u32) << 8);
        }
        i += 1;
    }
    table
};

// This branch stays out of long-mode call sites. Prefix dialects which
// reassign bytes are resolved by the full reader before any lookahead.
#[inline(never)]
pub(super) fn plain(p: &Profile, bytes: &[u8], last: bool) -> Result<Option<Head>> {
    recognize(p, bytes, last)
}

#[inline(always)]
pub(in crate::read::compact) fn recognize(
    p: &Profile,
    bytes: &[u8],
    last: bool,
) -> Result<Option<Head>> {
    if p.extensions_2 & EARLY_16 != 0 || p.extensions_hi & (KNC | cyrix::EXTENSIONS) != 0 {
        return Ok(None);
    }
    let Some((mut at, byte, os, mut modifiers)) = selectors(bytes, last)? else {
        return Ok(None);
    };
    let wide = (p.mode == 32) ^ os;
    // 40..4f are the one-byte INC/DEC forms here, never a REX prefix.
    if byte & 0xf0 == 0x40 {
        if modifiers & (LOCK | HINT_F2 | HINT_F3) != 0 {
            return Ok(None);
        }
        let op = forms::canonical(u16::from(byte), 0);
        let size = forms::integer_size(p.mode, op, forms::NONE, os, false);
        return Ok(Some(Head {
            code: forms::form_key(op, forms::NONE) | forms::size_bits(forms::size_tag(size)),
            len: at as u8 + 1,
            offset: at as u8,
            flow: forms::basic_flow(op, forms::NONE, 0),
            layout: Layout::Embedded,
            modifiers,
        }));
    }
    let raw = match byte {
        // 63 is ARPL, never MOVSXD. Other opcode-selecting prefixes and
        // maps require the full reader's operand-dependent validation.
        0x63 => return Ok(None),
        0x0f => {
            // Historical map assignments precede SSE. In particular 0F 10
            // and 0F 11 can select UMOV with 8-, 16- or 32-bit operands.
            if p.extensions_hi & HISTORICAL != 0 {
                return Ok(None);
            }
            at += 1;
            let b = next(bytes, at, last)?;
            let raw = 0x100 | usize::from(b);
            // 66 selects alternate packed opcodes. Only direct integer
            // recipes have an unambiguous width override in this map.
            let entry = &CACHE[raw];
            if os && (entry.layout.is_none() || entry.key & 0x3ff >= 0x200) {
                return Ok(None);
            }
            raw
        }
        _ => usize::from(byte),
    };
    let mut end = at + 1;
    let mut index = raw;
    let mut e = &CACHE[index];
    if e.layout.is_none() {
        if e.key == 0 || bytes.len() <= end && modifiers & (LOCK | HINT_F2 | HINT_F3) != 0 {
            return Ok(None);
        }
        let g = (next(bytes, end, last)? >> 3) & 7;
        index = usize::from(e.key) + usize::from(g);
        e = &CACHE[index];
    }
    let Some(layout) = e.layout else {
        return Ok(None);
    };
    // A repeat selector can change the instruction family. Admit only
    // ordinary BND transfers and valid HLE on a lockable memory form.
    // The full decoder owns invalid LOCK and its strict error precedence.
    if modifiers & (LOCK | HINT_F2 | HINT_F3) != 0 {
        if modifiers & LOCK != 0 {
            if e.prefixes & LOCKABLE == 0
                || !matches!(layout.slots(4)[0], Slot::Rm(_))
                || !bytes.get(end).is_some_and(|mr| *mr < 0xc0)
                || modifiers & (HINT_F2 | HINT_F3) != 0 && e.prefixes & HLE == 0
            {
                return Ok(None);
            }
        } else if modifiers & HINT_F2 == 0 || e.prefixes & BND == 0 {
            return Ok(None);
        }
    }
    if os && forms::short_relative(raw as u16) {
        modifiers |= REL_IP_OVERRIDE;
    }
    if layout.modrm() {
        let mr = next(bytes, end, last)?;
        if raw == 0x8d && mr >= 0xc0 {
            return Ok(None);
        }
        end = address_end(p, bytes, end, mr, modifiers, last)?;
    }
    let width = if raw == 0x90 && !os {
        e.widths[0]
    } else {
        WIDTHS[index][usize::from(wide)]
    };
    let full = end + width.tail();
    if full > bytes.len() {
        // ModRM, SIB, displacement and immediate report missing bytes in
        // that order. The first incomplete field decides NeedMore.
        varcha_core::require(bytes, end, last)?;
        varcha_core::require(bytes, full, last)?;
    }
    debug_assert!(full <= 15);
    Ok(Some(Head {
        code: u32::from(e.key) | forms::size_bits(width.tag()),
        len: full as u8,
        offset: at as u8,
        flow: e.flow,
        layout,
        modifiers,
    }))
}

#[inline(always)]
fn selectors(bytes: &[u8], last: bool) -> Result<Option<(usize, u8, bool, u64)>> {
    let mut at = 0;
    let mut byte = next(bytes, at, last)?;
    if PREFIX[usize::from(byte)] == 0 {
        return Ok(Some((0, byte, false, 0)));
    }
    let mut flags = 0u32;
    loop {
        let prefix = PREFIX[usize::from(byte)];
        if prefix == 0 {
            break;
        }
        if at == 3 {
            return Ok(None);
        }
        flags = (flags & !(prefix >> 16)) | (prefix & 0xffff);
        at += 1;
        byte = next(bytes, at, last)?;
    }
    let os = flags & OS != 0;
    let modifiers =
        u64::from(flags & !(OS | REPEAT)) | (u64::from(flags & REPEAT) << HINT_F2.trailing_zeros());

    Ok(Some((at, byte, os, modifiers)))
}

// SIB precedes displacement. A missing SIB must request exactly one
// byte, even when ModRM already requires an additional disp8 or disp32.
#[inline(always)]
fn address_end(
    p: &Profile,
    bytes: &[u8],
    end: usize,
    mr: u8,
    modifiers: u64,
    last: bool,
) -> Result<usize> {
    let addr16 = (p.mode == 16) ^ (modifiers & ADDR_OVERRIDE != 0);
    Ok(address_extent(bytes, end, mr, addr16, last)?.0)
}

// Shared by legacy recognition and physical span projection in all modes.
// The starting offset includes the opcode but excludes the ModRM byte.
#[inline(always)]
pub(in crate::read::compact) fn address_extent(
    bytes: &[u8],
    mut end: usize,
    mr: u8,
    addr16: bool,
    last: bool,
) -> Result<(usize, Option<u8>)> {
    let mut sib_offset = None;
    if addr16 {
        end += usize::from(ADDRESS16[usize::from(mr)]);
    } else {
        if mr & 7 == 4 && mr < 0xc0 {
            sib_offset = Some((end + 1) as u8);
            let sib = next(bytes, end + 1, last)?;
            if mr < 0x40 && sib & 7 == 5 {
                end += 4;
            }
        }
        end += usize::from(ADDRESS[mr as usize]);
    }

    Ok((end, sib_offset))
}

// Complete, default legacy x87 escapes can share the ordinary form
// without decoding the physical operands. Keep aliases, unsupported
// processor features and decorator errors on the general reader.
#[inline(never)]
pub(in crate::read::compact) fn floating<'a>(
    p: &'a Profile,
    bytes: &'a [u8],
    ip: u64,
) -> Option<CompactInstruction<'a>> {
    if p.options != ALL_FEATURES
        || p.extensions_2 & EARLY_16 != 0
        || p.extensions_hi & (KNC | cyrix::EXTENSIONS) != 0
    {
        return None;
    }
    let (at, op, os, modifiers) = selectors(bytes, true).ok()??;
    if !(0xd8..=0xdf).contains(&op) || modifiers & (LOCK | HINT_F2 | HINT_F3) != 0 {
        return None;
    }
    let op = u16::from(op);
    let mr = *bytes.get(at + 1)?;
    let group = ((mr >> 3) & 7) | (u8::from(mr >= 0xc0) << 3);
    let width = x87::size(p.mode, op, group, os);
    let f = x87::form(op, group, width, mr & 7).ok()?;
    f.validate(*p, modifiers).ok()?;
    let end = address_end(p, bytes, at + 1, mr, modifiers, true).ok()?;
    Some(CompactInstruction {
        profile: p,
        bytes: bytes.get(..end)?,
        ip,
        modifiers,
        code: f.id(modifiers),
        plan: Plan::Replay {
            offset: at as u8,
            flow: f.flow(),
        },
        available: !x87::missing(*p, f),
    })
}
