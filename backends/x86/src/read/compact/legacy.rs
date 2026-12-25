//! Scalar legacy recognition. The form index and ordinary memory reader are
//! shared with long mode. Operand and address size are independent in legacy mode.
use super::*;

// Two widths indexed by effective operand size. A bare NOP has a distinct
// implicit width and is handled separately below. Avoid duplicating the keys,
// group offsets, flow fields or layouts from CACHE.
const WIDTHS: &[[Width; 2]; CAPACITY] = &{
    let mut table = [[Width(0); 2]; CAPACITY];
    let mut n = 0;
    while n < CAPACITY {
        let e = CACHE[n];
        // The x87 members, which `head` never reads: it takes the x87
        // escapes apart.
        if let Some(layout) = e.layout
            && !matches!(e.key & 0x3ff, 0xd8..=0xdf)
        {
            let op = e.key & 0x3ff;
            let g = (e.key >> 10) as u8;
            // A bare NOP keeps its implicit width in both modes.
            if op >= 0x200 || n == LEGACY_NOP {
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

const ADDRESS16: &[u8; 256] = &{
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
// the last selector is known. An entry without prefix bits terminates
// the prefix run. `SPECIAL` marks the opcode bytes that `head` reads
// apart, so that an ordinary byte costs one test of its entry.
const OS: u32 = 4;
const REPEAT: u32 = 3;
const SPECIAL: u32 = 1 << 20;
const _: () = assert!(HINT_F3 == HINT_F2 << 1);
const PREFIX: &[u32; 256] = &{
    let mut table = [0; 256];
    let mut b = 0x40;
    while b < 0x50 {
        table[b] = SPECIAL;
        b += 1;
    }
    table[0x63] = SPECIAL;
    table[0x0f] = SPECIAL;
    // The x87 escapes, which have heads of their own.
    let mut b = 0xd8;
    while b < 0xe0 {
        table[b] = SPECIAL;
        b += 1;
    }
    table[0x82] = SPECIAL;
    table[0x90] = SPECIAL;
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
#[inline]
pub(super) fn plain(p: &Profile, bytes: &[u8], last: bool) -> Result<Option<Head>> {
    with(bytes, last, |w| recognize(p, w), |w| recognize(p, w))
}

/// Apply `full` to a complete window over `bytes`, or `short` to a padded copy.
#[inline(always)]
pub(in crate::read::compact) fn with<R>(
    bytes: &[u8],
    last: bool,
    full: impl FnOnce(Window<'_, true>) -> R,
    short: impl FnOnce(Window<'_, false>) -> R,
) -> R {
    match bytes.first_chunk() {
        Some(w) => full(Window::full(w, last)),
        None => short(Window::short(&mut [0; 16], bytes, last)),
    }
}

// Form IDs of one-byte INC and DEC by operand size, 16 or 32 bits. The
// registers come from the opcode, as for any embedded layout.
const INC_DEC: [[u32; 2]; 2] = {
    const fn code(byte: u16, size: u8) -> u32 {
        let op = forms::canonical(byte, 0);
        forms::form_key(op, forms::NONE) | forms::size_bits(forms::size_tag(size))
    }
    // The 16-bit mode without an override gives the narrow width.
    assert!(forms::integer_size(16, 0x40, forms::NONE, false, false) == 2);
    assert!(forms::integer_size(32, 0x48, forms::NONE, false, false) == 4);
    [
        [code(0x40, 2), code(0x40, 4)],
        [code(0x48, 2), code(0x48, 4)],
    ]
};
const INC_DEC_FLOW: Flow = forms::basic_flow(0x40, forms::NONE, 0);
const _: () = assert!(matches!(
    forms::basic_flow(0x48, forms::NONE, 0),
    INC_DEC_FLOW
));

/// Form ID of bare NOP (90 without 66) in 16- and 32-bit modes: always
/// one byte with implicit 32-bit width and no operands.
const BARE_NOP_CODE: u32 = {
    let e = CACHE[LEGACY_NOP];
    let w = WIDTHS[LEGACY_NOP][0];
    assert!(w.0 == WIDTHS[LEGACY_NOP][1].0 && w.tail() == 0);
    assert!(matches!(e.layout, Some(Layout::Empty)));
    assert!(matches!(e.flow, Flow::Next));
    assert!(e.prefixes & (LOCKABLE | HLE | BND) == 0);
    (e.key as u32) | forms::size_bits(w.tag())
};

/// Whether the profile can use the plain legacy reader at all.
#[inline(always)]
pub(in crate::read::compact) const fn enabled(p: &Profile) -> bool {
    p.extensions_2 & (EARLY_16 | GENERATIONS) == 0
        && p.extensions_1 & (KNC | cyrix::EXTENSIONS) == 0
}

/// The plain head, with the x87 escapes of a complete window
/// (`x87_head`).
#[inline(always)]
pub(in crate::read::compact) fn recognize<const FULL: bool>(
    p: &Profile,
    w: Window<'_, FULL>,
) -> Result<Option<Head>> {
    recognize_with(p, w, |h| h)
}

/// As `recognize`, applying `finish` to the head. An unprefixed head,
/// the common case, takes a separate copy of the reader and of `finish`
/// in which the selectors are constants.
#[inline(always)]
pub(in crate::read::compact) fn recognize_with<T, const FULL: bool>(
    p: &Profile,
    w: Window<'_, FULL>,
    finish: impl Fn(Head) -> T,
) -> Result<Option<T>> {
    if !enabled(p) {
        return Ok(None);
    }
    let first = w.next(0)?;
    let prefix = PREFIX[usize::from(first)];
    if prefix & !SPECIAL == 0 {
        return Ok(head::<FULL, true>(p, w, 0, first, false, 0)?.map(|(h, _)| finish(h)));
    }
    // One prefix, the next most common case.
    let second = w.next(1)?;
    if PREFIX[usize::from(second)] & !SPECIAL == 0 {
        let (os, modifiers) = selected(prefix & 0xffff);
        return Ok(head::<FULL, false>(p, w, 1, second, os, modifiers)?.map(|(h, _)| finish(h)));
    }
    let Some((at, byte, os, modifiers)) = selectors(w)? else {
        return Ok(None);
    };
    Ok(head::<FULL, false>(p, w, at, byte, os, modifiers)?.map(|(h, _)| finish(h)))
}

/// As `recognize`, with one copy of the reader for every prefixed head,
/// and the byte after the opcode, the ModRM byte of a ModRM layout. The
/// record fill follows the merged head. Two copies measured 0.7 to 1 ns
/// faster per record there than three, while the summaries, which finish
/// each copy separately, keep three.
#[inline(always)]
pub(in crate::read::compact) fn recognize_merged<const FULL: bool>(
    p: &Profile,
    w: Window<'_, FULL>,
) -> Result<Option<(Head, u8)>> {
    if !enabled(p) {
        return Ok(None);
    }
    let first = w.next(0)?;
    let prefix = PREFIX[usize::from(first)];
    if prefix & !SPECIAL == 0 {
        return head::<FULL, true>(p, w, 0, first, false, 0);
    }
    let second = w.next(1)?;
    let next = PREFIX[usize::from(second)];
    let (at, byte, os, modifiers) = if next & !SPECIAL == 0 {
        let (os, modifiers) = selected(prefix & 0xffff);
        (1, second, os, modifiers)
    } else if p.mode == 16
        && let Some(third) = w.get(2)
        && PREFIX[usize::from(third)] & !SPECIAL == 0
    {
        // Two prefixes, such as 67 66 in 16-bit code, as `selectors`
        // accumulates them, without its loop. The 32-bit reader, where
        // two prefixes are rare, measured slower with this path.
        let (os, modifiers) = selected((prefix & 0xffff & !(next >> 16)) | (next & 0xffff));
        (2, third, os, modifiers)
    } else {
        let Some(found) = selectors(w)? else {
            return Ok(None);
        };
        found
    };
    head::<FULL, false>(p, w, at, byte, os, modifiers)
}

/// The head after the prefixes: `byte` at `at`, an operand-size override
/// and the other prefixes' modifiers. Also returns the byte after the
/// opcode, the ModRM byte of a ModRM layout, for the record fill.
#[inline(always)]
fn head<const FULL: bool, const UNPREFIXED: bool>(
    p: &Profile,
    w: Window<'_, FULL>,
    mut at: usize,
    byte: u8,
    os: bool,
    mut modifiers: u64,
) -> Result<Option<(Head, u8)>> {
    let wide = (p.mode == 32) ^ os;
    let special = PREFIX[usize::from(byte)] & SPECIAL != 0;
    if special {
        // 40..4f are the one-byte INC/DEC forms here, never a REX prefix.
        if byte & 0xf0 == 0x40 {
            if modifiers & (LOCK | HINT_F2 | HINT_F3) != 0 {
                return Ok(None);
            }
            return Ok(Some((
                Head {
                    code: INC_DEC[usize::from(byte & 8 != 0)][usize::from(wide)],
                    len: at as u8 + 1,
                    offset: at as u8,
                    flow: INC_DEC_FLOW,
                    layout: Layout::Embedded,
                    modifiers,
                    _abi: 0,
                },
                0,
            )));
        }
        // Bare unprefixed NOP has implicit 32-bit width in both modes and
        // no operands; return it directly without reading CACHE or WIDTHS.
        // Prefixed copies omit this check at compile time.
        if UNPREFIXED && byte == 0x90 {
            return Ok(Some((
                Head {
                    code: BARE_NOP_CODE,
                    len: 1,
                    offset: 0,
                    flow: Flow::Next,
                    layout: Layout::Empty,
                    modifiers: 0,
                    _abi: 0,
                },
                0,
            )));
        }
    }
    // The cache index of the first entry, which is the opcode's own but
    // for 82 and prefixed bare 90.
    let mut first = usize::from(byte);
    let raw = match byte {
        _ if !special => usize::from(byte),
        // 63 is ARPL, never MOVSXD. Other opcode-selecting prefixes and
        // maps require the full reader's operand-dependent validation.
        0x63 => return Ok(None),
        0xd8..=0xdf if FULL => return x87_head(p, w, at, byte, os, modifiers),
        // The long-mode x87 members are not the legacy heads.
        0xd8..=0xdf => return Ok(None),
        0x82 => {
            first = LEGACY_82;
            0x82
        }
        0x90 if !os => {
            first = LEGACY_NOP;
            0x90
        }
        0x0f => {
            // Historical map assignments precede SSE. In particular 0F 10
            // and 0F 11 can select UMOV with 8-, 16- or 32-bit operands.
            // A profile that forces reserved NOPs reassigns 0F 1F.
            if p.extensions_1 & (HISTORICAL | FORCE_RESERVED_NOP) != 0 {
                return Ok(None);
            }
            at += 1;
            let b = w.next(at)?;
            let raw = 0x100 | usize::from(b);
            // 66 selects alternate packed opcodes. Only direct integer
            // recipes have an unambiguous width override in this map.
            let entry = &CACHE[raw];
            if os && (entry.layout.is_none() || entry.key & 0x3ff >= 0x200) {
                return Ok(None);
            }
            first = raw;
            raw
        }
        _ => usize::from(byte),
    };
    let mut end = at + 1;
    let mut index = first;
    let mut e = &CACHE[index];
    if e.layout.is_none() {
        if e.key == 0 || !w.has(end) && modifiers & (LOCK | HINT_F2 | HINT_F3) != 0 {
            return Ok(None);
        }
        let g = (w.next(end)? >> 3) & 7;
        index = (usize::from(e.key) + usize::from(g)) & (CAPACITY - 1);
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
                || !layout.rm_first()
                || !w.get(end).is_some_and(|mr| mr < 0xc0)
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
    let next = w.at(end);
    if layout.modrm() {
        let mr = w.next(end)?;
        if raw == 0x8d && mr >= 0xc0 {
            return Ok(None);
        }
        end = address_end(p, w, end, mr, modifiers)?;
    }
    let width = WIDTHS[index][usize::from(wide)];
    let full = end + width.tail();
    if !FULL && !w.has(full - 1) {
        // ModRM, SIB, displacement and immediate report missing bytes in
        // that order. The first incomplete field decides NeedMore.
        w.require(end)?;
        w.require(full)?;
    }
    debug_assert!(full <= 15);
    let head = Head {
        code: u32::from(e.key) | forms::size_bits(width.tag()),
        len: full as u8,
        offset: at as u8,
        flow: e.flow,
        layout,
        modifiers,
        _abi: 0,
    };
    Ok(Some((head, next)))
}

#[inline(always)]
fn selectors<const FULL: bool>(w: Window<'_, FULL>) -> Result<Option<(usize, u8, bool, u64)>> {
    let mut at = 0;
    let mut byte = w.next(at)?;
    if PREFIX[usize::from(byte)] & !SPECIAL == 0 {
        return Ok(Some((0, byte, false, 0)));
    }
    let mut flags = 0u32;
    loop {
        let prefix = PREFIX[usize::from(byte)];
        if prefix & !SPECIAL == 0 {
            break;
        }
        if at == 3 {
            return Ok(None);
        }
        flags = (flags & !(prefix >> 16)) | (prefix & 0xffff);
        at += 1;
        byte = w.next(at)?;
    }
    let (os, modifiers) = selected(flags);
    Ok(Some((at, byte, os, modifiers)))
}

/// The operand-size override and modifiers of accumulated prefix flags.
#[inline(always)]
fn selected(flags: u32) -> (bool, u64) {
    let os = flags & OS != 0;
    let modifiers =
        u64::from(flags & !(OS | REPEAT)) | (u64::from(flags & REPEAT) << HINT_F2.trailing_zeros());
    (os, modifiers)
}

// SIB precedes displacement. A missing SIB must request exactly one
// byte, even when ModRM already requires an additional disp8 or disp32.
#[inline(always)]
fn address_end<const FULL: bool>(
    p: &Profile,
    w: Window<'_, FULL>,
    end: usize,
    mr: u8,
    modifiers: u64,
) -> Result<usize> {
    let addr16 = (p.mode == 16) ^ (modifiers & ADDR_OVERRIDE != 0);
    if FULL {
        if addr16 {
            return Ok(end + usize::from(ADDRESS16[usize::from(mr)]));
        }
        // In a complete window, a SIB adds bytes beyond ADDRESS[mr] only
        // for mod 00 with base 5 (no base, disp32).
        let mut next = end + usize::from(ADDRESS[usize::from(mr)]);
        if mr & 0xc7 == 4 {
            core::hint::cold_path();
            if w.at(end + 1) & 7 == 5 {
                next += 4;
            }
        }
        return Ok(next);
    }
    Ok(address_extent(w, end, mr, addr16)?.0)
}

// Shared by legacy recognition and physical span projection in all modes.
// The starting offset includes the opcode but excludes the ModRM byte.
#[inline(always)]
pub(in crate::read::compact) fn address_extent<const FULL: bool>(
    w: Window<'_, FULL>,
    mut end: usize,
    mr: u8,
    addr16: bool,
) -> Result<(usize, Option<u8>)> {
    let mut sib_offset = None;
    if addr16 {
        end += usize::from(ADDRESS16[usize::from(mr)]);
    } else {
        if mr & 7 == 4 && mr < 0xc0 {
            sib_offset = Some((end + 1) as u8);
            let sib = w.next(end + 1)?;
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
        || p.extensions_2 & (EARLY_16 | GENERATIONS) != 0
        || p.extensions_1 & (KNC | cyrix::EXTENSIONS) != 0
    {
        return None;
    }
    let mut buffer = [0; 16];
    let w = Window::short(&mut buffer, bytes, true);
    let (at, op, os, modifiers) = selectors(w).ok()??;
    if !(0xd8..=0xdf).contains(&op) || modifiers & (LOCK | HINT_F2 | HINT_F3) != 0 {
        return None;
    }
    let op = u16::from(op);
    let mr = w.get(at + 1)?;
    let group = ((mr >> 3) & 7) | (u8::from(mr >= 0xc0) << 3);
    let width = x87::size(p.mode, op, group, os);
    let f = x87::form(op, group, width, mr & 7).ok()?;
    f.validate(*p, modifiers).ok()?;
    let end = address_end(p, w, at + 1, mr, modifiers).ok()?;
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

// The x87 heads, by the low three bits of the escape and the ModRM byte:
// the form ID for a 32-bit operand size, the plain layout that the record
// fill reads its operands with in bits 18 and 19, and in bits 20 to 23
// the change of the form ID's size tag for a 16-bit operand size, which
// only the environment and state records have. A memory form is an `Rm`
// head of its memory size. A register form has the size tag of ST(i),
// whose rows of `REG_FIELDS` and `LOW_FIELDS` give ST0 for ModRM.reg and
// ST(i) for ModRM.rm: one stack register is an `Rm` head, ST0 and ST(i)
// a `RegRm` head and ST(i) and ST0 an `RmReg` head; FNSTSW AX is an `Rm`
// head of a word register, marked by bit 24, which REX.B would change.
// Zero for a reserved escape and for the historical ones, whose
// availability depends on the profile: the general reader decides those.
const X87_LAYOUT: u32 = 18;
const X87_SHORT: u32 = 20;
const X87_AX: u32 = 1 << 24;
const X87_CODE: u32 = !(0x1ff << X87_LAYOUT);
const X87_LAYOUTS: [Layout; 4] = [Layout::Empty, Layout::Rm, Layout::RmReg, Layout::RegRm];
const X87_HEADS: &[u32; 2048] = &{
    use forms::Slot::{Empty, Fixed, Rm, Stack};
    let mut table = [0; 2048];
    let mut n = 0;
    while n < 2048 {
        let op = 0xd8 | (n >> 8) as u16;
        let mr = n as u8;
        let (g, rm) = ((mr >> 3) & 7 | ((mr >= 0xc0) as u8) << 3, mr & 7);
        let (long, short) = (x87::size(32, op, g, false), x87::size(16, op, g, false));
        if !x87::historical(op, g, rm)
            && let Ok(f) = x87::form(op, g, long, rm)
        {
            let layout = match f.slots {
                [Empty, Empty, Empty] => 0,
                [Rm(_) | Stack, Empty, Empty] => 1,
                [Fixed(r), Empty, Empty] if r.0 == Register::AX.0 && rm == 0 => 1 | X87_AX >> 18,
                [Stack, Fixed(r), Empty] if r.0 == Register::ST0.0 => 2,
                [Fixed(r), Stack, Empty] if r.0 == Register::ST0.0 => 3,
                _ => panic!("an x87 form outside the plain layouts"),
            };
            assert!(matches!(X87_LAYOUTS[layout as usize & 3], Layout::Rm) == (layout & 3 == 1));
            assert!(matches!(forms::basic_flow(op, g, f.subop), Flow::Next));
            // Only the environment and state records change size.
            let change = forms::size_tag(long) ^ forms::size_tag(short);
            assert!(change == 0 || g < 8 && matches!((op, g), (0xd9 | 0xdd, 4 | 6)));
            let code = forms::form_id(op, g, long, f.subop, 0);
            assert!(code != 0 && code & !X87_CODE == 0 && change < 16);
            table[n] = code | layout << X87_LAYOUT | (change as u32) << X87_SHORT;
        }
        n += 1;
    }
    table
};

/// An x87 escape `byte` at `at` in a complete window, from `X87_HEADS`,
/// for the default feature set. An escape with LOCK or a repeat prefix,
/// which the general reader rejects, a reserved escape and a historical
/// one miss.
#[inline(always)]
fn x87_head<const FULL: bool>(
    p: &Profile,
    w: Window<'_, FULL>,
    at: usize,
    byte: u8,
    os: bool,
    modifiers: u64,
) -> Result<Option<(Head, u8)>> {
    debug_assert!(FULL && (0xd8..=0xdf).contains(&byte));
    let mr = w.next(at + 1)?;
    let e = X87_HEADS[usize::from(byte & 7) << 8 | usize::from(mr)];
    if e == 0 || p.options != ALL_FEATURES || modifiers & (LOCK | HINT_F2 | HINT_F3) != 0 {
        return Ok(None);
    }
    let short = (p.mode == 16) ^ os;
    let change = if short { (e >> X87_SHORT) & 15 } else { 0 };
    let end = address_end(p, w, at + 1, mr, modifiers)?;
    debug_assert!(end <= 15);
    let head = Head {
        code: (e & X87_CODE) ^ change << 14,
        len: end as u8,
        offset: at as u8,
        flow: Flow::Next,
        layout: X87_LAYOUTS[(e >> X87_LAYOUT) as usize & 3],
        modifiers,
        _abi: 0,
    };
    Ok(Some((head, mr)))
}

/// The form ID of WAIT, a head without operands, whose cache entry is a
/// miss.
const WAIT: u32 = {
    use forms::Slot::Empty;
    assert!(CACHE[0x9b].key == 0 && CACHE[0x9b].layout.is_none());
    let size = x87::size(32, 0x9b, forms::NONE, false);
    assert!(size == x87::size(16, 0x9b, forms::NONE, false));
    let Ok(f) = x87::form(0x9b, forms::NONE, size, 0) else {
        panic!("WAIT");
    };
    assert!(matches!(f.slots, [Empty, Empty, Empty]) && f.subop == 0);
    assert!(matches!(
        forms::basic_flow(0x9b, forms::NONE, 0),
        Flow::Next
    ));
    forms::form_id(0x9b, forms::NONE, size, 0, 0)
};

/// WAIT without prefixes, in any mode and under the default feature set,
/// for the readers off the inline heads' path: an arm in the inline heads
/// moved the 16- and 32-bit loops' code (see benchmarks/inst/X87.md).
#[inline]
pub(in crate::read::compact) fn wait(p: &Profile) -> Option<Head> {
    if p.options != ALL_FEATURES || !enabled(p) {
        return None;
    }
    Some(Head {
        code: WAIT,
        len: 1,
        offset: 0,
        flow: Flow::Next,
        layout: Layout::Empty,
        modifiers: 0,
        _abi: 0,
    })
}

/// An x87 escape in a complete long-mode window without an operand-size
/// override, at `at` after the REX byte `rex` or none, with `x` holding
/// the bytes from the escape on; as `x87_head`, with the length as a word.
/// The x87 rows of `REG_FIELDS` and `LOW_FIELDS` ignore REX, as the
/// general reader does; FNSTSW AX with REX.B misses.
#[inline(always)]
pub(in crate::read::compact) fn x87_long(
    p: &Profile,
    w: &[u8; 16],
    rex: u8,
    at: usize,
    x: u64,
) -> Option<(Head, usize)> {
    let mr = (x >> 8) as u8;
    let e = X87_HEADS[(x as usize & 7) << 8 | usize::from(mr)];
    if e == 0 || p.options != ALL_FEATURES || !enabled(p) || rex & 1 != 0 && e & X87_AX != 0 {
        return None;
    }
    let no_base = mr & 0xc7 == 4 && w[(at + 2) & 15] & 7 == 5;
    let len = at + 1 + usize::from(ADDRESS[usize::from(mr)]) + 4 * usize::from(no_base);
    debug_assert!(len <= 15);
    let head = Head {
        code: e & X87_CODE,
        len: len as u8,
        offset: at as u8,
        flow: Flow::Next,
        layout: X87_LAYOUTS[(e >> X87_LAYOUT) as usize & 3],
        modifiers: 0,
        _abi: 0,
    };
    Some((head, len))
}

// Cut x87 escapes in every mode, which the short-window readers and the
// long-mode cache's x87 members read: errors and records as the general
// reader's.
#[cfg(test)]
#[test]
fn x87_cuts_match_the_general_reader() {
    let prefixes: [&[u8]; 4] = [&[], &[0x66], &[0x41], &[0x48]];
    for mode in [16, 32, 64] {
        let p = Profile { mode, ..DEFAULT };
        let d = CompactDecoder::new(p).unwrap();
        for prefix in prefixes {
            for op in 0xd8..=0xdfu8 {
                for mr in 0..=255u8 {
                    for sib in [0x25, 0x64] {
                        let mut full = [0u8; 12];
                        let n = prefix.len();
                        full[..n].copy_from_slice(prefix);
                        full[n..n + 7].copy_from_slice(&[op, mr, sib, 0x81, 0x82, 0x83, 0x84]);
                        for cut in 1..=n + 7 {
                            let bytes = &full[..cut];
                            for last in [false, true] {
                                let mut slot = None;
                                let general = decode_inner(p, bytes, 0x40, last, &mut slot)
                                    .map(|(i, f)| (*i, f));
                                let want = general.map(|(i, _)| i);
                                assert_eq!(
                                    d.decode_inst(bytes, 0x40, last),
                                    want.and_then(|i| Inst::from_instruction(&i)),
                                    "{mode} {bytes:02x?} {last}"
                                );
                                assert_eq!(
                                    d.summary_at(bytes, 0x40, 0, last),
                                    want.map(|i| Summary::from_instruction(&i, 0)),
                                    "{mode} {bytes:02x?} {last}"
                                );
                                let full = general.map(|(mut i, f)| {
                                    i.effects = effects::analyze(&i, None);
                                    (i, f)
                                });
                                assert_eq!(
                                    crate::decode_fields(p, bytes, 0x40, last),
                                    full,
                                    "{mode} {bytes:02x?} {last}"
                                );
                                assert_eq!(
                                    d.decode(bytes, 0x40, last).map(|v| (v.code(), v.len())),
                                    want.map(|i| (i.code, i.bytes.len())),
                                    "{mode} {bytes:02x?} {last}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

// Every x87 escape, after each prefix set, in every mode and under several
// profiles: the record, the summary, the length scan, the compact view and
// the general reader's plain path against the general reader itself, and
// the x87 heads found wherever the default feature set admits them.
#[cfg(test)]
#[test]
fn x87_heads_match_the_general_reader() {
    extern crate std;
    use std::vec::Vec;
    let prefixes: [&[u8]; 16] = [
        &[],
        &[0x66],
        &[0x67],
        &[0x66, 0x67],
        &[0x26],
        &[0x2e],
        &[0x64, 0x67],
        &[0x3e, 0x66, 0x66],
        &[0x9b],
        &[0xf0],
        &[0xf2],
        &[0xf3],
        &[0x41],
        &[0x48],
        &[0x4e],
        &[0x66, 0x43],
    ];
    let mut found = [0; 3];
    for (m, mode) in [16, 32, 64].into_iter().enumerate() {
        let gate = Profile { mode, ..DEFAULT };
        let bare = Profile::new(Target::X86, mode);
        for p in [
            gate,
            gate.with_options(ALL_FEATURES | STRICT_ENCODING),
            gate.with_options(ALL_FEATURES | NO_CMOV | NO_SSE3),
            gate.with_extensions_1(gate.extensions_1 | OLD_FPU),
            bare,
        ] {
            let d = CompactDecoder::new(p).unwrap();
            for prefix in prefixes {
                for op in (0xd8..=0xdf).chain([0x9b]) {
                    for mr in 0..=255u8 {
                        for sib in [0x25, 0x64, 0xe5] {
                            let mut bytes: Vec<u8> = [prefix, &[op, mr, sib]].concat();
                            bytes.extend([0x81, 0x82, 0x83, 0x84, 0x85]);
                            bytes.resize(bytes.len() + 16, 0x90);
                            let ip = 0xfff0;
                            let mut slot = None;
                            let general =
                                decode_inner(p, &bytes, ip, true, &mut slot).map(|(i, f)| (*i, f));
                            let want = general.map(|(i, _)| i);
                            assert_eq!(
                                d.decode_inst(&bytes, ip, true),
                                want.and_then(|i| Inst::from_instruction(&i)),
                                "{p:?} {bytes:02x?}"
                            );
                            assert_eq!(
                                d.summary_at(&bytes, ip, 3, true),
                                want.map(|i| Summary::from_instruction(&i, 3)),
                                "{p:?} {bytes:02x?}"
                            );
                            let (mut at, mut lengths) = (0, [0; 2]);
                            let scanned = d.scan_lengths(&bytes, &mut at, true, &mut lengths);
                            assert_eq!(
                                scanned.map(|_| lengths[0]),
                                want.map(|i| i.bytes.len() as u8),
                                "{p:?} {bytes:02x?}"
                            );
                            // The compact view and the general reader's plain
                            // path, with the ordinary effects.
                            let full = general.map(|(mut i, f)| {
                                i.effects = effects::analyze(&i, None);
                                (i, f)
                            });
                            assert_eq!(
                                crate::decode_fields(p, &bytes, ip, true),
                                full,
                                "{p:?} {bytes:02x?}"
                            );
                            assert_eq!(
                                crate::decode(p, &bytes, ip, Default::default(), true)
                                    .map(|(i, _)| i),
                                full.map(|(i, _)| i),
                                "{p:?} {bytes:02x?}"
                            );
                            let view = d.decode(&bytes, ip, true);
                            assert_eq!(view.map(|v| v.code()), want.map(|i| i.code));
                            if let (Ok(view), Ok((i, f))) = (view, full) {
                                assert_eq!(view.mnemonic(), i.mnemonic, "{p:?} {bytes:02x?}");
                                assert_eq!(view.operands(), i.operands, "{p:?} {bytes:02x?}");
                                assert_eq!(view.fields(), f, "{p:?} {bytes:02x?}");
                                assert_eq!(view.expand_fields(), (i, f), "{p:?} {bytes:02x?}");
                                assert_eq!(view.try_inst(), Inst::from_instruction(&i));
                            }
                            let head = if op == 0x9b {
                                Ok(super::super::apart(&p, &bytes).map(|h| h.code))
                            } else if mode == 64 {
                                let w = bytes.first_chunk().unwrap();
                                Ok(super::x87_record(&p, w, |h, _, _, _| h.code))
                            } else {
                                recognize_with(
                                    &p,
                                    Window::full(bytes.first_chunk().unwrap(), true),
                                    |h| h.code,
                                )
                            };
                            let Ok(i) = want else {
                                assert!(!matches!(head, Ok(Some(_))), "{p:?} {bytes:02x?}");
                                continue;
                            };
                            let g = ((i.code >> 10) & 15) as u8;
                            // Long mode reads only plain heads with REX:
                            // other prefixes go to the general reader, as
                            // FNSTSW AX with REX.B does.
                            let long = prefix.iter().all(|b| b & 0xf0 == 0x40)
                                && !(prefix.iter().any(|b| b & 1 != 0) && op == 0xdf && mr == 0xe0);
                            // WAIT, read apart without prefixes.
                            let wait = op != 0x9b || prefix.is_empty();
                            if p == gate
                                && i.code & 0x3ff == u32::from(op)
                                && !x87::historical(op.into(), g, mr & 7)
                                && i.modifiers & (LOCK | HINT_F2 | HINT_F3) == 0
                                && (mode != 64 || long)
                                && wait
                            {
                                assert_eq!(head, Ok(Some(i.code)), "{bytes:02x?}");
                                found[m] += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(found.iter().all(|&n| n > 20_000), "{found:?}");
}

// Bare NOP with every single prefix and complete-window 16/32-bit ModRM+SIB
// lengths match the general reader and `address_extent`.
#[cfg(test)]
#[test]
fn legacy_bare_nop_and_address_end_match_general_reader() {
    let prefixes: [&[u8]; 10] = [
        &[],
        &[0x66],
        &[0x67],
        &[0x2e],
        &[0x3e],
        &[0x64],
        &[0xf0],
        &[0xf2],
        &[0xf3],
        &[0x66, 0x2e],
    ];
    for mode in [16, 32] {
        let p = Profile { mode, ..DEFAULT };
        let d = CompactDecoder::new(p).unwrap();
        for prefix in prefixes {
            let mut buf = [0x90u8; 16];
            buf[..prefix.len()].copy_from_slice(prefix);
            let mut slot = None;
            let general = decode_inner(p, &buf, 0x1000, true, &mut slot).map(|(i, _)| *i);
            let want = general.and_then(|i| Inst::from_instruction(&i));
            assert_eq!(
                d.decode_inst(&buf, 0x1000, true),
                want,
                "{mode} {prefix:02x?}"
            );
            let (mut at, mut ip) = (0, 0x1000);
            assert_eq!(
                d.decode_inst_next(&buf, &mut at, &mut ip, true),
                want,
                "{mode} {prefix:02x?}"
            );
            assert_eq!(
                d.summary_at(&buf, 0x1000, 0, true),
                general.map(|i| Summary::from_instruction(&i, 0)),
                "{mode} {prefix:02x?}"
            );
        }
        // Every ModRM byte with every SIB base (0..8) in both address sizes.
        for addr_override in [false, true] {
            let modifiers = if addr_override { ADDR_OVERRIDE } else { 0 };
            for mr in 0..=255u8 {
                for sib in [0x00u8, 0x04, 0x05, 0x24, 0x25, 0x45, 0xc5, 0xfd] {
                    let w = [0x8b, mr, sib, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                    let full = address_end(&p, Window::full(&w, true), 1, mr, modifiers).unwrap();
                    let short =
                        address_end(&p, Window::short(&mut [0; 16], &w, true), 1, mr, modifiers)
                            .unwrap();
                    assert_eq!(full, short, "{mode} {addr_override} {mr:02x} {sib:02x}");
                }
            }
        }
    }
}

// Short buffers (lengths 0..=16) through `Window::short` and `other_inst`
// match `decode_inner` across modes 16, 32 and 64, including fixed-register
// x87 escapes, historical forms, WAIT, NO_X87 and plain instructions.
#[cfg(test)]
#[test]
fn short_windows_match_general_reader() {
    let samples: [&[u8]; 14] = [
        &[0x90],
        &[0xc3],
        &[0x48, 0x89, 0xd8, 0xc3],
        &[0x66, 0x05, 0x34, 0x12],
        &[0xd9, 0xee],
        &[0x48, 0xd9, 0xee],
        &[0x66, 0xd9, 0xee],
        &[0xdf, 0xe0],
        &[0x41, 0xdf, 0xe0],
        &[0xd9, 0xef],
        &[0xdb, 0xe5],
        &[0xdf, 0xe1],
        &[0x9b],
        &[0x48, 0x8b, 0x44, 0x24, 0x20, 0x5d, 0xc3],
    ];
    for mode in [16, 32, 64] {
        let base = Profile { mode, ..DEFAULT };
        for p in [base, base.with_options(ALL_FEATURES | NO_X87)] {
            let d = CompactDecoder::new(p).unwrap();
            for sample in samples {
                let mut buf = [0x90u8; 16];
                buf[..sample.len()].copy_from_slice(sample);
                for len in 0..=16 {
                    let bytes = &buf[..len];
                    for last in [false, true] {
                        let mut slot = None;
                        let want = decode_inner(p, bytes, 0x1000, last, &mut slot)
                            .map(|(i, _)| *i)
                            .and_then(|i| Inst::from_instruction(&i));
                        assert_eq!(
                            d.decode_inst(bytes, 0x1000, last),
                            want,
                            "{mode} {p:?} len={len} last={last} {bytes:02x?}"
                        );
                        let (mut at, mut ip) = (0, 0x1000);
                        let got_next = d.decode_inst_next(bytes, &mut at, &mut ip, last);
                        assert_eq!(
                            got_next, want,
                            "next {mode} len={len} last={last} {bytes:02x?}"
                        );
                        if let Ok(inst) = want {
                            assert_eq!(at, inst.len());
                            assert_eq!(ip, p.next_ip(0x1000, inst.len() as u64));
                        }
                    }
                }
            }
        }
    }
}
