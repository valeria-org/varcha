//! Read-only cache of plain long-mode recipes. All entries are constant
//! expressions over the normal handwritten form, size and flow rules.
//! Group offsets refer only to this private cache.
use super::*;

#[path = "legacy.rs"]
pub(super) mod legacy;

#[derive(Clone, Copy)]
struct Entry {
    // When layout is absent, a nonzero key points to eight group entries.
    key: u16,
    widths: [Width; 3],
    flow: Flow,
    layout: Option<Layout>,
    prefixes: u8,
}

#[derive(Clone, Copy)]
struct Width(u8);

impl Width {
    const fn new(size: u8, layout: Layout) -> Self {
        let tag = forms::size_tag(size);
        let tail = layout.tail(size);
        assert!(tag < 16 && tail <= 8);
        Self((tag << 4) | tail)
    }

    const fn tail(self) -> usize {
        (self.0 & 15) as usize
    }
    const fn tag(self) -> u8 {
        self.0 >> 4
    }
}

const MISS: Entry = Entry {
    key: 0,
    widths: [Width(0); 3],
    flow: Flow::Next,
    layout: None,
    prefixes: 0,
};
const PRIMARY: usize = 0x200;
const CAPACITY: usize = PRIMARY + 20 * 8;

const fn width(op: u16, g: u8, layout: Layout, os: bool, w: bool) -> Width {
    // A branch with an override can depend on AMD_BRANCHES. It goes to
    // the general reader, as do overrides which change the opcode map.
    let size = match forms::branch_size(&Profile::new(Target::X86, 64), op, g, os, w) {
        Some(s) => s,
        None => forms::integer_size(64, op, g, os, w),
    };
    Width::new(size, layout)
}

const fn entry(op: u16, g: u8) -> Entry {
    let Some((name, layout)) = recipe(op, g, 0) else {
        return MISS;
    };
    let key = forms::form_key(op, g);
    assert!(key <= u16::MAX as u32);
    Entry {
        key: key as u16,
        widths: [
            width(op, g, layout, false, false),
            width(op, g, layout, false, true),
            width(op, g, layout, true, false),
        ],
        flow: forms::basic_flow(op, g, 0),
        layout: Some(layout),
        prefixes: legacy::prefix_policy(op, g, name),
    }
}

/// Packed legacy SSE with equal register and memory widths. Other prefix
/// selectors, MMX and asymmetric widths require additional validation.
const fn packed(raw: u16) -> Entry {
    let op = 0x200 | (raw & 255);
    let Ok(f) = vector::basic_recipe(op, 0, 16, false) else {
        return MISS;
    };
    let layout = match f.slots {
        [Slot::Reg(16), Slot::Rm(16), Slot::Empty] => Layout::RegRm,
        [Slot::Rm(16), Slot::Reg(16), Slot::Empty] => Layout::RmReg,
        _ => return MISS,
    };
    Entry {
        key: forms::form_key(op, 0) as u16,
        widths: [Width::new(16, layout); 3],
        flow: forms::basic_flow(op, 0, 0),
        prefixes: 0,
        layout: Some(layout),
    }
}

static CACHE: [Entry; CAPACITY] = {
    let mut keys = [MISS; CAPACITY];
    let mut base = PRIMARY;
    let mut raw = 0;
    while raw < PRIMARY {
        let op = forms::canonical(raw as u16, 0);
        if matches!(op, 0x110 | 0x111 | 0x114 | 0x115 | 0x128 | 0x129 | 0x151..=0x159 | 0x15b..=0x15f)
        {
            keys[raw] = packed(op);
        } else if forms::grouped(op) {
            keys[raw] = Entry {
                key: base as u16,
                ..MISS
            };
            let mut g = 0;
            while g < 8 {
                keys[base + g] = entry(op, g as u8);
                g += 1;
            }
            base += 8;
        } else {
            keys[raw] = entry(op, forms::NONE);
        }
        raw += 1;
    }
    keys
};

// Includes ModRM itself, an optional SIB and any displacement known
// from ModRM alone. Only mod=00 with a SIB can add a further disp32.
pub(super) static ADDRESS: [u8; 256] = {
    let mut table = [1; 256];
    let mut i = 0;
    while i < 0xc0 {
        let base = i as u8 & 7;
        table[i] += (base == 4) as u8 + disp_size(i as u8 >> 6, base);
        i += 1;
    }
    table
};

#[inline]
fn memory_lock(key: u32, layout: Layout, mr: Option<&u8>) -> bool {
    let op = forms::key(key);
    let g = ((key >> 10) & 15) as u8;
    op < 0x200
        && matches!(layout.slots(4)[0], Slot::Rm(_))
        && mr.is_some_and(|mr| *mr < 0xc0)
        && recipe(op, g, 0).is_some_and(|(name, _)| forms::lockable(name))
}

// Only the common complete long-mode alignment forms. Other prefixes,
// reassigned groups, overlong fields and cuts go through full validation.
fn alignment(p: &Profile, bytes: &[u8]) -> Option<Head> {
    let source = &bytes[..bytes.len().min(15)];
    let mut at = 0;
    while source.get(at) == Some(&0x66) {
        at += 1;
    }
    let os = at != 0;
    let cs = source.get(at) == Some(&0x2e);
    at += usize::from(cs);
    let [0x0f, 0x1f, mr, tail @ ..] = &source[at..] else {
        return None;
    };
    let (op, g, mut modifiers) = hints::decode(*p, 0x11f, *mr, os, false, 0);
    if g != 0 {
        return None;
    }
    if cs {
        modifiers |= 0x2e << 8;
    }
    let mut len = at + 2 + usize::from(ADDRESS[usize::from(*mr)]);
    if mr & 0xc7 == 4 && tail.first()? & 7 == 5 {
        len += 4;
    }
    if len > source.len() {
        return None;
    }
    let size = forms::integer_size(64, op, g, os, false);
    Some(Head {
        code: forms::form_key(op, g) | forms::size_bits(forms::size_tag(size)),
        len: len as u8,
        offset: at as u8 + 1,
        flow: forms::basic_flow(op, g, 0),
        layout: forms::plain::WIDE_NOP.1,
        modifiers,
    })
}

// Keep the infrequent explicit-prefix checks out of the ordinary path.
// Reuse the same form layouts and LOCK rules as the general reader.
#[inline]
pub(in crate::read) fn special(p: &Profile, bytes: &[u8], last: bool) -> Result<Option<Head>> {
    if p.mode != 64 || p.extensions_hi & KNC != 0 {
        return Ok(None);
    }
    if bytes.first() != Some(&0xf0) {
        return Ok(alignment(p, bytes));
    }
    let source = &bytes[1..];
    let strict = p.options & STRICT_ENCODING != 0;
    let mut h = match recognize(p, source, last, |h, _, _| h) {
        Ok(Some(h)) => h,
        // A strict reader can reject the prefix before reading all
        // operands. Preserve the general reader's error precedence.
        Err(_) if strict => return Ok(None),
        other => return other,
    };
    let allowed = memory_lock(h.code, h.layout, source.get(h.offset as usize + 1));
    if strict && !allowed {
        return Err(Error::Invalid);
    }
    h.modifiers = if allowed { LOCK } else { LOCK | INVALID_LOCK };
    h.offset += 1;
    h.len += 1;
    Ok(Some(h))
}

#[inline]
fn next(bytes: &[u8], at: usize, last: bool) -> Result<u8> {
    bytes.get(at).copied().ok_or(if last {
        Error::Truncated
    } else {
        Error::NeedMore(1)
    })
}

/// Return None only when the general reader must make the decision. For
/// fully determined layouts, report an incomplete field at the first
/// missing component, even if a later immediate is also absent.
#[inline(always)]
pub(in crate::read) fn plain(p: &Profile, bytes: &[u8], last: bool) -> Result<Option<Head>> {
    if p.mode != 64 {
        return legacy::plain(p, bytes, last);
    }
    if p.extensions_hi & KNC != 0 {
        return Ok(None);
    }
    recognize(p, bytes, last, |h, _, _| h)
}

/// Long-mode plain recognition with a caller-selected result. The caller
/// checks the mode. `finish` receives the head, the REX byte or zero and
/// the ModRM byte or zero, so one-pass readers need not read them again.
#[inline(always)]
pub(in crate::read) fn plain_with<T>(
    p: &Profile,
    bytes: &[u8],
    last: bool,
    finish: impl FnOnce(Head, u8, u8) -> T,
) -> Result<Option<T>> {
    debug_assert_eq!(p.mode, 64);
    if p.extensions_hi & KNC != 0 {
        return Ok(None);
    }
    recognize(p, bytes, last, finish)
}

#[inline(always)]
fn recognize<T>(
    p: &Profile,
    bytes: &[u8],
    last: bool,
    finish: impl FnOnce(Head, u8, u8) -> T,
) -> Result<Option<T>> {
    let first = next(bytes, 0, last)?;
    let os = first == 0x66;
    let mut at = usize::from(os);
    let b = if os { next(bytes, at, last)? } else { first };
    let rex = if b & 0xf0 == 0x40 { b } else { 0 };
    at += usize::from(rex != 0);
    let primary = next(bytes, at, last)?;
    let raw = if primary == 0x0f {
        if os {
            return Ok(None);
        }
        at += 1;
        0x100 | usize::from(next(bytes, at, last)?)
    } else {
        usize::from(primary)
    };
    // Both operands are local values. Avoid branching on REX.B alone for
    // the rare 90h alias or on every LEA before checking its ModRM.
    if (raw == 0x90) & (rex & 1 != 0) {
        return Ok(None);
    }
    let mut end = at + 1;
    let mut e = &CACHE[raw];
    if e.layout.is_none() {
        if e.key == 0 {
            return Ok(None);
        }
        let g = (next(bytes, end, last)? >> 3) & 7;
        e = &CACHE[usize::from(e.key) + usize::from(g)];
    }
    let Some(layout) = e.layout else {
        return Ok(None);
    };
    if os && e.flow != Flow::Next {
        return Ok(None);
    }
    if raw == 0x82 && p.options & STRICT_ENCODING != 0 {
        return Err(Error::Invalid);
    }
    // Calculate the possible address width independently of layout.
    // A missing ModRM contributes one required byte via ADDRESS[0].
    // Group forms already asked for a real ModRM above. The incomplete
    // path below handles missing SIBs before any displacement or tail.
    let mr = bytes.get(end).copied().unwrap_or_default();
    if (raw == 0x8d) & (mr >= 0xc0) {
        return Ok(None);
    }
    let no_base = mr & 0xc7 == 4 && bytes.get(end + 1).is_some_and(|sib| sib & 7 == 5);
    let len = usize::from(ADDRESS[usize::from(mr)]) + 4 * usize::from(no_base);
    end += if layout.modrm() { len } else { 0 };
    let variant = if rex & 8 != 0 { 1 } else { usize::from(os) * 2 };
    let width = e.widths[variant];
    let full = end + width.tail();
    if full > bytes.len() {
        if layout.modrm() && bytes.len() == at + 2 {
            let mr = bytes[at + 1];
            if mr & 7 == 4 && mr < 0xc0 {
                // A missing SIB precedes even a fixed disp8 or disp32.
                return Err(if last {
                    Error::Truncated
                } else {
                    Error::NeedMore(1)
                });
            }
        }
        varcha_core::require(bytes, end, last)?;
        varcha_core::require(bytes, full, last)?;
    }
    debug_assert!(full <= 15);
    let head = Head {
        code: u32::from(e.key) | forms::size_bits(width.tag()),
        len: full as u8,
        offset: at as u8,
        flow: e.flow,
        layout,
        modifiers: 0,
    };
    Ok(Some(finish(head, rex, if layout.modrm() { mr } else { 0 })))
}
