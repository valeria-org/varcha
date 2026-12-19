//! Read-only cache of plain long-mode recipes. All entries are constant
//! expressions over the normal explicit form, size and flow rules.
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
// A power of two, so that a masked group index needs no bounds check.
const CAPACITY: usize = 1024;
const _: () = assert!(PRIMARY + 20 * 8 < LEGACY_NOP);
/// The group entry of 82, an alias of 80 outside long mode only. The
/// shared entry at 82 is a miss, so that the long-mode readers leave its
/// unavailable or rejected form to the general reader without a test.
pub(super) const LEGACY_82: usize = CAPACITY - 1;
/// A copy of the entry of 90 for a bare NOP outside long mode, whose width
/// does not follow the operand size, so that other heads need no test.
pub(super) const LEGACY_NOP: usize = CAPACITY - 2;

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
    // The accumulator sign extensions are named by their width, so they
    // have no plain recipe. `plain_name` names them from the form.
    let (name, layout) = match recipe(op, g, 0) {
        Some(recipe) => recipe,
        None if matches!(op, 0x98 | 0x99) => ("cwde", Layout::Empty),
        None => return MISS,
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

/// Whether a group member of opcode byte `raw` drops the immediate of its
/// group's first entry: only F6 and F7 /2 to /7 lack the immediate of
/// TEST, /0 and /1. `rest` states whether ModRM.reg is 2 or more.
#[inline(always)]
const fn drops_tail(raw: usize, rest: bool) -> bool {
    raw | 1 == 0xf7 && rest
}

/// The tails of a group's members by variant, without size tags, for the
/// group's first entry: the long-mode reader takes an instruction's length
/// from that entry, before the member's entry is read. Every valid member
/// has ModRM and shares these tails, but for `drops_tail`.
const fn group_tails(raw: usize, members: &[Entry; 8]) -> [Width; 3] {
    let mut tails = [Width(0); 3];
    let mut v = 0;
    while v < 3 {
        let mut found = false;
        let mut g = 0;
        while g < 8 {
            if let Some(layout) = members[g].layout {
                assert!(layout.modrm());
                let tail = members[g].widths[v].tail() as u8;
                if drops_tail(raw, g >= 2) {
                    assert!(tail == 0);
                } else if found {
                    assert!(tails[v].0 == tail);
                } else {
                    tails[v] = Width(tail);
                    found = true;
                }
            }
            g += 1;
        }
        v += 1;
    }
    tails
}

// Constant rather than static tables: inlined readers in other crates
// address a promoted copy directly instead of through an import slot.
const CACHE: &[Entry; CAPACITY] = &{
    let mut keys = [MISS; CAPACITY];
    let mut base = PRIMARY;
    let mut raw = 0;
    while raw < PRIMARY {
        let op = forms::canonical(raw as u16, 0);
        if matches!(op, 0x110 | 0x111 | 0x114 | 0x115 | 0x128 | 0x129 | 0x151..=0x159 | 0x15b..=0x15f)
        {
            keys[raw] = packed(op);
        } else if forms::grouped(op) {
            let mut members = [MISS; 8];
            let mut g = 0;
            while g < 8 {
                members[g] = entry(op, g as u8);
                keys[base + g] = members[g];
                g += 1;
            }
            keys[if raw == 0x82 { LEGACY_82 } else { raw }] = Entry {
                key: base as u16,
                widths: group_tails(raw, &members),
                ..MISS
            };
            base += 8;
        } else {
            keys[raw] = entry(op, forms::NONE);
        }
        raw += 1;
    }
    keys[LEGACY_NOP] = keys[0x90];
    keys
};

// Includes ModRM itself, an optional SIB and any displacement known
// from ModRM alone. Only mod=00 with a SIB can add a further disp32.
pub(super) const ADDRESS: &[u8; 256] = &{
    let mut table = [1; 256];
    let mut i = 0;
    while i < 0xc0 {
        let base = i as u8 & 7;
        table[i] += (base == 4) as u8 + disp_size(i as u8 >> 6, base);
        i += 1;
    }
    table
};

/// Up to sixteen input bytes. Every read masks its position, so no read
/// needs a bounds check. A complete window (`FULL`) has at least sixteen
/// bytes, which covers the longest instruction, and no read from it can be
/// truncated. A short window copies its input into zero padding and checks
/// the real length before reporting a field.
#[derive(Clone, Copy)]
pub(in crate::read) struct Window<'a, const FULL: bool> {
    bytes: &'a [u8; 16],
    len: usize,
    last: bool,
}

impl<'a> Window<'a, true> {
    #[inline(always)]
    pub(in crate::read) const fn full(bytes: &'a [u8; 16], last: bool) -> Self {
        Self {
            bytes,
            len: 16,
            last,
        }
    }
}

impl<'a> Window<'a, false> {
    /// Copy at most sixteen bytes of `bytes` into `buffer`.
    #[inline(always)]
    pub(in crate::read) fn short(buffer: &'a mut [u8; 16], bytes: &[u8], last: bool) -> Self {
        let len = bytes.len().min(16);
        buffer[..len].copy_from_slice(&bytes[..len]);
        Self {
            bytes: buffer,
            len,
            last,
        }
    }
}

impl<'a, const FULL: bool> Window<'a, FULL> {
    #[inline(always)]
    pub(in crate::read) const fn bytes(self) -> &'a [u8; 16] {
        self.bytes
    }
    /// The byte at `i`, or zero past the end of a short input.
    #[inline(always)]
    pub(in crate::read) const fn at(self, i: usize) -> u8 {
        self.bytes[i & 15]
    }
    #[inline(always)]
    pub(in crate::read) const fn has(self, i: usize) -> bool {
        FULL || i < self.len
    }
    #[inline(always)]
    pub(in crate::read) fn get(self, i: usize) -> Option<u8> {
        if self.has(i) { Some(self.at(i)) } else { None }
    }
    #[inline(always)]
    pub(in crate::read) fn next(self, i: usize) -> Result<u8> {
        if self.has(i) {
            Ok(self.at(i))
        } else {
            Err(self.missing())
        }
    }
    #[inline(always)]
    const fn missing(self) -> Error {
        if self.last {
            Error::Truncated
        } else {
            Error::NeedMore(1)
        }
    }
    /// As `varcha_core::require` for the first `end` bytes.
    #[inline(always)]
    pub(in crate::read) fn require(self, end: usize) -> Result<()> {
        if FULL || end <= self.len {
            Ok(())
        } else if self.last {
            Err(Error::Truncated)
        } else {
            Err(Error::NeedMore(end - self.len))
        }
    }
}

#[inline]
fn memory_lock(key: u32, layout: Layout, mr: Option<&u8>) -> bool {
    let op = forms::key(key);
    let g = ((key >> 10) & 15) as u8;
    op < 0x200
        && layout.rm_first()
        && mr.is_some_and(|mr| *mr < 0xc0)
        && recipe(op, g, 0).is_some_and(|(name, _)| forms::lockable(name))
}

// Only the common complete long-mode alignment forms. Other prefixes,
// reassigned groups, overlong fields and cuts go through full validation.
// The head, no REX byte and the ModRM byte.
fn alignment(p: &Profile, bytes: &[u8]) -> Option<(Head, u8, u8)> {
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
    // `hints::decode` assigns 0F 1F /0 group 0 and no modifiers without a
    // repeat prefix or REX.W, unless the profile forces reserved NOPs.
    if p.extensions_hi & FORCE_RESERVED_NOP != 0 || mr & 0x38 != 0 {
        return None;
    }
    let (op, g) = (0x11f, 0);
    debug_assert_eq!(hints::decode(*p, op, *mr, os, false, 0), (op, g, 0));
    let modifiers = if cs { 0x2e << 8 } else { 0 };
    let mut len = at + 2 + usize::from(ADDRESS[usize::from(*mr)]);
    if mr & 0xc7 == 4 && tail.first()? & 7 == 5 {
        len += 4;
    }
    if len > source.len() {
        return None;
    }
    let size = forms::integer_size(64, op, g, os, false);
    let head = Head {
        code: forms::form_key(op, g) | forms::size_bits(forms::size_tag(size)),
        len: len as u8,
        offset: at as u8 + 1,
        flow: forms::basic_flow(op, g, 0),
        layout: forms::plain::WIDE_NOP.1,
        modifiers,
        _abi: 0,
    };
    Some((head, 0, *mr))
}

// Keep the infrequent explicit-prefix checks out of the ordinary path.
// Reuse the same form layouts and LOCK rules as the general reader.
#[inline]
pub(in crate::read) fn special(p: &Profile, bytes: &[u8], last: bool) -> Result<Option<Head>> {
    Ok(special_with(p, bytes, last)?.map(|(h, _, _)| h))
}

/// As `special`, with the REX byte or zero and the byte after the opcode,
/// the ModRM byte of a ModRM layout, so that a complete window can be
/// filled in place.
#[inline]
pub(in crate::read) fn special_with(
    p: &Profile,
    bytes: &[u8],
    last: bool,
) -> Result<Option<(Head, u8, u8)>> {
    if p.mode != 64 || p.extensions_hi & KNC != 0 {
        return Ok(None);
    }
    if bytes.first() != Some(&0xf0) {
        // Plain heads with an operand-size override stay out of the
        // inline readers, which reject a leading 66.
        if bytes.first() == Some(&0x66) {
            let found = match bytes.first_chunk() {
                Some(w) => {
                    recognize::<_, true, true>(Window::full(w, last), |h, rex, mr| (h, rex, mr))
                }
                None => recognize::<_, false, true>(
                    Window::short(&mut [0; 16], bytes, last),
                    |h, rex, mr| (h, rex, mr),
                ),
            }?;
            if found.is_some() {
                return Ok(found);
            }
        }
        return Ok(alignment(p, bytes));
    }
    let source = &bytes[1..];
    let strict = p.options & STRICT_ENCODING != 0;
    // Sixteen or more bytes read the same as a padded copy of sixteen.
    let found = match source.first_chunk() {
        Some(w) => recognize_any(Window::full(w, last), |h, rex, mr| (h, rex, mr)),
        None => recognize_any(Window::short(&mut [0; 16], source, last), |h, rex, mr| {
            (h, rex, mr)
        }),
    };
    let (mut h, rex, mr) = match found {
        Ok(Some(found)) => found,
        // A strict reader can reject the prefix before reading all
        // operands. Preserve the general reader's error precedence.
        Err(_) if strict => return Ok(None),
        Ok(None) => return Ok(None),
        Err(e) => return Err(e),
    };
    let allowed = memory_lock(h.code, h.layout, source.get(h.offset as usize + 1));
    if strict && !allowed {
        return Err(Error::Invalid);
    }
    h.modifiers = if allowed { LOCK } else { LOCK | INVALID_LOCK };
    h.offset += 1;
    h.len += 1;
    Ok(Some((h, rex, mr)))
}

/// `F3 [REX] 0F B8, BC or BD` in a complete long-mode window: POPCNT, and
/// TZCNT or LZCNT where the profile selects them over BSF and BSR with an
/// ignored repeat prefix. A profile without the feature keeps the general
/// reader, which owns the repeat hint and availability. The head, the REX
/// byte or zero and the ModRM byte.
#[inline(always)]
pub(in crate::read) fn repeat(p: &Profile, w: &[u8; 16]) -> Option<(Head, u8, u8)> {
    if w[0] != 0xf3 || p.extensions_hi & (HISTORICAL | KNC) != 0 {
        return None;
    }
    let rex = if w[1] & 0xf0 == 0x40 { w[1] } else { 0 };
    let at = 2 + usize::from(rex != 0);
    if w[at - 1] != 0x0f {
        return None;
    }
    let op = match w[at] {
        0xb8 if p.options & POPCNT != 0 => forms::POP_COUNT,
        0xbc if p.options & BMI1 != 0 => forms::TRAILING,
        0xbd if p.options & LZCNT != 0 => forms::LEADING,
        _ => return None,
    };
    let mr = w[at + 1];
    let no_base = mr & 0xc7 == 4 && w[(at + 2) & 15] & 7 == 5;
    let len = at + 1 + usize::from(ADDRESS[usize::from(mr)]) + 4 * usize::from(no_base);
    let size = forms::integer_size(64, op, forms::NONE, false, rex & 8 != 0);
    let head = Head {
        code: forms::form_key(op, forms::NONE) | forms::size_bits(forms::size_tag(size)),
        len: len as u8,
        offset: at as u8,
        flow: Flow::Next,
        layout: Layout::RegRm,
        modifiers: 0,
        _abi: 0,
    };
    Some((head, rex, mr))
}

/// A plain head with an operand-size override in a complete long-mode
/// window, which the inline readers leave to the out-of-line ones. The
/// head, the REX byte or zero and the byte after the opcode.
#[inline(always)]
pub(in crate::read) fn plain66(
    p: &Profile,
    w: &[u8; 16],
    last: bool,
) -> Result<Option<(Head, u8, u8)>> {
    if w[0] != 0x66 || p.mode != 64 || p.extensions_hi & KNC != 0 {
        return Ok(None);
    }
    recognize::<_, true, true>(Window::full(w, last), |h, rex, mr| (h, rex, mr))
}

/// Return None only when the general reader must make the decision. For
/// fully determined layouts, report an incomplete field at the first
/// missing component, even if a later immediate is also absent.
#[inline]
pub(in crate::read) fn plain(p: &Profile, bytes: &[u8], last: bool) -> Result<Option<Head>> {
    if p.mode != 64 {
        return legacy::plain(p, bytes, last);
    }
    if p.extensions_hi & KNC != 0 {
        return Ok(None);
    }
    match bytes.first_chunk() {
        Some(w) => recognize_any(Window::full(w, last), |h, _, _| h),
        None => recognize_any(Window::short(&mut [0; 16], bytes, last), |h, _, _| h),
    }
}

/// `plain` for 16- and 32-bit modes only.
#[inline]
pub(in crate::read) fn legacy_plain(p: &Profile, bytes: &[u8], last: bool) -> Result<Option<Head>> {
    debug_assert_ne!(p.mode, 64);
    legacy::plain(p, bytes, last)
}

/// `plain` for a complete long-mode window. Returns None for other modes
/// and shorter inputs, which the caller must pass to `plain` on a separate
/// out-of-line path. Merging the two results would force this head through
/// memory along with the out-of-line one.
#[inline(always)]
pub(in crate::read) fn plain_full(p: &Profile, bytes: &[u8], last: bool) -> Result<Option<Head>> {
    match bytes.first_chunk() {
        Some(w) if p.mode == 64 => plain_with(p, Window::full(w, last), |h, _, _| h),
        _ => Ok(None),
    }
}

/// Long-mode plain recognition with a caller-selected result. The caller
/// checks the mode. `finish` receives the head, the REX byte or zero and
/// the byte after the opcode, the ModRM byte of a ModRM layout, so
/// one-pass readers need not read them again.
#[inline(always)]
pub(in crate::read) fn plain_with<T, const FULL: bool>(
    p: &Profile,
    w: Window<'_, FULL>,
    finish: impl FnOnce(Head, u8, u8) -> T,
) -> Result<Option<T>> {
    debug_assert_eq!(p.mode, 64);
    if p.extensions_hi & KNC != 0 {
        return Ok(None);
    }
    recognize::<_, FULL, false>(w, finish)
}

/// `recognize` with or without a leading operand-size override.
#[inline(always)]
fn recognize_any<T, const FULL: bool>(
    w: Window<'_, FULL>,
    finish: impl FnOnce(Head, u8, u8) -> T,
) -> Result<Option<T>> {
    if w.get(0) == Some(0x66) {
        recognize::<_, FULL, true>(w, finish)
    } else {
        recognize::<_, FULL, false>(w, finish)
    }
}

/// Long-mode plain recognition. `OS` states whether the head starts with
/// an operand-size override; without it, a leading 66 returns None.
#[inline(always)]
fn recognize<T, const FULL: bool, const OS: bool>(
    w: Window<'_, FULL>,
    finish: impl FnOnce(Head, u8, u8) -> T,
) -> Result<Option<T>> {
    if FULL {
        return Ok(recognize_full::<T, OS>(w.bytes(), finish));
    }
    let first = w.next(0)?;
    if (first == 0x66) != OS {
        return Ok(None);
    }
    let os = OS;
    let mut at = usize::from(os);
    let b = if os { w.next(at)? } else { first };
    let rex = if b & 0xf0 == 0x40 { b } else { 0 };
    at += usize::from(rex != 0);
    let primary = w.next(at)?;
    let raw = if primary == 0x0f {
        if os {
            return Ok(None);
        }
        at += 1;
        0x100 | usize::from(w.next(at)?)
    } else {
        usize::from(primary)
    };
    // Both operands are local values. Avoid branching on REX.B alone for
    // the rare 90h alias or on every LEA before checking its ModRM.
    if (raw == 0x90) & (rex & 1 != 0) {
        return Ok(None);
    }
    let mut end = at + 1;
    // Zero padding reads as a ModRM of zero and a SIB without a base.
    let mr = w.at(end);
    let mut e = &CACHE[raw];
    if e.layout.is_none() {
        if e.key == 0 {
            return Ok(None);
        }
        w.next(end)?;
        let g = (mr >> 3) & 7;
        e = &CACHE[(usize::from(e.key) + usize::from(g)) & (CAPACITY - 1)];
    }
    let Some(layout) = e.layout else {
        return Ok(None);
    };
    if os && e.flow != Flow::Next {
        return Ok(None);
    }
    // Calculate the possible address width independently of layout.
    // A missing ModRM contributes one required byte via ADDRESS[0].
    // Group forms already asked for a real ModRM above. The incomplete
    // path below handles missing SIBs before any displacement or tail.
    if (raw == 0x8d) & (mr >= 0xc0) {
        return Ok(None);
    }
    let no_base = mr & 0xc7 == 4 && w.at(end + 1) & 7 == 5;
    let len = usize::from(ADDRESS[usize::from(mr)]) + 4 * usize::from(no_base);
    end += if layout.modrm() { len } else { 0 };
    let variant = if rex & 8 != 0 { 1 } else { usize::from(os) * 2 };
    let width = e.widths[variant];
    let full = end + width.tail();
    if !FULL && !w.has(full - 1) {
        if layout.modrm() && !w.has(at + 2) && w.has(at + 1) {
            let mr = w.at(at + 1);
            if mr & 7 == 4 && mr < 0xc0 {
                // A missing SIB precedes even a fixed disp8 or disp32.
                return Err(w.missing());
            }
        }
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
        modifiers: 0,
        _abi: 0,
    };
    Ok(Some(finish(head, rex, mr)))
}

/// `recognize` in a complete window, with the same results. A loop over
/// instructions waits on each length before it reads the next. Each REX
/// state takes its own copy of the reader, in which the opcode, ModRM and
/// SIB lie at constant positions: no read waits on the REX test, and a
/// head without REX needs no REX fields.
#[inline(always)]
fn recognize_full<T, const OS: bool>(
    w: &[u8; 16],
    finish: impl FnOnce(Head, u8, u8) -> T,
) -> Option<T> {
    if (w[0] == 0x66) != OS {
        return None;
    }
    let b = w[usize::from(OS)];
    if b & 0xf0 == 0x40 {
        after_prefixes::<T, OS, true>(w, b, finish)
    } else {
        after_prefixes::<T, OS, false>(w, 0, finish)
    }
}

/// `recognize_full` after any operand-size override and REX byte, where
/// `REX` states whether `rex` is a REX byte or zero.
#[inline(always)]
fn after_prefixes<T, const OS: bool, const REX: bool>(
    w: &[u8; 16],
    rex: u8,
    finish: impl FnOnce(Head, u8, u8) -> T,
) -> Option<T> {
    let mut at = usize::from(OS) + usize::from(REX);
    let primary = w[at];
    let raw = if primary == 0x0f {
        if OS {
            return None;
        }
        at += 1;
        0x100 | usize::from(w[at])
    } else {
        usize::from(primary)
    };
    // Avoid branching on REX.B alone for the rare 90h alias.
    if REX && (raw == 0x90) & (rex & 1 != 0) {
        return None;
    }
    let mut end = at + 1;
    let mr = w[end & 15];
    let mut e = &CACHE[raw];
    if e.layout.is_none() {
        if e.key == 0 {
            return None;
        }
        let g = (mr >> 3) & 7;
        e = &CACHE[(usize::from(e.key) + usize::from(g)) & (CAPACITY - 1)];
    }
    let layout = e.layout?;
    if OS && e.flow != Flow::Next {
        return None;
    }
    // Avoid branching on every LEA before checking its ModRM.
    if (raw == 0x8d) & (mr >= 0xc0) {
        return None;
    }
    let no_base = mr & 0xc7 == 4 && w[(end + 1) & 15] & 7 == 5;
    let len = usize::from(ADDRESS[usize::from(mr)]) + 4 * usize::from(no_base);
    end += if layout.modrm() { len } else { 0 };
    let variant = if REX && rex & 8 != 0 {
        1
    } else {
        usize::from(OS) * 2
    };
    let width = e.widths[variant];
    let full = end + width.tail();
    debug_assert!(full <= 15);
    let head = Head {
        code: u32::from(e.key) | forms::size_bits(width.tag()),
        len: full as u8,
        offset: at as u8,
        flow: e.flow,
        layout,
        modifiers: 0,
        _abi: 0,
    };
    Some(finish(head, rex, mr))
}
