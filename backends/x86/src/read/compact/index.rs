//! Read-only cache of plain long-mode recipes. All entries are constant
//! expressions over the normal explicit form, size and flow rules.
//! Group offsets refer only to this private cache.
use super::*;

#[path = "legacy.rs"]
pub(super) mod legacy;
#[path = "lengths.rs"]
pub(super) mod lengths;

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
/// The first group: 0F 1F, whose /0 is the NOP of alignment padding. Its
/// form follows `hints::decode` unless the profile forces reserved NOPs,
/// which the readers test only for the first group.
const WIDE_NOP: usize = PRIMARY;
// A power of two, so that a masked group index needs no bounds check.
const CAPACITY: usize = 2048;
/// A group's members by ModRM.mod and ModRM.reg, the ModRM byte's top five
/// bits, so that the x87 escapes, whose register forms differ from their
/// memory forms, are groups as the others are: a member under the other
/// values of ModRM.mod repeats the member of its ModRM.reg.
const GROUP: usize = 32;
const _: () = assert!(PRIMARY + 29 * GROUP < LEGACY_NOP);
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

/// The first entry of the group whose members start at `base`: their
/// tails where every member with a layout has the same one under each
/// operand size, so that a reader can measure the head before it reads the
/// member's entry, or `UNEVEN` where they differ (the TEST forms of F6 and
/// F7 have an immediate, the other members none).
const fn group(keys: &[Entry; CAPACITY], base: usize) -> Entry {
    let mut tails = [0u8; 3];
    let mut seen = false;
    let mut uneven = false;
    let mut g = 0;
    while g < GROUP {
        let m = keys[base + g];
        if m.layout.is_some() {
            let mut v = 0;
            while v < 3 {
                let tail = m.widths[v].tail() as u8;
                if seen && tail != tails[v] {
                    uneven = true;
                }
                tails[v] = tail;
                v += 1;
            }
            seen = true;
        }
        g += 1;
    }
    Entry {
        key: base as u16,
        widths: if uneven {
            [Width(0); 3]
        } else {
            [Width(tails[0]), Width(tails[1]), Width(tails[2])]
        },
        prefixes: if uneven { UNEVEN } else { 0 },
        ..MISS
    }
}

/// The size of an x87 escape's form for an operand size, in long mode as
/// in 32-bit mode: REX.W leaves it, 66 shortens the environment and state
/// records.
const fn x87_size(op: u16, g: u8, os: bool) -> u8 {
    x87::size(32, op, g, os)
}

/// The member of an x87 escape's group for ModRM.mod and ModRM.reg `top`:
/// a memory form as an `Rm` head of the memory size, a register form from
/// `X87_REGISTERS`, or a miss where the form is reserved.
const fn x87_member(op: u16, top: usize) -> Entry {
    let g = (top & 7) as u8;
    if top >= 24 {
        return X87_REGISTERS[(op as usize & 7) << 3 | g as usize];
    }
    if x87::form(op, g, x87_size(op, g, false), 0).is_err() {
        return MISS;
    }
    let (long, short) = (
        Width::new(x87_size(op, g, false), Layout::Rm),
        Width::new(x87_size(op, g, true), Layout::Rm),
    );
    Entry {
        key: forms::form_key(op, g) as u16,
        widths: [long, long, short],
        flow: Flow::Next,
        layout: Some(Layout::Rm),
        prefixes: 0,
    }
}

/// The register forms of the x87 escapes by the escape's low three bits
/// and ModRM.reg, where every ModRM.rm names one form with stack registers
/// alone, so that the form ID needs no ModRM.rm: an `Rm` head for one
/// ST(i), `RegRm` for ST0 and ST(i), `RmReg` for ST(i) and ST0, of the size
/// tag of ST(i), whose rows of `REG_FIELDS` and `LOW_FIELDS` give the
/// registers. Groups with reserved, historical or fixed-register members
/// (FLDZ, FCHS and the like), whose form ID needs ModRM.rm, are misses,
/// left to the x87 heads apart.
const X87_REGISTERS: &[Entry; 64] = &{
    use forms::Slot::{Empty, Fixed, Stack};
    let mut t = [MISS; 64];
    let mut n = 0;
    while n < 64 {
        let (op, g) = (0xd8 | (n >> 3) as u16, (n & 7) as u8 | 8);
        let size = x87_size(op, g, false);
        let mut layout = None;
        let mut rm = 0;
        let mut every = true;
        while rm < 8 {
            let here = match x87::form(op, g, size, rm) {
                Ok(f) if !x87::historical(op, g, rm) && f.subop == 0 => match f.slots {
                    [Stack, Empty, Empty] => Some(Layout::Rm),
                    [Fixed(r), Stack, Empty] if r.0 == Register::ST0.0 => Some(Layout::RegRm),
                    [Stack, Fixed(r), Empty] if r.0 == Register::ST0.0 => Some(Layout::RmReg),
                    _ => None,
                },
                _ => None,
            };
            every &= here.is_some()
                && (rm == 0 || matches!((here, layout), (Some(a), Some(b)) if a as u8 == b as u8));
            layout = here;
            rm += 1;
        }
        if every {
            let layout = layout.unwrap();
            assert!(matches!(forms::basic_flow(op, g, 0), Flow::Next));
            t[n] = Entry {
                key: forms::form_key(op, g) as u16,
                widths: [Width::new(size, layout); 3],
                flow: Flow::Next,
                layout: Some(layout),
                prefixes: 0,
            };
        }
        n += 1;
    }
    t
};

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

// Constant rather than static tables: inlined readers in other crates
// address a promoted copy directly instead of through an import slot.
const CACHE: &[Entry; CAPACITY] = &{
    let mut keys = [MISS; CAPACITY];
    // 0F 1F /0 as a group of one form.
    keys[0x11f] = Entry {
        key: WIDE_NOP as u16,
        ..MISS
    };
    let mut g = 0;
    while g < GROUP {
        if g & 7 == 0 {
            keys[WIDE_NOP + g] = entry(0x11f, 0);
        }
        g += 1;
    }
    let mut base = WIDE_NOP + GROUP;
    let mut raw = 0;
    while raw < PRIMARY {
        let op = forms::canonical(raw as u16, 0);
        if raw == 0x11f {
            // Above.
        } else if matches!(op, 0x110 | 0x111 | 0x114 | 0x115 | 0x128 | 0x129 | 0x151..=0x159 | 0x15b..=0x15f)
        {
            keys[raw] = packed(op);
        } else if matches!(op, 0xd8..=0xdf) {
            // The x87 escapes, as groups by ModRM.mod and ModRM.reg.
            let mut g = 0;
            while g < GROUP {
                keys[base + g] = x87_member(op, g);
                g += 1;
            }
            keys[raw] = group(&keys, base);
            base += GROUP;
        } else if forms::grouped(op) {
            let mut g = 0;
            while g < GROUP {
                keys[base + g] = entry(op, (g & 7) as u8);
                g += 1;
            }
            keys[if raw == 0x82 { LEGACY_82 } else { raw }] = group(&keys, base);
            base += GROUP;
        } else {
            keys[raw] = entry(op, forms::NONE);
        }
        raw += 1;
    }
    keys[LEGACY_NOP] = keys[0x90];
    // The two plain heads that `recognize` tests apart: 90 with REX.B
    // and LEA with a register operand. The legacy copy of 90 keeps the bit
    // unread.
    keys[0x90].prefixes |= APART;
    keys[0x8d].prefixes |= APART;
    keys
};

/// Marks the entries of 90 and 8D in `prefixes`, apart from the legacy
/// prefix policy bits, so that `recognize` tests their operands behind one
/// test of the entry.
const APART: u8 = 0x80;
/// Marks the first entry of a group whose members' tails differ, in
/// `prefixes`, which a group's first entry has for nothing else.
const UNEVEN: u8 = 0x40;
const _: () = {
    let mut n = 0;
    while n < CAPACITY {
        let e = CACHE[n];
        assert!((e.prefixes & APART != 0) == (n == 0x90 || n == 0x8d));
        assert!(e.prefixes & APART == 0 || e.layout.is_some());
        n += 1;
    }
    // A lead 66 reads as an opcode byte whose entry is a miss, so that
    // `recognize` needs no test of its own for it.
    assert!(CACHE[0x66].key == 0 && CACHE[0x66].layout.is_none());
    // The TEST forms make F6 and F7 uneven; 80 to 83 share their tails.
    assert!(CACHE[0xf6].prefixes == UNEVEN && CACHE[0xf7].prefixes == UNEVEN);
    assert!(CACHE[0x83].prefixes == 0 && CACHE[0x83].widths[0].tail() == 1);
    let mut n = 0;
    while n < CAPACITY {
        let e = CACHE[n];
        assert!(e.prefixes & UNEVEN == 0 || e.layout.is_none() && e.key != 0);
        n += 1;
    }
};

// VEX and EVEX leads find no plain head in long mode, so that the plain
// head may leave at once for them (`VECTOR` in `LEADS`).
const _: () = {
    let mut b = 0;
    while b < 3 {
        let e = CACHE[[0x62, 0xc4, 0xc5][b]];
        assert!(e.key == 0 && e.layout.is_none());
        b += 1;
    }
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
        let len = bytes.len();
        if let Some(chunk) = bytes.first_chunk::<16>() {
            *buffer = *chunk;
            return Self {
                bytes: buffer,
                len: 16,
                last,
            };
        }
        let mut i = 0;
        if let Some(c) = bytes.first_chunk::<8>() {
            buffer[..8].copy_from_slice(c);
            i = 8;
        }
        if let Some(c) = bytes[i..].first_chunk::<4>() {
            buffer[i..i + 4].copy_from_slice(c);
            i += 4;
        }
        if let Some(c) = bytes[i..].first_chunk::<2>() {
            buffer[i..i + 2].copy_from_slice(c);
            i += 2;
        }
        if i < len {
            buffer[i] = bytes[i];
        }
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

/// Whether the plain recipe of each opcode below 200h and group, bit
/// `g << 9 | op`, is lockable: `forms::lockable` of its name. Groups
/// 0 to 7 of grouped opcodes and 0F 1F, `forms::NONE` for the others.
const LOCKABLE: &[u64; 128] = &{
    let mut table = [0; 128];
    let mut op = 0;
    while op < 0x200 {
        let grouped = forms::grouped(op) || op == 0x11f;
        let mut g = if grouped { 0 } else { forms::NONE };
        while g < if grouped { 8 } else { forms::NONE + 1 } {
            if let Some((name, _)) = recipe(op, g, 0)
                && forms::lockable(name)
            {
                let i = (g as usize) << 9 | op as usize;
                table[i >> 6] |= 1 << (i & 63);
            }
            g += 1;
        }
        op += 1;
    }
    table
};

#[inline]
fn memory_lock(key: u32, layout: Layout, mr: Option<&u8>) -> bool {
    let op = forms::key(key);
    let i = ((key >> 1) & 0x1e00) as usize | usize::from(op & 0x1ff);
    op < 0x200
        && layout.rm_first()
        && mr.is_some_and(|mr| *mr < 0xc0)
        && LOCKABLE[(i >> 6) & 127] >> (i & 63) & 1 != 0
}

/// `alignment` in a complete window: `66* [2E] 0F 1F /0`. A run of 66
/// bytes can fill the window, so every read is masked and the length is
/// checked against the 15-byte limit as in `alignment`.
#[inline(always)]
pub(in crate::read) fn alignment_full(p: &Profile, w: &[u8; 16]) -> Option<(Head, u8, u8)> {
    if p.extensions_1 & FORCE_RESERVED_NOP != 0 {
        return None;
    }
    let mut at = 0;
    while at < 15 && w[at] == 0x66 {
        at += 1;
    }
    let os = at != 0;
    let cs = w[at & 15] == 0x2e;
    at += usize::from(cs);
    let mr = w[(at + 2) & 15];
    if at > 12 || w[at & 15] != 0x0f || w[(at + 1) & 15] != 0x1f || mr & 0x38 != 0 {
        return None;
    }
    let (op, g) = (0x11f, 0);
    let no_base = mr & 0xc7 == 4 && w[(at + 3) & 15] & 7 == 5;
    let len = at + 2 + usize::from(ADDRESS[usize::from(mr)]) + 4 * usize::from(no_base);
    if len > 15 {
        return None;
    }
    let size = forms::integer_size(64, op, g, os, false);
    let head = Head {
        code: forms::form_key(op, g) | forms::size_bits(forms::size_tag(size)),
        len: len as u8,
        offset: at as u8 + 1,
        flow: forms::basic_flow(op, g, 0),
        layout: forms::plain::WIDE_NOP.1,
        modifiers: if cs { 0x2e << 8 } else { 0 },
        _abi: 0,
    };
    let fields = |h: Head, mr: u8| (h.code, h.len, h.offset, h.modifiers, mr);
    debug_assert!(alignment(p, w).is_some_and(|(a, _, m)| fields(a, m) == fields(head, mr)));
    Some((head, 0, mr))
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
    if p.extensions_1 & FORCE_RESERVED_NOP != 0 || mr & 0x38 != 0 {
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
    if p.mode != 64 || p.extensions_1 & KNC != 0 {
        return Ok(None);
    }
    if bytes.first() != Some(&0xf0) {
        // Plain heads with an operand-size override stay out of the
        // inline readers, which reject a leading 66.
        if bytes.first() == Some(&0x66) {
            let found = match bytes.first_chunk() {
                Some(w) => {
                    recognize::<_, true, true>(p, Window::full(w, last), |h, rex, mr| (h, rex, mr))
                }
                None => recognize::<_, false, true>(
                    p,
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
    if let Some(w) = source.first_chunk() {
        return lock_full(p, w, last);
    }
    let strict = p.options & STRICT_ENCODING != 0;
    // Fewer bytes read the same as a padded copy of sixteen.
    let found = recognize_any(
        p,
        Window::short(&mut [0; 16], source, last),
        |h, rex, mr| (h, rex, mr),
    );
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

/// The LOCK head of `special_with` in long mode outside Knights Corner,
/// for the complete window `w` after F0. The head, the REX byte or zero
/// and the byte after the opcode.
#[inline(always)]
pub(in crate::read) fn lock_full(
    p: &Profile,
    w: &[u8; 16],
    last: bool,
) -> Result<Option<(Head, u8, u8)>> {
    debug_assert!(p.mode == 64 && p.extensions_1 & KNC == 0);
    // A complete window has no incomplete field, so no error to order.
    let Some((mut h, rex, mr)) =
        recognize_any(p, Window::full(w, last), |h, rex, mr| (h, rex, mr))?
    else {
        return Ok(None);
    };
    let allowed = memory_lock(h.code, h.layout, w.get(h.offset as usize + 1));
    if p.options & STRICT_ENCODING != 0 && !allowed {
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
    if w[0] != 0xf3 || p.extensions_1 & (HISTORICAL | KNC) != 0 {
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
    if w[0] != 0x66 || p.mode != 64 || p.extensions_1 & KNC != 0 {
        return Ok(None);
    }
    recognize::<_, true, true>(p, Window::full(w, last), |h, rex, mr| (h, rex, mr))
}

/// Return None only when the general reader must make the decision. For
/// fully determined layouts, report an incomplete field at the first
/// missing component, even if a later immediate is also absent.
#[inline]
pub(in crate::read) fn plain(p: &Profile, bytes: &[u8], last: bool) -> Result<Option<Head>> {
    if p.mode != 64 {
        return legacy::plain(p, bytes, last);
    }
    if p.extensions_1 & KNC != 0 {
        return Ok(None);
    }
    match bytes.first_chunk() {
        Some(w) => recognize_any(p, Window::full(w, last), |h, _, _| h),
        None => recognize_any(p, Window::short(&mut [0; 16], bytes, last), |h, _, _| h),
    }
}

/// `plain` for a short long-mode window, with the REX and ModRM bytes so
/// `other_inst` fills the record from the same padded buffer.
#[inline(always)]
pub(in crate::read) fn plain_short(
    p: &Profile,
    w: Window<'_, false>,
) -> Result<Option<(Head, u8, u8)>> {
    debug_assert_eq!(p.mode, 64);
    if p.extensions_1 & KNC != 0 {
        return Ok(None);
    }
    recognize_any(p, w, |h, rex, mr| (h, rex, mr))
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
    if p.extensions_1 & KNC != 0 {
        return Ok(None);
    }
    if FULL {
        return recognize_full::<_, false>(p, w.bytes(), |h, rex, mr, _| finish(h, rex, mr));
    }
    recognize::<_, FULL, false>(p, w, finish)
}

/// `plain_with` for a complete long-mode window, whose `finish` also
/// receives the head's length as a word, so that a cursor advances by it
/// without the head's byte field.
#[inline(always)]
pub(in crate::read) fn plain_record<T>(
    p: &Profile,
    w: &[u8; 16],
    finish: impl FnOnce(Head, u8, u8, usize) -> T,
) -> Result<Option<T>> {
    debug_assert_eq!(p.mode, 64);
    if p.extensions_1 & KNC != 0 {
        return Ok(None);
    }
    recognize_full::<_, true>(p, w, finish)
}

/// A plain head with a lead 66 in a complete long-mode window, as
/// `recognize` reads it with the override (`plain66`), with the REX byte
/// or zero and the byte after the opcode: the bytes at fixed positions
/// rather than through the window's reads, for `other_inst`.
#[inline(always)]
pub(in crate::read) fn opsize_full(p: &Profile, w: &[u8; 16]) -> Option<(Head, u8, u8)> {
    debug_assert!(p.mode == 64 && w[0] == 0x66);
    if p.extensions_1 & KNC != 0 {
        return None;
    }
    let is_rex = w[1] & 0xf0 == 0x40;
    let rex = if is_rex { w[1] } else { 0 };
    let at = 1 + usize::from(is_rex);
    let raw = usize::from(w[at]);
    if raw == 0x0f {
        return None;
    }
    let mr = w[at + 1];
    let mut e = &CACHE[raw];
    if e.layout.is_none() {
        // One test for a miss and the NOP group.
        if usize::from(e.key) <= WIDE_NOP
            && (e.key == 0 || p.extensions_1 & FORCE_RESERVED_NOP != 0)
        {
            return None;
        }
        e = &CACHE[(usize::from(e.key) + usize::from(mr >> 3)) & (CAPACITY - 1)];
    }
    let layout = e.layout?;
    if e.flow != Flow::Next
        || e.prefixes & APART != 0 && (raw == 0x90 && rex & 1 != 0 || raw == 0x8d && mr >= 0xc0)
    {
        return None;
    }
    let width = e.widths[if rex & 8 != 0 { 1 } else { 2 }];
    let no_base = mr & 0xc7 == 4 && w[(at + 2) & 15] & 7 == 5;
    let address = usize::from(ADDRESS[usize::from(mr)]) + 4 * usize::from(no_base);
    let full = at + 1 + width.tail() + if layout.modrm() { address } else { 0 };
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
    Some((head, rex, mr))
}

/// An x87 head in a complete long-mode window without an operand-size
/// override, which the plain heads leave to their callers, with the REX
/// byte or zero, the ModRM byte and the length, as `plain_record` gives
/// them. The cache entries of the escapes are misses.
#[inline(always)]
pub(in crate::read) fn x87_record<T>(
    p: &Profile,
    w: &[u8; 16],
    finish: impl FnOnce(Head, u8, u8, usize) -> T,
) -> Option<T> {
    debug_assert_eq!(p.mode, 64);
    let is_rex = w[0] & 0xf0 == 0x40;
    let at = usize::from(is_rex);
    if w[at] & 0xf8 != 0xd8 || p.extensions_1 & KNC != 0 {
        return None;
    }
    let rex = if is_rex { w[0] } else { 0 };
    let x = u64::from_le_bytes(*w[at..].first_chunk().unwrap());
    let (h, len) = legacy::x87_long(p, w, rex, at, x)?;
    Some(finish(h, rex, (x >> 8) as u8, len))
}

/// The length of a plain head of one opcode byte without REX.W, from the
/// opcode and the byte after it: the opcode, its ModRM with any SIB and
/// displacement, and its immediate and relative bytes, as `recognize`
/// measures them, or anything where the cache has no head. A SIB without a
/// base adds its disp32 apart, and REX.W the imm64 of a MOV to a register,
/// the only head whose length REX.W changes. By the two bytes as a
/// little-endian word, so that the length is one read from the bytes the
/// REX test chooses, rather than a read of the entry, then its tail and the
/// ModRM table. A `static` rather than a constant, unlike the smaller
/// tables here: a constant was copied into each crate whose code inlines
/// the head, 64 KB each time.
/// Marks a `SHORT_LENGTHS` entry whose length can grow by four bytes:
/// a ModRM head with a SIB under mod 00 (`mr & 0xc7 == 4`), or a MOV to
/// a register (`B8..BF`) under REX.W. Testing this sign bit replaces both
/// checks and the `modrm` test on the plain path.
const COLD_LEN: u8 = 0x80;

static SHORT_LENGTHS: [u8; 65536] = {
    let mut t = [0; 65536];
    let mut op = 0;
    while op < 256 {
        let first = CACHE[op];
        let mut mr = 0;
        while mr < 256 {
            let e = if first.layout.is_some() || first.key == 0 {
                first
            } else {
                CACHE[(first.key as usize + (mr >> 3)) & (CAPACITY - 1)]
            };
            if let Some(layout) = e.layout {
                let address = if layout.modrm() { ADDRESS[mr] } else { 0 };
                let len = 1 + e.widths[0].tail() as u8 + address;
                let cold = layout.modrm() && mr & 0xc7 == 4 || op & 0xf8 == 0xb8;
                assert!(len < COLD_LEN);
                t[mr << 8 | op] = len | if cold { COLD_LEN } else { 0 };
                let wide = e.widths[1].tail() - e.widths[0].tail();
                assert!(wide == if op & 0xf8 == 0xb8 { 4 } else { 0 });
            }
            mr += 1;
        }
        op += 1;
    }
    t
};

/// By a first byte: the byte if it is a REX prefix, `VECTOR` for a VEX
/// or EVEX lead, or zero. The plain head takes its REX byte and its test
/// for the vector leads from the same entry.
const LEADS: &[u8; 256] = &{
    let mut t = [0; 256];
    let mut b = 0x40;
    while b < 0x50 {
        t[b] = b as u8;
        b += 1;
    }
    t[0x62] = VECTOR;
    t[0xc4] = VECTOR;
    t[0xc5] = VECTOR;
    // A lead 66 leaves with them: its entry is a miss, and the vector and
    // operand-size heads after the plain head read it.
    t[0x66] = VECTOR;
    t
};
/// A VEX or EVEX lead in `LEADS`. Its cache entry is a miss, so that a
/// plain head never takes it for a REX byte.
const VECTOR: u8 = 0x80;

/// By the opcode byte after a lead 66 and an optional REX byte: nonzero
/// where every head of the byte, each member of a group, reads with the
/// override as `recognize` reads it, at the length it has without the
/// override, so that `SHORT_LENGTHS` measures it: a plain head of the next
/// instruction (`Flow::Next`) whose tail the override leaves. The escape,
/// misses and branches are zero, and so are opcodes with an immediate of
/// the operand size, whose tail the override shortens.
const OPSIZE_HEADS: &[u8; 256] = &{
    let mut t = [0; 256];
    let mut op = 0;
    while op < 256 {
        let first = CACHE[op];
        let (base, count) = if first.layout.is_some() {
            (op, 1)
        } else if first.key as usize > WIDE_NOP {
            (first.key as usize, GROUP)
        } else {
            (0, 0)
        };
        let mut ok = count != 0 && op != 0x0f;
        let mut g = 0;
        while g < count {
            let e = CACHE[base + g];
            if e.layout.is_some()
                && (!matches!(e.flow, Flow::Next) || e.widths[2].tail() != e.widths[0].tail())
            {
                ok = false;
            }
            g += 1;
        }
        t[op] = ok as u8;
        op += 1;
    }
    t
};

/// `recognize` without an operand-size override in a complete window,
/// which no field can be missing from. The opcode and the bytes after it
/// are chosen by the REX test between the window's first word and the
/// same word from its second byte, not read at the position the test
/// gives: the next instruction's start waits on this chain, and a select
/// is shorter than a dependent read. A head of one opcode byte takes its
/// length from one read by the two bytes the test chooses; the escape
/// stays a branch to a separate path, off the chain where it predicts.
///
/// `OPSIZE`, for the record cursor, also reads two kinds of heads that its
/// callers would otherwise leave to the out-of-line readers, behind the
/// lead table's exit that the plain path already takes: a lead 66 before a
/// plain head that `OPSIZE_HEADS` admits, which joins the heads without it
/// before the reads by the opcode, and alignment padding with 66.
#[inline(always)]
fn recognize_full<T, const OPSIZE: bool>(
    p: &Profile,
    w: &[u8; 16],
    finish: impl FnOnce(Head, u8, u8, usize) -> T,
) -> Result<Option<T>> {
    // The REX byte from a table: a select between the byte and zero
    // became a branch on the REX test, which the large streams mispredict.
    // A VEX or EVEX lead leaves before the words are read, so that the
    // vector heads after it read their bytes themselves rather than take
    // them from the words, which kept them across the vector readers.
    let b0 = w[0];
    let rex = LEADS[usize::from(b0)];
    let (x, at, rex, variant, wide) = 'plain: {
        if rex & VECTOR != 0 {
            if OPSIZE && b0 == 0x66 {
                // A lead 66 before an optional REX byte and an opcode byte
                // whose heads the override leaves as long: the values
                // below, one byte on, with the operand size's widths. The
                // two paths meet before the reads by the opcode, with four
                // values; as a separate head with its own record fill, the
                // cursor's loop spilled the plain heads' length and window.
                core::hint::cold_path();
                let b1 = w[1];
                let is_rex = b1 & 0xf0 == 0x40;
                let rex = if is_rex { b1 } else { 0 };
                let w1 = u64::from_le_bytes(*w[1..].first_chunk().unwrap());
                let w2 = u64::from_le_bytes(*w[2..].first_chunk().unwrap());
                let x = core::hint::select_unpredictable(is_rex, w2, w1);
                if OPSIZE_HEADS[usize::from(x as u8)] == 0 {
                    // Alignment padding, 66 bytes and 2E before 0F 1F /0.
                    // Other heads, the SSE records with a lead 66 among
                    // them, leave at once for the vector heads.
                    if (matches!(b1, 0x66 | 0x2e) || x as u16 == 0x1f0f)
                        && let Some((h, rex, mr)) = alignment_full(p, w)
                    {
                        return Ok(Some(finish(h, rex, mr, usize::from(h.len))));
                    }
                    return Ok(None);
                }
                let variant = if b1 & 0xf8 == 0x48 { 1 } else { 2 };
                break 'plain (x, 1 + usize::from(is_rex), rex, variant, variant == 1);
            }
            return Ok(None);
        }
        let w0 = u64::from_le_bytes(*w.first_chunk().unwrap());
        let w1 = u64::from_le_bytes(*w[1..].first_chunk().unwrap());
        let is_rex = b0 & 0xf0 == 0x40;
        let x = core::hint::select_unpredictable(is_rex, w1, w0);
        // REX.W by a compare of the first byte rather than from the table
        // entry, whose read would come before the width's on the length's
        // chain.
        let wide = b0 & 0xf8 == 0x48;
        let at = usize::from(is_rex);
        if x as u8 == 0x0f {
            // Off the plain heads' path, so that the compiler keeps the
            // branch.
            core::hint::cold_path();
            return escaped(p, w, rex, usize::from(wide), at + 1, x >> 8, finish);
        }
        (x, at, rex, usize::from(wide), wide)
    };
    // With a lead 66, REX.W from the width's variant, so that the paths
    // meet with one value fewer.
    let wide = if OPSIZE { variant == 1 } else { wide };
    // The opcode in the low byte, then ModRM.
    let raw = usize::from(x as u8);
    let mr = (x >> 8) as u8;
    // One read by the opcode and the byte after it, while the entry is read
    // for the form: the next start waits on this read alone.
    let short = SHORT_LENGTHS[x as u16 as usize];
    let first = &CACHE[raw];
    let mut e = first;
    if first.layout.is_none() {
        // One test for a miss and the NOP group.
        if usize::from(first.key) <= WIDE_NOP
            && (first.key == 0 || p.extensions_1 & FORCE_RESERVED_NOP != 0)
        {
            return Ok(None);
        }
        let g = mr >> 3;
        e = &CACHE[(usize::from(first.key) + usize::from(g)) & (CAPACITY - 1)];
    }
    let Some(layout) = e.layout else {
        return Ok(None);
    };
    // The 90h alias with REX.B and LEA with a register operand, behind one
    // test of the entry.
    if e.prefixes & APART != 0 && (raw == 0x90 && rex & 1 != 0 || raw == 0x8d && mr >= 0xc0) {
        return Ok(None);
    }
    let width = e.widths[if OPSIZE { variant } else { usize::from(wide) }];
    let mut full = at + usize::from(short);
    // A SIB without a base and its disp32, and the imm64 of a MOV with
    // REX.W, apart from the table, behind the entry's sign bit.
    if (short as i8) < 0 {
        core::hint::cold_path();
        full -= usize::from(COLD_LEN);
        let extra = if raw & 0xf8 == 0xb8 {
            wide
        } else {
            ((x >> 16) as u8) & 7 == 5
        };
        if extra {
            full += 4;
        }
    }
    debug_assert_eq!(
        full,
        at + 1
            + width.tail()
            + if layout.modrm() {
                let no_base = mr & 0xc7 == 4 && w[(at + 2) & 15] & 7 == 5;
                usize::from(ADDRESS[usize::from(mr)]) + 4 * usize::from(no_base)
            } else {
                0
            }
    );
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
    Ok(Some(finish(head, rex, mr, full)))
}

/// By the second opcode byte of a 0F escape: `1 + tail`, with bit 7 set
/// when the opcode has a ModRM byte. Every 0F plain entry has equal tails
/// under REX.W and across group members, so length calculation does not
/// wait on `CACHE[0x100 | op]`.
const ESCAPED_MODRM: u8 = 0x80;
const ESCAPED_HEAD: &[u8; 256] = &{
    let mut t = [0u8; 256];
    let mut op = 0;
    while op < 256 {
        let first = CACHE[0x100 | op];
        assert!(first.prefixes & UNEVEN == 0);
        if let Some(layout) = first.layout {
            let tail = first.widths[0].tail();
            assert!(tail == first.widths[1].tail());
            t[op] = (1 + tail as u8) | if layout.modrm() { ESCAPED_MODRM } else { 0 };
        } else if first.key != 0 {
            let tail = first.widths[0].tail();
            assert!(tail == first.widths[1].tail());
            t[op] = (1 + tail as u8) | ESCAPED_MODRM;
        }
        op += 1;
    }
    t
};

/// `recognize_full` after the 0F escape at `at - 1`, with `y` holding the
/// bytes from the opcode on.
#[inline(always)]
fn escaped<T>(
    p: &Profile,
    _w: &[u8; 16],
    rex: u8,
    wide: usize,
    at: usize,
    y: u64,
    finish: impl FnOnce(Head, u8, u8, usize) -> T,
) -> Result<Option<T>> {
    let op = usize::from(y as u8);
    let raw = 0x100 | op;
    let mr = (y >> 8) as u8;
    // Measure the head in parallel with the cache read, from the 256-byte
    // escape table and the ModRM+SIB table indexed directly from `y`.
    let info = ESCAPED_HEAD[op];
    let addr = usize::from(lengths::ADDRESS_SIB[(y >> 8) as usize & 0x7ff]);
    let full =
        at + usize::from(info & 15) + core::hint::select_unpredictable((info as i8) < 0, addr, 0);
    let first = &CACHE[raw];
    let (e, layout) = match first.layout {
        Some(layout) => (first, layout),
        None => {
            // One test for a miss and the NOP group.
            if usize::from(first.key) <= WIDE_NOP
                && (first.key == 0 || p.extensions_1 & FORCE_RESERVED_NOP != 0)
            {
                return Ok(None);
            }
            let g = (mr >> 3) & 7;
            let m = &CACHE[(usize::from(first.key) + usize::from(g)) & (CAPACITY - 1)];
            let Some(layout) = m.layout else {
                return Ok(None);
            };
            (m, layout)
        }
    };
    debug_assert_eq!(
        full,
        at + 1
            + e.widths[wide].tail()
            + if layout.modrm() {
                let no_base = mr & 0xc7 == 4 && _w[(at + 2) & 15] & 7 == 5;
                usize::from(ADDRESS[usize::from(mr)]) + 4 * usize::from(no_base)
            } else {
                0
            }
    );
    debug_assert!(e.prefixes & APART == 0);
    let width = e.widths[wide];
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
    Ok(Some(finish(head, rex, mr, full)))
}

/// `recognize` with or without a leading operand-size override.
#[inline(always)]
fn recognize_any<T, const FULL: bool>(
    p: &Profile,
    w: Window<'_, FULL>,
    finish: impl FnOnce(Head, u8, u8) -> T,
) -> Result<Option<T>> {
    if w.get(0) == Some(0x66) {
        recognize::<_, FULL, true>(p, w, finish)
    } else {
        recognize::<_, FULL, false>(p, w, finish)
    }
}

/// Long-mode plain recognition. `OS` states whether the head starts with
/// an operand-size override; without it, a leading 66 returns None.
#[inline(always)]
fn recognize<T, const FULL: bool, const OS: bool>(
    p: &Profile,
    w: Window<'_, FULL>,
    finish: impl FnOnce(Head, u8, u8) -> T,
) -> Result<Option<T>> {
    let first = w.next(0)?;
    // Without OS a lead 66 is read as the opcode, whose entry is a miss.
    if OS && first != 0x66 {
        return Ok(None);
    }
    let os = OS;
    let mut at = usize::from(os);
    let b = if os { w.next(at)? } else { first };
    // The opcode's position follows the REX test itself, not the REX
    // value: the next instruction waits on this chain.
    let is_rex = b & 0xf0 == 0x40;
    let rex = if is_rex { b } else { 0 };
    at += usize::from(is_rex);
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
    let mut end = at + 1;
    // Zero padding reads as a ModRM of zero and a SIB without a base.
    let mr = w.at(end);
    let mut e = &CACHE[raw];
    if e.layout.is_none() {
        // One test for a miss and the NOP group.
        if usize::from(e.key) <= WIDE_NOP
            && (e.key == 0 || p.extensions_1 & FORCE_RESERVED_NOP != 0)
        {
            return Ok(None);
        }
        w.next(end)?;
        let g = mr >> 3;
        e = &CACHE[(usize::from(e.key) + usize::from(g)) & (CAPACITY - 1)];
    }
    let Some(layout) = e.layout else {
        return Ok(None);
    };
    if os && e.flow != Flow::Next {
        return Ok(None);
    }
    // The 90h alias with REX.B and LEA with a register operand, behind one
    // test of the entry.
    if e.prefixes & APART != 0 && (raw == 0x90 && rex & 1 != 0 || raw == 0x8d && mr >= 0xc0) {
        return Ok(None);
    }
    // Calculate the possible address width independently of layout.
    // A missing ModRM contributes one required byte via ADDRESS[0].
    // Group forms already asked for a real ModRM above. The incomplete
    // path below handles missing SIBs before any displacement or tail.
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

// The full-window head reads what `recognize` reads, for every opcode and
// ModRM byte after each kind of lead, under the profiles that change it.
#[cfg(test)]
#[test]
fn full_heads_match_recognize() {
    let profiles = [
        DEFAULT,
        DEFAULT.with_extensions_1(FORCE_RESERVED_NOP),
        DEFAULT.with_options(NO_CMOV),
    ];
    let leads: [&[u8]; 8] = [
        &[],
        &[0x40],
        &[0x41],
        &[0x44],
        &[0x48],
        &[0x4c],
        &[0x4f],
        &[0x66],
    ];
    let key = |h: Head, rex: u8, mr: u8| {
        (
            h.code,
            h.len,
            h.offset,
            h.flow,
            h.layout,
            h.modifiers,
            rex,
            mr,
        )
    };
    let mut checked = 0;
    for p in profiles {
        for lead in leads {
            for escape in [false, true] {
                for op in 0..=255u8 {
                    for mr in 0..=255u8 {
                        for sib in [0x00, 0x25, 0xe5] {
                            let mut w = [0x90; 16];
                            let mut n = 0;
                            for &b in lead {
                                w[n] = b;
                                n += 1;
                            }
                            if escape {
                                w[n] = 0x0f;
                                n += 1;
                            }
                            w[n] = op;
                            w[n + 1] = mr;
                            w[n + 2] = sib;
                            w[n + 3] = 0x7f;
                            let want = recognize::<_, true, false>(&p, Window::full(&w, true), key);
                            if w[0] == 0x66 {
                                assert!(
                                    opsize_full(&p, &w).map(|(h, rex, mr)| key(h, rex, mr))
                                        == recognize::<_, true, true>(
                                            &p,
                                            Window::full(&w, true),
                                            key
                                        )
                                        .unwrap(),
                                    "{w:02x?}"
                                );
                            }
                            let got = recognize_full::<_, false>(&p, &w, |h, rex, mr, len| {
                                assert_eq!(len, usize::from(h.len));
                                key(h, rex, mr)
                            });
                            assert!(want == got, "{w:02x?}");
                            checked += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(checked, 3 * 8 * 2 * 256 * 256 * 3);
}

// The record cursor's head reads what `recognize` reads with the
// override after a lead 66, for every opcode and ModRM byte after the lead
// and each kind of REX byte, or leaves the head where the table of opcodes
// after the lead has no entry; alignment padding as `alignment_full` reads
// it; and without the lead the plain head.
#[cfg(test)]
#[test]
fn cursor_heads_match_recognize() {
    let profiles = [
        DEFAULT,
        DEFAULT.with_extensions_1(FORCE_RESERVED_NOP),
        DEFAULT.with_options(NO_CMOV),
        DEFAULT.with_options(NO_X87),
    ];
    let leads: [&[u8]; 14] = [
        &[],
        &[0x41],
        &[0x48],
        &[0x66],
        &[0x66, 0x40],
        &[0x66, 0x41],
        &[0x66, 0x44],
        &[0x66, 0x48],
        &[0x66, 0x4f],
        &[0x66, 0x66],
        &[0x66, 0x0f],
        &[0x66, 0x2e, 0x0f],
        &[0x66, 0x66, 0x2e, 0x0f],
        &[0x66, 0x41, 0x0f],
    ];
    let key = |h: Head, rex: u8, mr: u8| {
        (
            h.code,
            h.len,
            h.offset,
            h.flow,
            h.layout,
            h.modifiers,
            rex,
            mr,
        )
    };
    let (mut taken, mut left, mut padding) = (0, 0, 0);
    for p in profiles {
        for lead in leads {
            for op in 0..=255u8 {
                for mr in 0..=255u8 {
                    for sib in [0x00, 0x25, 0xe5] {
                        let mut w = [0x90; 16];
                        w[..lead.len()].copy_from_slice(lead);
                        let n = lead.len();
                        w[n] = op;
                        w[n + 1] = mr;
                        w[n + 2] = sib;
                        w[n + 3] = 0x7f;
                        let got = recognize_full::<_, true>(&p, &w, |h, rex, mr, len| {
                            assert_eq!(len, usize::from(h.len));
                            key(h, rex, mr)
                        })
                        .unwrap();
                        if w[0] != 0x66 {
                            let plain =
                                recognize_full::<_, false>(&p, &w, |h, rex, mr, _| key(h, rex, mr))
                                    .unwrap();
                            assert!(got == plain, "{w:02x?}");
                            continue;
                        }
                        let want =
                            recognize::<_, true, true>(&p, Window::full(&w, true), key).unwrap();
                        let at = 1 + usize::from(w[1] & 0xf0 == 0x40);
                        if want.is_some() && OPSIZE_HEADS[usize::from(w[at])] != 0 {
                            assert!(got == want, "{w:02x?}");
                            taken += 1;
                        } else if want.is_some() {
                            assert!(got.is_none(), "{w:02x?}");
                            left += 1;
                        } else {
                            let aligned =
                                alignment_full(&p, &w).map(|(h, rex, mr)| key(h, rex, mr));
                            assert!(got == aligned, "{w:02x?}");
                            padding += usize::from(aligned.is_some());
                        }
                    }
                }
            }
        }
    }
    assert!(
        taken > 1_000_000 && left > 100_000 && padding > 500,
        "{taken} {left} {padding}"
    );
}

// The lockable bits name the same forms as the recipes, for every key the
// plain cache can give a head.
#[cfg(test)]
#[test]
fn lockable_bits_match_the_recipes() {
    let mut lockable = 0;
    for e in CACHE.iter() {
        let Some(layout) = e.layout else { continue };
        let key = u32::from(e.key);
        let (op, g) = (forms::key(key), ((key >> 10) & 15) as u8);
        let want = op < 0x200
            && layout.rm_first()
            && recipe(op, g, 0).is_some_and(|(name, _)| forms::lockable(name));
        assert_eq!(memory_lock(key, layout, Some(&0)), want, "{op:x} {g}");
        assert!(!memory_lock(key, layout, Some(&0xc0)));
        lockable += usize::from(want);
    }
    assert!(lockable > 20, "{lockable}");
}
