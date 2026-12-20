//! The length scan. Three chains of lengths run together: one from the
//! true start, and two from later positions whose lengths are a guess until
//! the first chain lands on one of their starts. A length is a function of
//! the position alone, so from that start on another chain's lengths are
//! those the first would have measured. The first chain waits on each of
//! its lengths, the others do not wait on it, so three heads are measured
//! in the time of one. In long mode a plain head's length comes from one
//! table entry by map, opcode, REX.W and ModRM.mod and ModRM.reg, built
//! from the plain cache, without a branch. Every head a chain cannot
//! measure goes to the summary reader.
use super::*;
use core::hint::select_unpredictable;

/// The bytes of a head entry's opcode, any escape before it, and its
/// immediate and relative bytes: the length without REX and ModRM.
const TAIL: u8 = 15;
/// The head has a ModRM byte, with any SIB and displacement.
const MODRM: u8 = 16;
/// `recognize` accepts the head.
const PLAIN: u8 = 32;
/// REX.B makes the head one that `recognize` leaves to the general reader:
/// 90 only. The same bit as `REX_B` in `LEAD`.
const NOT_REX_B: u8 = 64;

/// REX.W in `LEAD`, at its place in a `HEADS` index.
const REX_W: u8 = 32;
/// REX.B in `LEAD`, at the place of `NOT_REX_B` in a head entry.
const REX_B: u8 = NOT_REX_B;

/// A table by a byte. Each test of the head reads one, rather than setting
/// a flag in part of a register: such a write waits on the register's old
/// value, which tied the chains of the scan together.
macro_rules! by_byte {
    (|$b:ident| $e:expr) => {{
        let mut t = [0u8; 256];
        let mut i = 0;
        while i < 256 {
            let $b = i as u8;
            t[i] = $e;
            i += 1;
        }
        t
    }};
}
const fn is_rex(b: u8) -> bool {
    b & 0xf0 == 0x40
}
/// By the first byte: 1 for a REX byte.
const REX: &[u8; 256] = &by_byte!(|b| is_rex(b) as u8);
/// By the first byte: `REX_W` and `REX_B` for a REX byte's W and B bits.
const LEAD: &[u8; 256] = &by_byte!(|b| if is_rex(b) {
    (if b & 8 != 0 { REX_W } else { 0 }) | if b & 1 != 0 { REX_B } else { 0 }
} else {
    0
});

/// The head entry of a cache entry for an opcode of `bytes` bytes with
/// REX.W `wide`, or zero for a miss.
const fn head(e: Entry, bytes: u8, wide: usize) -> u8 {
    let Some(layout) = e.layout else {
        return 0;
    };
    let tail = bytes + e.widths[wide].tail() as u8;
    assert!(tail <= TAIL);
    tail | if layout.modrm() { MODRM } else { 0 } | PLAIN
}

/// By whether the opcode follows 0F, the opcode byte, REX.W and the top
/// five bits of the byte after the opcode (ModRM.mod and ModRM.reg for a
/// head with ModRM): what `recognize` decides from the cache entry of the
/// opcode below 200h or its group member. 90 with REX.B and 8D with a
/// register operand go to the general reader there. 0F 1F, the NOP group,
/// goes there where the profile forces reserved NOPs, which the length scan
/// does not read with this table. One cache line per opcode. The x87
/// escapes, whose cache entries are misses, have the length of a ModRM
/// head where their group is valid for every ModRM.rm, as their heads
/// (`x87_record`) measure them, and WAIT its byte.
const HEADS: &[u8; 32768] = &{
    let mut t = [0; 32768];
    let mut raw = 0;
    while raw < 512 {
        let e = CACHE[raw];
        let mut i = 0;
        while i < 64 {
            let (wide, top) = (i >> 5, i & 31);
            let (g, register) = (top & 7, top >= 24);
            let m = if e.layout.is_some() || e.key == 0 {
                e
            } else {
                // A group is selected by ModRM.reg.
                let m = CACHE[(e.key as usize + g) & (CAPACITY - 1)];
                assert!(m.layout.is_none() || m.layout.unwrap().modrm());
                m
            };
            let mut h = head(m, 1 + (raw >> 8) as u8, wide);
            if raw == 0x8d && register {
                h = 0;
            }
            if raw == 0x90 && h != 0 {
                h |= NOT_REX_B;
            }
            t[raw << 6 | i] = h;
            i += 1;
        }
        raw += 1;
    }
    // A lead 66 reads as its own opcode and must find no head.
    let mut i = 0;
    while i < 64 {
        assert!(t[0x66 << 6 | i] == 0);
        i += 1;
    }
    // The x87 escapes' groups measure the register forms with their memory
    // member's length; here every member is set apart.
    let mut op = 0xd8;
    while op < 0xe0 {
        let mut i = 0;
        while i < 64 {
            let top = i & 31;
            // ModRM.reg, and the register forms' groups above 7.
            let g = (top & 7) as u8 | if top >= 24 { 8 } else { 0 };
            let size = x87::size(32, op as u16, g, false);
            let mut valid = true;
            let mut rm = 0;
            while rm < 8 {
                valid &=
                    x87::form(op as u16, g, size, rm).is_ok() && !x87::historical(op as u16, g, rm);
                rm += 1;
            }
            t[op << 6 | i] = if valid { 1 | MODRM | PLAIN } else { 0 };
            i += 1;
        }
        op += 1;
    }
    // WAIT, whose cache entry is a miss too: one byte.
    assert!(CACHE[0x9b].key == 0 && CACHE[0x9b].layout.is_none());
    let mut i = 0;
    while i < 64 {
        t[0x9b << 6 | i] = 1 | PLAIN;
        i += 1;
    }
    t
};

/// The ModRM byte's length with its SIB and displacement, by the low three
/// bits of the next byte and ModRM, as `recognize` adds them: a SIB without
/// a base under mod 00 adds a disp32. The index is the two bytes after the
/// opcode, as they lie in a little-endian word, masked.
pub(super) const ADDRESS_SIB: &[u8; 2048] = &{
    let mut t = [0; 2048];
    let mut i = 0;
    while i < 2048 {
        let (mr, base) = (i & 255, i >> 8);
        t[i] = ADDRESS[mr] + if mr & 0xc7 == 4 && base == 5 { 4 } else { 0 };
        i += 1;
    }
    t
};

/// The length of the plain long-mode head without an operand-size override
/// at the start of `w`, or zero where `recognize` would not accept it. The
/// profile must be neither Knights Corner nor force reserved NOPs. Without
/// a branch, so that the chains run without mispredictions between them,
/// and with tables in place of most tests, so that a step executes few
/// instructions.
///
/// Its value is a function of the head's own bytes wherever it is not zero
/// and the head lies within the input: in a zero-padded copy of a short
/// input it is then the length that `recognize` measures in a short window,
/// which reads the same bytes and finds no field missing.
#[inline(always)]
fn plain_len(w: &[u8; 16]) -> usize {
    // The bytes from the first and from the second, as words. The bytes
    // from the one after any REX byte, then from the opcode, are chosen
    // between them rather than read at a computed position: a dependent
    // read costs several cycles of the chain from one start to the next.
    let w0 = u64::from_le_bytes(*w.first_chunk().unwrap());
    let w1 = u64::from_le_bytes(*w[1..].first_chunk().unwrap());
    let b0 = w0 as u8;
    let x = select_unpredictable(b0 & 0xf0 == 0x40, w1, w0);
    let escape = x as u8 == 0x0f;
    let y = select_unpredictable(escape, x >> 8, x);
    let lead = LEAD[usize::from(b0)];
    let index = select_unpredictable(escape, 1 << 14, 0)
        | (y as usize & 0xff) << 6
        | usize::from(lead & REX_W)
        | (y >> 11) as usize & 31;
    let h = HEADS[index & (HEADS.len() - 1)];
    let address = usize::from(ADDRESS_SIB[(y >> 8) as usize & 0x7ff]);
    let len = usize::from(REX[usize::from(b0)])
        + select_unpredictable(h & MODRM != 0, address, 0)
        + usize::from(h & TAIL);
    // Accepted, and not 90 with REX.B.
    let ok = h & (PLAIN | lead & REX_B) == PLAIN;
    select_unpredictable(ok, len, 0)
}

/// How far ahead of the true chain the second chain starts, at most. The
/// third starts twice as far, less `MARGIN`, so that the second chain's
/// last steps and the third's first ones overlap and meet.
const AHEAD: usize = 255;
const MARGIN: usize = 24;
/// The fewest bytes ahead that start the other chains.
const NEAR: usize = 8;
/// A block's positions are offsets below `REACH` from its start, so that
/// they are distinct in the maps and every window of the block lies in an
/// array of `BLOCK` bytes. The other chains record one step per step of
/// the first, at most `AHEAD`.
const REACH: usize = 1024;
const BLOCK: usize = REACH + 16;
const STEPS: usize = 256;
const _: () = assert!(AHEAD < STEPS && AHEAD <= u8::MAX as usize && 3 * AHEAD + 16 < REACH);

/// The steps of a speculative chain: the length, zero where the head reader
/// cannot measure the head, the offset, and by offset the step's index. An
/// index is taken from the map only when its step has that offset, so
/// stale entries need no clearing.
struct Trail {
    map: [u8; REACH],
    offsets: [u16; STEPS],
    lens: [u8; STEPS],
}

impl Trail {
    /// Record step `i` at offset `o` with length `len`, and return the
    /// next offset: one byte on where the head reader measured nothing.
    #[inline(always)]
    fn step(&mut self, i: usize, o: usize, len: usize) -> usize {
        self.lens[i & (STEPS - 1)] = len as u8;
        self.offsets[i & (STEPS - 1)] = o as u16;
        self.map[o & (REACH - 1)] = i as u8;
        o + (len | usize::from(len == 0))
    }

    /// The steps from offset `o` that the first chain can take, if the
    /// chain took a step there: up to the next head the head reader could
    /// not measure, the block's last complete window `end`, or `room`
    /// steps. Steps are in order of offset, so the run ends at the first
    /// that is not. Returns the first step and the end of the run.
    #[inline(always)]
    fn run(&self, n: usize, o: usize, end: usize, room: usize) -> Option<(usize, usize)> {
        let j = usize::from(self.map[o & (REACH - 1)]);
        if j >= n || usize::from(self.offsets[j]) != o {
            return None;
        }
        let stop = n.min(j + room);
        let mut i = j;
        while i < stop && self.lens[i] != 0 && usize::from(self.offsets[i]) <= end {
            i += 1;
        }
        Some((j, i))
    }
}

/// Copies the input's last bytes (`rest.len() < BLOCK`) into a zero-padded
/// block buffer without reserving a second by-value `[u8; BLOCK]` temporary
/// in `scan_chains`'s frame.
#[cold]
#[inline(never)]
fn pad_block<'a>(pad: &'a mut Option<[u8; BLOCK]>, rest: &[u8]) -> &'a [u8; BLOCK] {
    let buf = pad.get_or_insert_with(|| [0; BLOCK]);
    buf[..rest.len()].copy_from_slice(rest);
    buf
}

/// A block's positions are offsets below `REACH` from its start, and the
/// window at `o` lies in `[u8; BLOCK]`. Offsets stay below `REACH`; the mask
/// lets the compiler see that.
#[inline(always)]
fn window(block: &[u8; BLOCK], o: usize) -> &[u8; 16] {
    block[o & (REACH - 1)..].first_chunk().unwrap()
}

/// The lengths a run of the summary reader takes, after a block in which
/// the head reader measured too few heads, before the next test.
const SERIAL: usize = 64;
/// The lengths of a call's first run of the summary reader, which tests
/// whether the input suits the chains.
const PROBE: usize = 16;
/// How far ahead the second chain starts in the first block after a run of
/// the summary reader, which also tests the input.
const FIRST: usize = 48;

/// By the first byte: 1 where no long-mode head reader measures a head that
/// starts with it: prefixes other than the mandatory selectors of vector
/// heads, which the vector readers measure with VEX and EVEX.
pub(in crate::read) const UNMEASURED: &[u8; 256] = &by_byte!(|b| {
    let mut none = !is_rex(b) && !matches!(b, 0x0f | 0x66 | 0xf2 | 0xf3 | 0xc4 | 0xc5 | 0x62);
    let mut i = 0;
    while i < 64 {
        none &= HEADS[(b as usize) << 6 | i] == 0;
        i += 1;
    }
    none as u8
});

/// The long-mode table as a head reader for `scan_chains`.
#[inline(always)]
pub(in crate::read) fn long_head(w: &[u8; 16]) -> usize {
    plain_len(w)
}

/// A head reader for `scan_chains`: the length of the head at the start of
/// a complete window, or zero.
pub(in crate::read) trait Heads {
    /// Inline, for the chains' steps.
    fn len(&self, w: &[u8; 16]) -> usize;
    /// Out of line, for the first chain's steps alone.
    #[inline(never)]
    fn len_alone(&self, w: &[u8; 16]) -> usize {
        self.len(w)
    }
    /// Whether instructions shorter than two and a half bytes on average
    /// leave an input to the summary reader: true for a head reader that
    /// costs little beside the chains' steps.
    fn short_dense(&self) -> bool {
        true
    }
}

/// Lengths of consecutive instructions from `start` into `out`, by three
/// chains of `head`. Its lengths must be those of the summary reader
/// wherever they are not zero, and functions of the window alone. So must
/// those of `padded`, which reads a zero-padded copy of an incomplete
/// window, wherever the head lies within the input. `exact` measures one
/// instruction where `head` cannot, as the summary reader, or fails, and
/// `run` writes as many lengths as fit in its slice from a position, as the
/// summary reader, and returns their count and any error after them.
/// `unmeasured` marks the first bytes of heads that `head` never measures.
/// Returns the count, the position after the last length and the error that
/// stopped the scan, if any.
#[allow(clippy::too_many_arguments)]
#[inline(always)]
pub(in crate::read) fn scan_chains(
    bytes: &[u8],
    start: usize,
    out: &mut [u8],
    head: &impl Heads,
    padded: impl Fn(&[u8; 16]) -> usize,
    unmeasured: &[u8; 256],
    mut exact: impl FnMut(usize) -> Result<usize>,
    mut run: impl FnMut(usize, &mut [u8]) -> (usize, Option<Error>),
) -> (usize, usize, Option<Error>) {
    let (mut a, mut k) = (start, 0);
    // The last position with a complete window.
    let last = bytes.len().wrapping_sub(16);
    if bytes.len() >= 16 && out.len() > NEAR {
        let mut trails = [
            Trail {
                map: [0; REACH],
                offsets: [0; STEPS],
                lens: [0; STEPS],
            },
            Trail {
                map: [0; REACH],
                offsets: [0; STEPS],
                lens: [0; STEPS],
            },
        ];
        // A copy of the input's last bytes, for a block that reaches past
        // its end. Positions past `last` are never measured by the head
        // reader, so the bytes after the copy are never read.
        let mut pad = None;
        // Whether the input is dense in heads the head reader cannot
        // measure. There the other chains mostly wait for the first, and the
        // summary reader alone is faster. The first run of the summary
        // reader is short: it tests whether the other chains are worth
        // starting.
        let mut dense = true;
        let mut serial = PROBE;
        let mut cap = AHEAD;
        // Each block starts on the true chain at `a`, with the second chain
        // `ahead` bytes later and the third about as far again. In its
        // first phase the three chains step until the first reaches the
        // second's start, at most `ahead` steps, so that phase needs no
        // test of the room left in `out` and calls nothing. The other
        // chains step over a head they cannot measure by one byte. Then the
        // first chain steps alone until it lands on a start of another,
        // takes its lengths up to the next head it could not measure, and
        // continues, until it passes the third chain's frontier.
        loop {
            if dense {
                // A run of the summary reader, counting the heads it reads
                // that the head reader could not.
                let stop = (k + serial).min(out.len());
                serial = SERIAL;
                let (count, error) = run(a, &mut out[k..stop]);
                let mut misses = 0;
                for &len in &out[k..k + count] {
                    misses += usize::from(unmeasured[usize::from(bytes[a])]);
                    a += usize::from(len);
                }
                k += count;
                if error.is_some() {
                    return (k, a, error);
                }
                if count == 0 {
                    break;
                }
                // Short instructions keep the summary reader's chain short,
                // and the other chains then only add work.
                let span: usize = out[k - count..k].iter().map(|&len| usize::from(len)).sum();
                dense = misses * 8 > count || head.short_dense() && span * 2 < count * 5;
                // A short block first, which costs little if the input is
                // still dense.
                cap = FIRST;
                continue;
            }
            let room = out.len() - k;
            let ahead = cap
                .min(last.saturating_sub(a) / 3)
                .min(room.saturating_sub(1));
            cap = AHEAD;
            if ahead < NEAR {
                break;
            }
            let base = a;
            let block = match bytes[base..].first_chunk() {
                Some(block) => block,
                None => pad_block(&mut pad, &bytes[base..]),
            };
            // The last offset with a complete window in the block. The
            // other chains may step past it, and their steps there are
            // never taken.
            let end = (last - base).min(REACH - 16);
            let (mut oa, mut ob, mut oc) = (0, ahead, 2 * ahead - MARGIN.min(ahead / 2));
            // Heads the head reader could not measure on the first chain.
            let mut misses = 0;
            // One step of each chain per index: the first chain's length
            // goes to `dst`, the others' to their trails.
            let dst = &mut out[k..];
            let [b, c] = &mut trails;
            let mut i = 0;
            loop {
                let mut stalled = false;
                while oa < ahead {
                    // The first chain's step, then the others'. The test
                    // between them ends a block of code, so that the
                    // compiler keeps their registers apart.
                    let la = head.len(window(block, oa));
                    dst[i] = la as u8;
                    oa += la;
                    if la == 0 {
                        stalled = true;
                        break;
                    }
                    ob = b.step(i, ob, head.len(window(block, ob)));
                    oc = c.step(i, oc, head.len(window(block, oc)));
                    i += 1;
                }
                if !stalled {
                    break;
                }
                // The summary reader's step, outside the loop, and the
                // other chains' steps of the same index.
                misses += 1;
                let len = match exact(base + oa) {
                    Ok(len) => len,
                    Err(e) => return (k + i, base + oa, Some(e)),
                };
                dst[i] = len as u8;
                oa += len;
                ob = b.step(i, ob, head.len_alone(window(block, ob)));
                oc = c.step(i, oc, head.len_alone(window(block, oc)));
                i += 1;
            }
            let first = k;
            k += i;
            let n = i;
            loop {
                if oa > end || k == out.len() {
                    break;
                }
                let trail = match b.run(n, oa, end, out.len() - k) {
                    Some((j, i)) if i > j => Some((&*b, j, i)),
                    _ => match c.run(n, oa, end, out.len() - k) {
                        Some((j, i)) if i > j => Some((&*c, j, i)),
                        _ => None,
                    },
                };
                if let Some((t, j, i)) = trail {
                    // The first chain is on another from here.
                    out[k..k + i - j].copy_from_slice(&t.lens[j..i]);
                    k += i - j;
                    oa = usize::from(t.offsets[i - 1]) + usize::from(t.lens[i - 1]);
                    continue;
                }
                if oa >= ob.max(oc) {
                    break;
                }
                // A complete window: the first chain alone.
                let l = head.len_alone(window(block, oa));
                let len = if l != 0 {
                    l
                } else {
                    misses += 1;
                    match exact(base + oa) {
                        Ok(len) => len,
                        Err(e) => return (k, base + oa, Some(e)),
                    }
                };
                out[k] = len as u8;
                k += 1;
                oa += len;
            }
            a = base + oa;
            dense = misses * 8 > k - first || head.short_dense() && oa * 2 < (k - first) * 5;
        }
        // Too near the end, or too little room, for the other chains.
        while k < out.len() && a <= last {
            let l = head.len_alone(bytes[a..].first_chunk().unwrap());
            let len = if l != 0 {
                l
            } else {
                match exact(a) {
                    Ok(len) => len,
                    Err(e) => return (k, a, Some(e)),
                }
            };
            out[k] = len as u8;
            k += 1;
            a += len;
        }
    }
    // Incomplete windows, through a zero-padded copy.
    while k < out.len() && a < bytes.len() {
        let rest = &bytes[a..];
        let mut w = [0; 16];
        w[..rest.len().min(16)].copy_from_slice(&rest[..rest.len().min(16)]);
        let l = padded(&w);
        let len = if l != 0 && l <= rest.len() {
            l
        } else {
            match exact(a) {
                Ok(len) => len,
                Err(e) => return (k, a, Some(e)),
            }
        };
        out[k] = len as u8;
        k += 1;
        a += len;
    }
    (k, a, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(w: &[u8; 16]) -> Option<usize> {
        recognize::<_, true, false>(&crate::DEFAULT, Window::full(w, true), |h, _, _| {
            usize::from(h.len)
        })
        .unwrap()
    }

    fn table(w: &[u8; 16]) -> Option<usize> {
        Some(plain_len(w)).filter(|&len| len != 0)
    }

    /// The table's length against `recognize`, or for an x87 escape,
    /// which `recognize` leaves to the general reader, against its head
    /// (`x87_record`): the table measures the groups valid for every
    /// ModRM.rm and leaves the others to the summary reader.
    fn check(w: &[u8; 16]) -> bool {
        let at = usize::from(w[0] & 0xf0 == 0x40);
        if w[at] == 0x9b {
            // WAIT, which the general reader reads.
            let general = crate::decode(crate::DEFAULT, w, 0, Default::default(), true);
            return table(w) == general.ok().map(|(i, _)| i.bytes.len());
        }
        if w[at] & 0xf8 != 0xd8 {
            return table(w) == reference(w);
        }
        let head = super::x87_record(&crate::DEFAULT, w, |_, _, _, len| len);
        assert!(head.is_some() || table(w).is_none(), "{w:02x?}");
        table(w).is_none() || table(w) == head
    }

    // The table reproduces `recognize` for every opcode, prefix pattern,
    // ModRM byte and the SIB bases that decide a displacement.
    #[test]
    fn plain_len_matches_recognize() {
        let mut checked = 0;
        for lead in [
            None,
            Some(0x40),
            Some(0x41),
            Some(0x44),
            Some(0x48),
            Some(0x49),
            Some(0x4f),
            Some(0x66),
        ] {
            for raw in 0..0x200usize {
                for mr in 0..=255u8 {
                    for sib in [0x00, 0x05, 0x24, 0x25, 0xfd] {
                        let mut w = [0x90u8; 16];
                        let mut at = 0;
                        if let Some(b) = lead {
                            w[at] = b;
                            at += 1;
                        }
                        if raw >= 0x100 {
                            w[at] = 0x0f;
                            at += 1;
                        }
                        w[at] = raw as u8;
                        w[at + 1] = mr;
                        w[at + 2] = sib;
                        assert!(check(&w), "{w:02x?}");
                        checked += 1;
                    }
                }
            }
        }
        assert!(checked > 1_000_000);
    }

    // Random windows, which also lead with other prefixes and REX pairs.
    #[test]
    fn plain_len_matches_recognize_on_random_windows() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..300_000 {
            let mut w = [0u8; 16];
            for b in &mut w {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *b = x as u8;
            }
            if x & 3 == 0 {
                w[0] = 0x40 | (w[0] & 15);
            }
            assert!(check(&w), "{w:02x?}");
        }
    }
}
