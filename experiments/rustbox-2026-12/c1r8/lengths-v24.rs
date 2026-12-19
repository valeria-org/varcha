//! The length scan. In long mode a plain head's length comes from one
//! table entry per opcode, ModRM.reg and REX.W, built from the plain cache,
//! without a branch. Two chains of such lengths run together: one from the
//! true start, and one from a later position whose lengths are a guess
//! until the first chain lands on one of its starts. A length is a
//! function of the position alone, so from that start on the second
//! chain's lengths are those the first would have measured. Every head the
//! table cannot measure goes to the summary reader.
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
/// value, which tied the two chains of the scan together.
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
/// does not read with this table. One cache line per opcode.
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
    t
};

/// The ModRM byte's length with its SIB and displacement, by ModRM and the
/// low three bits of the next byte, as `recognize` adds them: a SIB
/// without a base under mod 00 adds a disp32.
const ADDRESS_SIB: &[u8; 2048] = &{
    let mut t = [0; 2048];
    let mut i = 0;
    while i < 2048 {
        let (mr, base) = (i >> 3, i & 7);
        t[i] = ADDRESS[mr] + if mr & 0xc7 == 4 && base == 5 { 4 } else { 0 };
        i += 1;
    }
    t
};

/// The length of the plain long-mode head without an operand-size override
/// at the start of `w`, or zero where `recognize` would not accept it. The
/// profile must be neither Knights Corner nor force reserved NOPs. Without
/// a branch, so that two chains of it run without mispredictions between
/// them, and with tables in place of tests, so that a step executes few
/// instructions.
#[inline(always)]
fn plain_len(w: &[u8; 16]) -> usize {
    let [b0, b1, b2, b3, b4, ..] = *w;
    // The bytes from the one after any REX byte, chosen rather than read
    // at a computed position: a dependent read costs several cycles of the
    // chain from one start to the next.
    let rex = b0 & 0xf0 == 0x40;
    let c0 = select_unpredictable(rex, b1, b0);
    let c1 = select_unpredictable(rex, b2, b1);
    let c2 = select_unpredictable(rex, b3, b2);
    let c3 = select_unpredictable(rex, b4, b3);
    let escape = c0 == 0x0f;
    let op = usize::from(select_unpredictable(escape, c1, c0));
    let mr = usize::from(select_unpredictable(escape, c2, c1));
    let sib = usize::from(select_unpredictable(escape, c3, c2));
    let lead = LEAD[usize::from(b0)];
    let index = select_unpredictable(escape, 1 << 14, 0)
        | op << 6
        | usize::from(lead & REX_W)
        | mr >> 3;
    let h = HEADS[index & (HEADS.len() - 1)];
    let address = usize::from(ADDRESS_SIB[mr << 3 | sib & 7]);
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
const AHEAD: usize = 288;
const MARGIN: usize = 24;
/// The fewest bytes ahead that start the other chains.
const NEAR: usize = 8;
/// A block's positions are offsets below `REACH` from its start, so that
/// they are distinct in the maps and every window of the block lies in an
/// array of `BLOCK` bytes. The other chains record one step per step of
/// the first, at most `AHEAD`.
const REACH: usize = 1024;
const BLOCK: usize = REACH + 16;
const STEPS: usize = 512;
const _: () = assert!(AHEAD < STEPS && 3 * AHEAD + 16 < REACH);

/// The steps of a speculative chain: the length, zero where the head reader
/// cannot measure the head, the offset, and by offset the step's index. An
/// index is taken from the map only when its step has that offset, so
/// stale entries need no clearing.
struct Trail {
    map: [u16; REACH],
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
        self.map[o & (REACH - 1)] = i as u16;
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

/// The window at `o` in a block. Offsets stay below `REACH`; the mask
/// lets the compiler see that.
#[inline(always)]
fn window(block: &[u8; BLOCK], o: usize) -> &[u8; 16] {
    block[o & (REACH - 1)..].first_chunk().unwrap()
}

/// The lengths a run of the summary reader takes, after a block in which
/// the head reader measured too few heads, before the next test.
const SERIAL: usize = 64;
/// How far ahead the second chain starts in a call's first block, which
/// also tests whether the input suits the chains.
const FIRST: usize = 48;

/// By the first byte: 1 where the long-mode table measures no head that
/// starts with it: prefixes, and VEX and EVEX leads.
pub(in crate::read) const UNMEASURED: &[u8; 256] = &by_byte!(|b| {
    let mut none = !is_rex(b) && b != 0x0f;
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

/// Lengths of consecutive instructions from `start` into `out`, by two
/// chains of `head`, which measures the head at the start of a complete
/// window or returns zero. Its lengths must be those of the summary reader
/// wherever they are not zero, and functions of the window alone. With
/// `padded`, they also stand for a zero-padded copy of an incomplete
/// window where the head lies within the input. `exact` measures one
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
    head: impl Fn(&[u8; 16]) -> usize,
    padded: bool,
    unmeasured: &[u8; 256],
    mut exact: impl FnMut(usize) -> Result<usize>,
    mut run: impl FnMut(usize, &mut [u8]) -> (usize, Option<Error>),
) -> (usize, usize, Option<Error>) {
    let (mut a, mut k) = (start, 0);
    let mut exact = |q| {
        // BUMP(5, 1)
        exact(q)
    };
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
        // measure, as vector code is. There the other chains mostly wait
        // for the first, and the summary reader alone is faster.
        let mut dense = false;
        let mut cap = FIRST;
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
                let stop = (k + SERIAL).min(out.len());
                let (count, error) = run(a, &mut out[k..stop]);
                let mut misses = 0;
                for &len in &out[k..k + count] {
                    misses += usize::from(unmeasured[usize::from(bytes[a])]);
                    a += usize::from(len);
                }
                k += count;
                // BUMP(7, count)
                if error.is_some() {
                    return (k, a, error);
                }
                if count == 0 {
                    break;
                }
                // Short instructions keep the summary reader's chain short,
                // and the other chains then only add work.
                let span: usize = out[k - count..k].iter().map(|&len| usize::from(len)).sum();
                dense = misses * 8 > count || span * 2 < count * 5;
                // A short block first, which costs little if the input is
                // still dense.
                cap = FIRST;
                continue;
            }
            let room = out.len() - k;
            let ahead = cap.min(last.saturating_sub(a) / 3).min(room.saturating_sub(1));
            cap = AHEAD;
            if ahead < NEAR {
                break;
            }
            let base = a;
            // BUMP(0, 1)
            let block = match bytes[base..].first_chunk() {
                Some(block) => block,
                None => {
                    let rest = &bytes[base..];
                    let pad = pad.get_or_insert([0; BLOCK]);
                    pad[..rest.len()].copy_from_slice(rest);
                    pad
                }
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
                    let la = head(window(block, oa));
                    dst[i] = la as u8;
                    oa += la;
                    if la == 0 {
                        stalled = true;
                        break;
                    }
                    ob = b.step(i, ob, head(window(block, ob)));
                    oc = c.step(i, oc, head(window(block, oc)));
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
                ob = b.step(i, ob, head(window(block, ob)));
                oc = c.step(i, oc, head(window(block, oc)));
                i += 1;
            }
            let first = k;
            // BUMP(1, i)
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
                    // BUMP(3, i - j)
                    // BUMP(4, 1)
                    out[k..k + i - j].copy_from_slice(&t.lens[j..i]);
                    k += i - j;
                    oa = usize::from(t.offsets[i - 1]) + usize::from(t.lens[i - 1]);
                    continue;
                }
                if oa >= ob.max(oc) {
                    break;
                }
                // A complete window: the first chain alone.
                // BUMP(2, 1)
                let l = head(window(block, oa));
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
            dense = misses * 8 > k - first || oa * 2 < (k - first) * 5;
        }
        // Too near the end, or too little room, for the second chain.
        while k < out.len() && a <= last {
            // BUMP(6, 1)
            let l = head(bytes[a..].first_chunk().unwrap());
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
    // Incomplete windows. A padded head reader reads a zero-padded copy, as
    // a short window reads past the input, and its length stands where the
    // head it measures lies within the input: the summary reader then
    // reads the same bytes and reports no missing field.
    while k < out.len() && a < bytes.len() {
        let rest = &bytes[a..];
        let l = if padded {
            let mut w = [0; 16];
            w[..rest.len().min(16)].copy_from_slice(&rest[..rest.len().min(16)]);
            head(&w)
        } else {
            0
        };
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

    // The table reproduces `recognize` for every opcode, prefix pattern,
    // ModRM byte and the SIB bases that decide a displacement.
    #[test]
    fn plain_len_matches_recognize() {
        let mut checked = 0;
        for lead in [None, Some(0x40), Some(0x41), Some(0x44), Some(0x48), Some(0x49), Some(0x4f), Some(0x66)] {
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
                        assert_eq!(table(&w), reference(&w), "{w:02x?}");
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
            assert_eq!(table(&w), reference(&w), "{w:02x?}");
        }
    }
}
