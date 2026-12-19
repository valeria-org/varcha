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

/// The tail of a head entry: its immediate and relative bytes.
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
/// By the first byte: 1 for 0F.
const ESCAPE: &[u8; 256] = &by_byte!(|b| (b == 0x0f) as u8);
/// By the first byte: the opcode's position without an escape after a
/// REX byte: 1 after a REX byte or 0F.
const OPCODE: &[u8; 256] = &by_byte!(|b| (is_rex(b) || b == 0x0f) as u8);
/// By the first byte: `REX_W` and `REX_B` for a REX byte's W and B bits.
const LEAD: &[u8; 256] = &by_byte!(|b| if is_rex(b) {
    (if b & 8 != 0 { REX_W } else { 0 }) | if b & 1 != 0 { REX_B } else { 0 }
} else {
    0
});
/// By the opcode byte: its row in `HEADS`.
const ROW: &[u16; 256] = &{
    let mut t = [0; 256];
    let mut b = 0;
    while b < 256 {
        t[b] = (b as u16) << 6;
        b += 1;
    }
    t
};
/// By the byte after the opcode: its top five bits, ModRM.mod and
/// ModRM.reg for a head with ModRM, at their place in a `HEADS` index.
const TOP: &[u8; 256] = &by_byte!(|b| b >> 3);

/// The head entry of a cache entry with REX.W `wide`, or zero for a miss.
const fn head(e: Entry, wide: usize) -> u8 {
    let Some(layout) = e.layout else {
        return 0;
    };
    let tail = e.widths[wide].tail() as u8;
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
            let mut h = head(m, wide);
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
    let [b0, b1, ..] = *w;
    let (b0, b1) = (u32::from(b0), u32::from(b1));
    // An escape after a REX byte. 0F is not a REX byte, so the two
    // escapes exclude each other. Computed in whole registers, so that no
    // flag waits on another chain's value.
    let rex = u32::from(b0 & 0xf0 == 0x40);
    let late = rex & u32::from(b1 == 0x0f);
    let escape = u32::from(b0 == 0x0f) | late;
    let at = (rex | escape) as usize + late as usize;
    let at = at & 3;
    let mr = usize::from(w[at + 1]);
    let lead = LEAD[b0 as usize];
    let index = (escape as usize) << 14
        | usize::from(w[at]) << 6
        | usize::from(lead & REX_W)
        | mr >> 3;
    let h = HEADS[index & (HEADS.len() - 1)];
    let address = usize::from(ADDRESS_SIB[mr << 3 | usize::from(w[at + 2] & 7)]);
    // The length without the tail is ready before the entry.
    let base = at + 1;
    let len = base + select_unpredictable(h & MODRM != 0, address, 0) + usize::from(h & TAIL);
    // Accepted, and not 90 with REX.B.
    let ok = h & (PLAIN | lead & REX_B) == PLAIN;
    select_unpredictable(ok, len, 0)
}

/// How far ahead of the true chain the second chain starts, at most.
const AHEAD: usize = 128;
/// The fewest bytes ahead that start a second chain.
const NEAR: usize = 16;
/// A block's positions are offsets below `REACH` from its start, so that
/// they are distinct in the map and every window of the block lies in an
/// array of `BLOCK` bytes. The second chain records one step per step of
/// the first, at most `AHEAD`.
const REACH: usize = 512;
const BLOCK: usize = REACH + 16;
const STEPS: usize = 256;
const _: () = assert!(AHEAD < STEPS && 2 * AHEAD + 16 < REACH);

/// The window at `o` in a block. Offsets stay below `REACH`; the mask
/// lets the compiler see that.
#[inline(always)]
fn window(block: &[u8; BLOCK], o: usize) -> &[u8; 16] {
    block[o & (REACH - 1)..].first_chunk().unwrap()
}

/// Lengths of consecutive long-mode instructions from `start` into `out`,
/// for a profile that is neither Knights Corner nor forces reserved NOPs.
/// `exact` measures one instruction at a position the table cannot, or
/// fails. Returns the count, the position after the last length and the
/// error that stopped the scan, if any.
#[inline(always)]
pub(in crate::read) fn scan_long(
    bytes: &[u8],
    start: usize,
    out: &mut [u8],
    mut exact: impl FnMut(usize) -> Result<usize>,
) -> (usize, usize, Option<Error>) {
    let (mut a, mut k) = (start, 0);
    // The last position with a complete window.
    let last = bytes.len().wrapping_sub(16);
    if bytes.len() >= 16 {
        // The second chain's steps: the length, zero where the table
        // cannot measure the head, the offset, and by offset the step's
        // index. An index is taken from the map only when its step has
        // that offset, so stale entries need no clearing.
        let mut map = [0u8; REACH];
        let mut offsets = [0u16; STEPS];
        let mut lens = [0u8; STEPS];
        // A copy of the input's last bytes, for a block that reaches past
        // its end. Positions past `last` are never measured by the table,
        // so the bytes after the copy are never read.
        let mut pad = [0u8; BLOCK];
        // Each block starts on the true chain at `a` with the second chain
        // `ahead` bytes later. In its first phase both chains step until
        // the first reaches the second's start, at most `ahead` steps, so
        // that phase needs no test of the room left in `out` and calls
        // nothing. The second chain steps over a head it cannot measure by
        // one byte. Then the first chain steps alone until it lands on a
        // start of the second, takes its lengths up to the next head it
        // could not measure, and continues, until it passes the second's
        // frontier.
        'blocks: loop {
            let room = out.len() - k;
            let ahead = AHEAD.min(last.saturating_sub(a) / 2).min(room.saturating_sub(1));
            if ahead < NEAR {
                break;
            }
            let base = a;
            let block = match bytes[base..].first_chunk() {
                Some(block) => block,
                None => {
                    let rest = &bytes[base..];
                    pad[..rest.len()].copy_from_slice(rest);
                    &pad
                }
            };
            // The last offset with a complete window in the block. The
            // second chain may step past it, and its steps there are never
            // taken.
            let end = (last - base).min(REACH - 16);
            let (mut oa, mut ob) = (0, ahead);
            // One step of each chain per index: the first chain's length
            // goes to `dst`, the second's to the trail.
            let dst = &mut out[k..];
            let mut i = 0;
            loop {
                let mut stalled = false;
                while oa < ahead {
                    // The first chain's step, then the second's. The test
                    // between them ends a block of code, so that the
                    // compiler keeps their registers apart.
                    let la = plain_len(window(block, oa));
                    dst[i] = la as u8;
                    oa += la;
                    if la == 0 {
                        stalled = true;
                        break;
                    }
                    let lb = plain_len(window(block, ob));
                    lens[i & (STEPS - 1)] = lb as u8;
                    offsets[i & (STEPS - 1)] = ob as u16;
                    map[ob & (REACH - 1)] = i as u8;
                    ob += lb | usize::from(lb == 0);
                    i += 1;
                }
                if !stalled {
                    break;
                }
                // The general reader's step, outside the loop, and the
                // second chain's step of the same index.
                let len = match exact(base + oa) {
                    Ok(len) => len,
                    Err(e) => return (k + i, base + oa, Some(e)),
                };
                dst[i] = len as u8;
                oa += len;
                let lb = plain_len(window(block, ob));
                lens[i & (STEPS - 1)] = lb as u8;
                offsets[i & (STEPS - 1)] = ob as u16;
                map[ob & (REACH - 1)] = i as u8;
                ob += lb | usize::from(lb == 0);
                i += 1;
            }
            k += i;
            let n = i;
            loop {
                if oa > end || k == out.len() {
                    a = base + oa;
                    continue 'blocks;
                }
                let j = usize::from(map[oa & (REACH - 1)]);
                if j < n && usize::from(offsets[j]) == oa {
                    // The first chain is on the second from here, up to
                    // the next head the second could not measure.
                    let mut i = j;
                    while i < n
                        && lens[i] != 0
                        && usize::from(offsets[i]) <= end
                        && k < out.len()
                    {
                        out[k] = lens[i];
                        k += 1;
                        oa += usize::from(lens[i]);
                        i += 1;
                    }
                    if i > j {
                        continue;
                    }
                } else if oa >= ob {
                    a = base + oa;
                    continue 'blocks;
                }
                // A complete window: the first chain alone.
                let l = plain_len(window(block, oa));
                let len = if l != 0 {
                    l
                } else {
                    match exact(base + oa) {
                        Ok(len) => len,
                        Err(e) => return (k, base + oa, Some(e)),
                    }
                };
                out[k] = len as u8;
                k += 1;
                oa += len;
            }
        }
        // Too near the end, or too little room, for the second chain.
        while k < out.len() && a <= last {
            let l = plain_len(bytes[a..].first_chunk().unwrap());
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
    // Incomplete windows. The table reads a zero-padded copy, as a short
    // window reads past the input, and its length stands where the head
    // it measures lies within the input: `recognize` then reads the same
    // bytes and reports no missing field.
    while k < out.len() && a < bytes.len() {
        let rest = &bytes[a..];
        let mut w = [0; 16];
        w[..rest.len().min(16)].copy_from_slice(&rest[..rest.len().min(16)]);
        let l = plain_len(&w);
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
