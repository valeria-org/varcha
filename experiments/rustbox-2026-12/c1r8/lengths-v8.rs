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
/// `recognize` accepts the head with a memory operand.
const MEMORY: u8 = 32;
/// `recognize` accepts the head with a register operand, or, without
/// ModRM, whatever byte follows.
const REGISTER: u8 = 64;
/// REX.B makes the head one that `recognize` leaves to the general reader:
/// 90 only.
const NOT_REX_B: u8 = 128;

/// The head entry of a cache entry with REX.W `wide`, or zero for a miss.
const fn head(e: Entry, wide: usize) -> u8 {
    let Some(layout) = e.layout else {
        return 0;
    };
    let tail = e.widths[wide].tail() as u8;
    assert!(tail <= TAIL);
    tail | if layout.modrm() { MODRM } else { 0 } | MEMORY | REGISTER
}

/// By opcode below 200h, as `recognize` indexes the plain cache, then
/// ModRM.reg, then REX.W: what `recognize` decides from the cache entry or
/// its group member. 90 with REX.B and 8D with a register operand go to the
/// general reader there. 0F 1F, the NOP group, goes there where the profile
/// forces reserved NOPs, which the length scan does not read with this
/// table.
const HEADS: &[u8; 8192] = &{
    let mut t = [0; 8192];
    let mut raw = 0;
    while raw < 512 {
        let e = CACHE[raw];
        let mut g = 0;
        while g < 8 {
            let m = if e.layout.is_some() || e.key == 0 {
                e
            } else {
                // A group is selected by ModRM.reg.
                let m = CACHE[(e.key as usize + g) & (CAPACITY - 1)];
                assert!(m.layout.is_none() || m.layout.unwrap().modrm());
                m
            };
            let mut wide = 0;
            while wide < 2 {
                let mut h = head(m, wide);
                if raw == 0x8d {
                    h &= !REGISTER;
                }
                if raw == 0x90 && h != 0 {
                    h |= NOT_REX_B;
                }
                t[raw << 4 | g << 1 | wide] = h;
                wide += 1;
            }
            g += 1;
        }
        raw += 1;
    }
    // A lead 66 reads as its own opcode and must find no head.
    let mut g = 0;
    while g < 16 {
        assert!(t[0x66 << 4 | g] == 0);
        g += 1;
    }
    t
};

/// By ModRM: `MEMORY` or `REGISTER` for the operand it selects.
const OPERAND: &[u8; 256] = &{
    let mut t = [MEMORY; 256];
    let mut mr = 0xc0;
    while mr < 256 {
        t[mr] = REGISTER;
        mr += 1;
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
/// length and the test meet in one value, so that a caller's branch on it
/// waits for both and its chain keeps one register. The profile
/// must be neither Knights Corner nor force reserved NOPs. Without a
/// branch, so that two chains of it run without mispredictions between
/// them: the opcode, ModRM and SIB bytes are chosen among bytes at fixed
/// positions by the REX and escape tests, so that the next start waits on
/// one table read after the first byte.
#[inline(always)]
fn plain_len(w: &[u8; 16]) -> usize {
    let [b0, b1, b2, b3, b4, ..] = *w;
    let rex = b0 & 0xf0 == 0x40;
    // The bytes from the one after any REX byte.
    let c0 = select_unpredictable(rex, b1, b0);
    let c1 = select_unpredictable(rex, b2, b1);
    let c2 = select_unpredictable(rex, b3, b2);
    let c3 = select_unpredictable(rex, b4, b3);
    let escape = c0 == 0x0f;
    let wide = usize::from(b0 >> 3) & usize::from(rex);
    // The entry's index without and with the escape byte.
    let plain = usize::from(c0) << 4 | usize::from(c1 >> 2) & 14;
    let escaped = 1 << 12 | usize::from(c1) << 4 | usize::from(c2 >> 2) & 14;
    let h = HEADS[select_unpredictable(escape, escaped, plain) | wide];
    let mr = select_unpredictable(escape, c2, c1);
    let sib = select_unpredictable(escape, c3, c2);
    let address = ADDRESS_SIB[usize::from(mr) << 3 | usize::from(sib & 7)];
    let address = if h & MODRM != 0 { address } else { 0 };
    let rex_b = (b0 & 1) << 7 & u8::from(rex) << 7;
    let ok = h & OPERAND[usize::from(mr)] != 0 && h & rex_b == 0;
    let at = usize::from(rex) + usize::from(escape);
    let len = at + 1 + usize::from(address) + usize::from(h & TAIL);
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
            // The second chain's last offset.
            let end = (last - base).min(REACH - 16);
            let (mut oa, mut ob, mut n) = (0, ahead, 0);
            loop {
                let mut stalled = false;
                while oa < ahead {
                    let la = plain_len(window(block, oa));
                    let lb = plain_len(window(block, ob));
                    lens[n & (STEPS - 1)] = lb as u8;
                    offsets[n & (STEPS - 1)] = ob as u16;
                    map[ob & (REACH - 1)] = n as u8;
                    let step = lb | usize::from(lb == 0);
                    let go = ob + step <= end;
                    n += usize::from(go);
                    ob += if go { step } else { 0 };
                    // Unconditional, so that the length is complete before
                    // the test.
                    out[k] = la as u8;
                    k += 1;
                    oa += la;
                    if la == 0 {
                        stalled = true;
                        break;
                    }
                }
                if !stalled {
                    break;
                }
                // The general reader's step, outside the loop.
                let len = match exact(base + oa) {
                    Ok(len) => len,
                    Err(e) => return (k - 1, base + oa, Some(e)),
                };
                out[k - 1] = len as u8;
                oa += len;
            }
            loop {
                let j = usize::from(map[oa & (REACH - 1)]);
                if j < n && usize::from(offsets[j]) == oa {
                    // The first chain is on the second from here, up to
                    // the next head the second could not measure.
                    let mut i = j;
                    while i < n && lens[i & (STEPS - 1)] != 0 && k < out.len() {
                        out[k] = lens[i & (STEPS - 1)];
                        k += 1;
                        oa += usize::from(lens[i & (STEPS - 1)]);
                        i += 1;
                    }
                    if i == n || k == out.len() {
                        a = base + oa;
                        continue 'blocks;
                    }
                } else if oa >= ob || k == out.len() {
                    a = base + oa;
                    continue 'blocks;
                }
                // Below the second chain's frontier, so a complete window.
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
