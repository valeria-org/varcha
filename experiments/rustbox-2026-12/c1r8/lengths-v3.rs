//! The length scan. In long mode a plain head's length comes from one
//! table entry per opcode, built from the plain cache, without a branch.
//! Two chains of such lengths run together: one from the true start and
//! one from a later position whose result is a guess until the first chain
//! lands on one of its starts. Lengths are a function of the position
//! alone, so from that start on the second chain's lengths are those the
//! first would have measured. Every head the table cannot measure goes to
//! the summary reader.
use super::*;

// A span holds in its low 32 bits the heads of an opcode that `recognize`
// accepts, one bit per member: ModRM.reg, plus 8 for a register operand,
// plus 16 for REX.B.

/// The head has a ModRM byte, with any SIB and displacement.
const MODRM: u32 = 32;
/// The immediate and relative bytes: four tails, by REX.W and then by
/// whether the member is in `ALT`.
const TAIL: u32 = 36;
/// The members that take the second pair of tails, by ModRM.reg: only the
/// TEST members of F6 and F7 have an immediate.
const ALT: u32 = 56;

/// The tails of a cache entry without and with REX.W.
const fn tails(e: Entry) -> u64 {
    e.widths[0].tail() as u64 | (e.widths[1].tail() as u64) << 4
}

/// `members` for each of the four combinations of a register operand and
/// REX.B, where `register` and `rex_b` allow them.
const fn spread(members: u64, register: bool, rex_b: bool) -> u64 {
    let mut out = members;
    if register {
        out |= members << 8;
    }
    if rex_b {
        out |= out << 16;
    }
    out
}

/// The span entry of `raw`, the opcode below 200h that `recognize` looks up
/// in the plain cache: which heads `recognize` accepts, whether they have
/// ModRM, and their tails. 90 with REX.B and 8D with a register operand go
/// to the general reader there, and 0F 1F, the NOP group, where the
/// profile forces reserved NOPs, which the length scan does not read here.
const fn span(raw: usize) -> u64 {
    let e = CACHE[raw];
    let (register, rex_b) = (raw != 0x8d, raw != 0x90);
    if let Some(layout) = e.layout {
        let modrm = if layout.modrm() { 1 << MODRM } else { 0 };
        return spread(0xff, register, rex_b) | modrm | tails(e) << TAIL;
    }
    if e.key == 0 {
        return 0;
    }
    let base = e.key as usize;
    let (mut members, mut alt) = (0, 0);
    let (mut main, mut other) = (u64::MAX, u64::MAX);
    let mut g = 0;
    while g < 8 {
        let m = CACHE[(base + g) & (CAPACITY - 1)];
        if let Some(layout) = m.layout {
            // A group is selected by ModRM.reg, so every member has ModRM.
            assert!(layout.modrm());
            let t = tails(m);
            members |= 1 << g;
            if main == u64::MAX || main == t {
                main = t;
            } else {
                // At most two kinds of tail in a group.
                assert!(other == u64::MAX || other == t);
                other = t;
                alt |= 1 << g;
            }
        }
        g += 1;
    }
    let other = if other == u64::MAX { 0 } else { other };
    spread(members, register, rex_b) | 1 << MODRM | (main | other << 8) << TAIL | alt << ALT
}

/// One span per opcode below 200h: the one-byte map, then map 0F.
const SPANS: &[u64; 512] = &{
    let mut t = [0; 512];
    let mut raw = 0;
    while raw < 512 {
        t[raw] = span(raw);
        raw += 1;
    }
    // A lead 66 reads as its own opcode and must find no head.
    assert!(t[0x66] == 0);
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
/// at the start of `w`, and whether `recognize` accepts it. The profile
/// must be neither Knights Corner nor force reserved NOPs. The bytes are
/// read from one word at fixed positions and selected without a branch, so
/// that two chains of it run without mispredictions between them.
#[inline(always)]
fn plain_len(w: &[u8; 16]) -> (usize, bool) {
    let word = u64::from_le_bytes(*w.first_chunk().unwrap());
    let b0 = word as u8;
    let rex = u32::from(b0 & 0xf0 == 0x40);
    // 0F is not a REX byte, so the two tests exclude each other.
    let escape = u32::from((word >> 8) as u8 == 0x0f) & rex | u32::from(b0 == 0x0f);
    let at = rex + escape;
    let x = word >> (8 * at);
    let s = SPANS[(escape as usize) << 8 | usize::from(x as u8)];
    let mr = (x >> 8) as u8;
    let g = u32::from(mr >> 3) & 7;
    let member = g + 8 * u32::from(mr >= 0xc0) + 16 * (u32::from(b0) & rex & 1);
    let wide = 4 * (u32::from(b0 >> 3) & rex);
    let alt = (s >> (ALT + g)) as u32 & 1;
    let tail = (s >> (TAIL + wide + 8 * alt)) as usize & 15;
    let address = usize::from(ADDRESS_SIB[usize::from(mr) << 3 | (x >> 16) as usize & 7]);
    let address = address & 0usize.wrapping_sub((s >> MODRM) as usize & 1);
    (at as usize + 1 + address + tail, (s >> member) & 1 != 0)
}

/// How far ahead of the true chain the second chain starts, at most.
const AHEAD: usize = 128;
/// The fewest bytes ahead that start a second chain.
const NEAR: usize = 16;
/// A block's positions stay below `REACH` bytes past its start, so that
/// they are distinct in the map. The second chain records at most
/// `AHEAD` steps, one per step of the first.
const REACH: usize = 512;
const STEPS: usize = 256;
const _: () = assert!(AHEAD < STEPS && 2 * AHEAD + 16 <= REACH);

/// The window at `q`.
#[inline(always)]
fn window(bytes: &[u8], q: usize) -> &[u8; 16] {
    bytes[q..].first_chunk().unwrap()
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
        // The second chain's steps: the length, the position's low bits,
        // and by position the step's index. Positions in a block are
        // distinct in their low nine bits, and an index is taken from the
        // map only when the step it names has that position, so stale
        // entries need no clearing.
        let mut map = [0u8; REACH];
        let mut offsets = [0u16; STEPS];
        let mut lens = [0u8; STEPS];
        // Each block starts on the true chain at `a` with the second chain
        // `ahead` bytes later. In its first phase both chains step until
        // the first reaches the second's start, at most `ahead` steps, so
        // that phase needs no test of the room left in `out` and calls
        // nothing. Then the first chain steps alone until it lands on a
        // start of the second, whose lengths it takes up to the second's
        // frontier, or passes that frontier.
        'blocks: loop {
            let room = out.len() - k;
            let ahead = AHEAD.min(last.saturating_sub(a) / 2).min(room.saturating_sub(1));
            if ahead < NEAR {
                break;
            }
            let limit = a + ahead;
            let end = last.min(a + REACH - 16);
            let mut b = limit;
            let mut n = 0;
            while a < limit {
                let mut plain = true;
                while a < limit {
                    let (la, oka) = plain_len(window(bytes, a));
                    let (lb, okb) = plain_len(window(bytes, b));
                    lens[n & (STEPS - 1)] = lb as u8;
                    offsets[n & (STEPS - 1)] = b as u16;
                    map[b & (REACH - 1)] = n as u8;
                    let go = okb & (b + lb <= end);
                    n += usize::from(go);
                    b += if go { lb } else { 0 };
                    plain = oka;
                    if !oka {
                        break;
                    }
                    out[k] = la as u8;
                    k += 1;
                    a += la;
                }
                // The general reader's step, outside the loop.
                if !plain {
                    let len = match exact(a) {
                        Ok(len) => len,
                        Err(e) => return (k, a, Some(e)),
                    };
                    out[k] = len as u8;
                    k += 1;
                    a += len;
                }
            }
            loop {
                let j = usize::from(map[a & (REACH - 1)]);
                if j < n && offsets[j] == a as u16 {
                    // The first chain is on the second from here.
                    let m = (n - j).min(out.len() - k);
                    out[k..k + m].copy_from_slice(&lens[j..j + m]);
                    k += m;
                    a = if j + m == n {
                        b
                    } else {
                        a + usize::from(offsets[j + m].wrapping_sub(a as u16))
                    };
                    continue 'blocks;
                }
                if a >= b || k == out.len() {
                    continue 'blocks;
                }
                let (l, ok) = plain_len(window(bytes, a));
                let len = if ok {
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
        // Too near the end, or too little room, for the second chain.
        while k < out.len() && a <= last {
            let (l, ok) = plain_len(window(bytes, a));
            let len = if ok {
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
    // Incomplete windows.
    while k < out.len() && a < bytes.len() {
        match exact(a) {
            Ok(len) => {
                out[k] = len as u8;
                k += 1;
                a += len;
            }
            Err(e) => return (k, a, Some(e)),
        }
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
        let (len, ok) = plain_len(w);
        ok.then_some(len)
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
