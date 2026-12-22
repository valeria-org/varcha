//! Legacy EVM bytecode and EOF v1 container generators.
use crate::rng::Rng;
use varcha::{Profile, State};

pub fn random(rng: &mut Rng) -> Vec<u8> {
    let len = if rng.chance(1, 6) {
        rng.range(0, 4)
    } else {
        rng.range(1, 40)
    };
    let mut b = vec![0u8; len];
    rng.fill(&mut b);
    b
}

pub fn structured(rng: &mut Rng) -> Vec<u8> {
    let mut out = Vec::with_capacity(40);
    match rng.below(10) {
        // PUSH0..PUSH32 with full, zero-high-limb, and truncated payloads.
        0..=3 => {
            let op = rng.range(0x5f, 0x7f) as u8;
            out.push(op);
            let width = (op - 0x5f) as usize;
            let take = if rng.chance(1, 4) && width > 0 {
                // Truncated trailing PUSH.
                rng.range(0, width - 1)
            } else {
                width
            };
            if take > 0 {
                if rng.chance(1, 2) && width > 16 {
                    // Zero-high-limb PUSH17..32 so Inst packs it inline too.
                    let pad = (width - 16).min(take);
                    out.resize(out.len() + pad, 0);
                    let rem = take - pad;
                    let start = out.len();
                    out.resize(start + rem, 0);
                    rng.fill(&mut out[start..]);
                } else {
                    let start = out.len();
                    out.resize(start + take, 0);
                    rng.fill(&mut out[start..]);
                }
            }
        }
        // Fork-gated opcodes (CLZ, TLOAD/TSTORE/MCOPY, BLOB*, PUSH0, BASEFEE, CHAINID, ...).
        4 => {
            let op = *rng.pick(&[
                0x1bu8, 0x1c, 0x1d, 0x1e, 0x3d, 0x3e, 0x3f, 0x44, 0x46, 0x47, 0x48, 0x49, 0x4a,
                0x5c, 0x5d, 0x5e, 0x5f, 0xf4, 0xf5, 0xfa, 0xfd, 0xfe, 0xff,
            ]);
            out.push(op);
        }
        // DUP1..16, SWAP1..16, LOG0..4, JUMP/JUMPI/JUMPDEST.
        5 => {
            let op = match rng.below(4) {
                0 => rng.range(0x80, 0x8f) as u8,
                1 => rng.range(0x90, 0x9f) as u8,
                2 => rng.range(0xa0, 0xa4) as u8,
                _ => *rng.pick(&[0x56u8, 0x57, 0x5b]),
            };
            out.push(op);
        }
        // Static PUSH* + JUMP/JUMPI sequence.
        6 => {
            let w = rng.range(1, 4);
            out.push(0x5f + w as u8);
            out.resize(out.len() + (w - 1), 0);
            out.push(*rng.pick(&[0u8, 2, 3, 4, 5, 0x5b]));
            out.push(if rng.chance(1, 2) { 0x56 } else { 0x57 });
        }
        // Unassigned / EOF prefix bytes.
        7 => {
            let op = *rng.pick(&[
                0x0cu8, 0x0f, 0x1f, 0x21, 0x4b, 0xa5, 0xef, 0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5,
                0xf6, 0xfb, 0xfc,
            ]);
            out.push(op);
            if rng.chance(1, 2) {
                out.push(rng.byte());
                out.push(rng.byte());
            }
        }
        // Any single byte 0x00..=0xff.
        _ => {
            out.push(rng.byte());
            if out[0] >= 0x60 && out[0] <= 0x7f {
                let n = (out[0] - 0x5f) as usize;
                let s = out.len();
                out.resize(s + n, 0);
                rng.fill(&mut out[s..]);
            }
        }
    }
    out
}

pub fn sequence(p: Profile, rng: &mut Rng, random_only: bool) -> Vec<u8> {
    let mut buf = Vec::new();
    let want = rng.range(2, 9);
    let mut tries = 0;
    let mut count = 0;
    while count < want && tries < 4 * want {
        tries += 1;
        let cand = if random_only || rng.chance(1, 4) {
            random(rng)
        } else {
            structured(rng)
        };
        match varcha::step(p, &cand, buf.len() as u64, State::default(), true) {
            Ok((i, _)) if buf.len() + i.bytes.len() <= 96 => {
                buf.extend_from_slice(i.bytes);
                count += 1;
                // Stop if we appended a short PUSH so it stays at the end.
                if i.bytes.len() as u64 != i.advance {
                    break;
                }
            }
            _ => {}
        }
    }
    // Frequently append a trailing short PUSH to exercise advance != len in streams.
    if rng.chance(1, 3) {
        let w = rng.range(2, 32);
        buf.push(0x5f + w as u8);
        let have = rng.range(0, w - 1);
        let s = buf.len();
        buf.resize(s + have, 0);
        rng.fill(&mut buf[s..]);
    }
    buf
}

fn push_u16_be(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// Build a synthetic EOF v1 container (either well-formed or mutated).
pub fn eof_blob(rng: &mut Rng) -> Vec<u8> {
    let (types, codes, data) = match rng.below(5) {
        0 => {
            // Minimal valid: section 0 (0, 0x80, 0) -> STOP.
            (vec![0u8, 0x80, 0, 0], vec![vec![0x00u8]], vec![])
        }
        1 => {
            // PUSH1 1; PUSH1 2; ADD; POP; STOP.
            (
                vec![0u8, 0x80, 0, 2],
                vec![vec![0x60u8, 1, 0x60, 2, 0x01, 0x50, 0x00]],
                vec![0xde, 0xad],
            )
        }
        2 => {
            // Section 0 calls section 1 (1 in, 1 out, max_stack=2).
            (
                vec![0u8, 0x80, 0, 1, 1, 1, 0, 2],
                vec![
                    vec![0x60u8, 42, 0xe3, 0x00, 0x01, 0x50, 0x00],
                    vec![0x60u8, 1, 0x01, 0xe4],
                ],
                vec![1, 2, 3],
            )
        }
        3 => {
            // RJUMPI + RJUMP inside section 0.
            (
                vec![0u8, 0x80, 0, 1],
                vec![vec![0x5fu8, 0xe1, 0x00, 0x03, 0xe0, 0x00, 0x00, 0x00]],
                vec![],
            )
        }
        _ => {
            // Random bytes starting with EOF magic half the time.
            let len = rng.range(0, 64);
            let mut b = vec![0u8; len];
            rng.fill(&mut b);
            if b.len() >= 3 && rng.chance(1, 2) {
                b[0] = 0xef;
                b[1] = 0x00;
                b[2] = 0x01;
            }
            return b;
        }
    };

    let mut out = Vec::new();
    out.extend_from_slice(&[0xef, 0x00, 0x01]);
    out.push(0x01); // KIND_TYPE
    push_u16_be(&mut out, types.len() as u16);
    out.push(0x02); // KIND_CODE
    push_u16_be(&mut out, codes.len() as u16);
    for c in &codes {
        push_u16_be(&mut out, c.len() as u16);
    }
    out.push(0x04); // KIND_DATA
    push_u16_be(&mut out, data.len() as u16);
    out.push(0x00); // TERMINATOR
    out.extend_from_slice(&types);
    for c in &codes {
        out.extend_from_slice(c);
    }
    out.extend_from_slice(&data);

    // Mutate ~60% of containers to stress error paths.
    if rng.chance(3, 5) {
        let edits = rng.range(1, 4);
        for _ in 0..edits {
            match rng.below(5) {
                0 if !out.is_empty() => {
                    let i = rng.below(out.len() as u64) as usize;
                    out[i] ^= 1 << rng.below(8);
                }
                1 if !out.is_empty() => {
                    let i = rng.below(out.len() as u64) as usize;
                    out[i] = *rng.pick(&[0u8, 1, 2, 3, 4, 0x5f, 0x60, 0x80, 0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xef, 0xff]);
                }
                2 if out.len() < 256 => {
                    let i = rng.below((out.len() + 1) as u64) as usize;
                    out.insert(i, rng.byte());
                }
                3 if out.len() > 1 => {
                    let i = rng.below(out.len() as u64) as usize;
                    out.remove(i);
                }
                _ if out.len() > 1 => {
                    let n = rng.range(1, out.len());
                    out.truncate(n);
                }
                _ => {}
            }
        }
    }
    out
}
