//! PUC Lua (5.1-5.4) and LuaJIT (2.1 / 2.1+bitop) instruction and chunk generators.
use crate::rng::Rng;
use varcha::{Profile, State, lua};

fn put_word(p: Profile, w: u32, out: &mut Vec<u8>) {
    if p.options & lua::BIG_ENDIAN != 0 {
        out.extend_from_slice(&w.to_be_bytes());
    } else {
        out.extend_from_slice(&w.to_le_bytes());
    }
}

pub fn random(rng: &mut Rng) -> Vec<u8> {
    let len = match rng.below(6) {
        0 => rng.range(0, 3),
        1..=3 => 4,
        4 => 8,
        _ => rng.range(1, 32),
    };
    let mut b = vec![0u8; len];
    rng.fill(&mut b);
    b
}

pub fn structured(rng: &mut Rng, p: Profile) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    let d = lua::DIALECTS
        .iter()
        .copied()
        .find(|d| *d as u32 == p.mode)
        .unwrap_or(lua::Dialect::Lua54);
    let bits = d.opcode_bits();
    let op_mask = (1u32 << bits) - 1;
    let raw = p.options & lua::RAW_WORDS != 0;

    match rng.below(10) {
        // Lua 5.1 CLOSURE with 0..=6 capture words (tests inline <=4 and Unsupported >4).
        0 if d == lua::Dialect::Lua51 && !raw => {
            let caps = rng.range(0, 6) as u32;
            let a = rng.below(256) as u32;
            let word = 36u32 | (a << 6) | (caps << 14);
            put_word(p, word, &mut out);
            for _ in 0..caps {
                let cap_op = if rng.chance(1, 2) { 0u32 } else { 4u32 }; // MOVE / GETUPVAL
                let b = rng.below(16) as u32;
                put_word(p, cap_op | (b << 23), &mut out);
            }
            if rng.chance(1, 8) && out.len() > 4 {
                out.truncate(out.len() - rng.range(1, 4));
            }
        }
        // Companion-bearing opcodes (LOADKX, extended SETLIST, Lua 5.4 NEWTABLE, EXTRAARG).
        1..=3 if !raw => {
            let (op, mut word) = match d {
                lua::Dialect::Lua51 => (34u32, 34u32 | ((rng.below(16) as u32) << 6)),
                lua::Dialect::Lua52 => {
                    if rng.chance(1, 2) {
                        (2u32, 2u32 | ((rng.below(256) as u32) << 6))
                    } else {
                        (36u32, 36u32 | ((rng.below(16) as u32) << 6))
                    }
                }
                lua::Dialect::Lua53 => {
                    if rng.chance(1, 2) {
                        (2u32, 2u32 | ((rng.below(256) as u32) << 6))
                    } else {
                        (43u32, 43u32 | ((rng.below(16) as u32) << 6))
                    }
                }
                lua::Dialect::Lua54 => {
                    let pick = rng.below(3);
                    if pick == 0 {
                        (4u32, 4u32 | ((rng.below(256) as u32) << 7))
                    } else if pick == 1 {
                        (19u32, 19u32 | ((rng.below(16) as u32) << 7))
                    } else {
                        (78u32, 78u32 | ((rng.below(16) as u32) << 7) | (1 << 15))
                    }
                }
                _ => {
                    let o = rng.next_u32() & op_mask;
                    (o, o | (rng.next_u32() & !op_mask))
                }
            };
            let _ = op;
            if rng.chance(1, 5) {
                // Deliberately toggle flag bit to hit companion/non-companion edge.
                word ^= 1 << 15;
            }
            put_word(p, word, &mut out);
            let extra = match d {
                lua::Dialect::Lua52 => 39u32,
                lua::Dialect::Lua53 => 46u32,
                lua::Dialect::Lua54 => 82u32,
                _ => 0u32,
            };
            if rng.chance(9, 10) {
                let ax = if rng.chance(1, 4) {
                    *rng.pick(&[0u32, 1, 127, 0xffff, (1u32 << (32 - bits)) - 1])
                } else {
                    rng.next_u32()
                };
                put_word(p, extra | (ax << bits), &mut out);
            } else {
                // Wrong companion opcode.
                put_word(p, rng.next_u32(), &mut out);
            }
        }
        // Branches and loops with boundary signed displacements.
        4 => {
            let op = match d {
                lua::Dialect::Lua51 => *rng.pick(&[22u32, 31, 32]),
                lua::Dialect::Lua52 => *rng.pick(&[23u32, 32, 33]),
                lua::Dialect::Lua53 => *rng.pick(&[30u32, 39, 40]),
                lua::Dialect::Lua54 => *rng.pick(&[56u32, 73, 74, 75]),
                _ => *rng.pick(&[76u32, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89]),
            };
            let mut w = op | (rng.next_u32() & !op_mask);
            if rng.chance(1, 3) {
                // Bias displacement around zero / min / max.
                let sbx = *rng.pick(&[0i32, -1, 1, -10, 10, -1000, 1000]);
                if d == lua::Dialect::Lua54 && op == 56 {
                    let biased = (sbx + ((1 << 24) - 1)).clamp(0, (1 << 25) - 1) as u32;
                    w = op | (biased << 7);
                } else if matches!(d, lua::Dialect::Jit21 | lua::Dialect::Jit21BitOps) {
                    let biased = (sbx + 0x8000).clamp(0, 0xffff) as u32;
                    w = op | ((rng.below(256) as u32) << 8) | (biased << 16);
                }
            }
            put_word(p, w, &mut out);
        }
        // LOADBOOL (5.1-5.3) with skip flag 0 or 1.
        5 if matches!(d, lua::Dialect::Lua51 | lua::Dialect::Lua52 | lua::Dialect::Lua53) => {
            let op = if d == lua::Dialect::Lua53 { 4u32 } else { 3u32 };
            let a = rng.below(256) as u32;
            let b = rng.below(2) as u32;
            let c = rng.below(2) as u32;
            put_word(p, op | (a << 6) | (b << 23) | (c << 14), &mut out);
        }
        // Valid opcode range + random operand fields.
        _ => {
            let op = if rng.chance(9, 10) {
                rng.below(105) as u32 & op_mask
            } else {
                rng.next_u32() & op_mask
            };
            let rest = if rng.chance(1, 6) {
                *rng.pick(&[0u32, !0u32, 1 << 15, 0x00ff_ffff]) & !op_mask
            } else {
                rng.next_u32() & !op_mask
            };
            put_word(p, op | rest, &mut out);
            if rng.chance(1, 10) {
                put_word(p, rng.next_u32(), &mut out);
            }
        }
    }
    if rng.chance(1, 16) && out.len() > 1 {
        let n = rng.range(1, out.len());
        out.truncate(n);
    }
    out
}

pub fn sequence(p: Profile, rng: &mut Rng, random_only: bool) -> Vec<u8> {
    let mut buf = Vec::new();
    let want = rng.range(2, 8);
    let mut tries = 0;
    let mut count = 0;
    while count < want && tries < 4 * want {
        tries += 1;
        let cand = if random_only || rng.chance(1, 4) {
            random(rng)
        } else {
            structured(rng, p)
        };
        match varcha::step(p, &cand, buf.len() as u64, State::default(), true) {
            Ok((i, _)) if buf.len() + i.bytes.len() <= 96 => {
                buf.extend_from_slice(i.bytes);
                count += 1;
            }
            Err(_) if !cand.is_empty() && rng.chance(1, 5) => {
                let n = rng.range(1, cand.len().min(4));
                buf.extend_from_slice(&cand[..n]);
                break;
            }
            _ => {}
        }
    }
    if rng.chance(1, 4) {
        let tail = random(rng);
        if !tail.is_empty() {
            let n = rng.range(1, tail.len().min(3));
            buf.extend_from_slice(&tail[..n]);
        }
    }
    buf
}

fn push_uleb128(out: &mut Vec<u8>, mut v: usize) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

/// Build a synthetic PUC Lua 5.1-5.4 binary chunk (valid or mutated).
pub fn puc_chunk(rng: &mut Rng) -> Vec<u8> {
    let ver = *rng.pick(&[0x51u8, 0x52, 0x53, 0x54]);
    let be = rng.chance(1, 3);
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(b"\x1bLua");
    out.push(ver);
    out.push(0); // format
    const MARKER: &[u8] = b"\x19\x93\r\n\x1a\n";
    let put_u32 = |buf: &mut Vec<u8>, v: u32| {
        if be {
            buf.extend_from_slice(&v.to_be_bytes());
        } else {
            buf.extend_from_slice(&v.to_le_bytes());
        }
    };
    let put_u64 = |buf: &mut Vec<u8>, v: u64| {
        if be {
            buf.extend_from_slice(&v.to_be_bytes());
        } else {
            buf.extend_from_slice(&v.to_le_bytes());
        }
    };
    let put_str = |buf: &mut Vec<u8>, s: &[u8]| {
        match ver {
            0x54 => {
                push_uleb128(buf, s.len() + 1);
                buf.extend_from_slice(s);
            }
            0x53 => {
                buf.push((s.len() + 1) as u8);
                buf.extend_from_slice(s);
            }
            _ => {
                put_u64(buf, (s.len() + 1) as u64);
                buf.extend_from_slice(s);
                buf.push(0);
            }
        }
    };

    match ver {
        0x51 => {
            out.push(if be { 0 } else { 1 });
            out.extend_from_slice(&[4, 8, 4, 8, 0]);
            put_str(&mut out, b"=fuzz");
            put_u32(&mut out, 0);
            put_u32(&mut out, 0);
            out.extend_from_slice(&[0, 0, 2, 2]); // nups, params, vararg, stack
            // Code: 1 RETURN instruction (opcode 30, A=0, B=1 -> 0x0080001e)
            put_u32(&mut out, 1);
            put_u32(&mut out, 0x0080_001e);
            put_u32(&mut out, 0); // constants
            put_u32(&mut out, 0); // protos
            put_u32(&mut out, 0); // lines
            put_u32(&mut out, 0); // locals
            put_u32(&mut out, 0); // upvalues
        }
        0x52 => {
            out.push(if be { 0 } else { 1 });
            out.extend_from_slice(&[4, 8, 4, 8, 0]);
            out.extend_from_slice(MARKER);
            put_u32(&mut out, 0);
            put_u32(&mut out, 0);
            out.extend_from_slice(&[0, 1, 2]); // params, vararg, stack
            put_u32(&mut out, 1);
            put_u32(&mut out, 0x0080_001f); // RETURN 0 1
            put_u32(&mut out, 0); // constants
            put_u32(&mut out, 0); // protos
            put_u32(&mut out, 0); // upvalues
            put_str(&mut out, b"=fuzz"); // source
            put_u32(&mut out, 0); // lines
            put_u32(&mut out, 0); // locals
            put_u32(&mut out, 0); // upval names
        }
        0x53 => {
            out.extend_from_slice(MARKER);
            out.extend_from_slice(&[4, 8, 4, 8, 8]);
            put_u64(&mut out, 0x5678);
            put_u64(&mut out, 370.5f64.to_bits());
            out.push(1); // sizeupvalues
            put_str(&mut out, b"=fuzz");
            put_u32(&mut out, 0);
            put_u32(&mut out, 0);
            out.extend_from_slice(&[0, 1, 2]); // params, vararg, stack
            put_u32(&mut out, 1);
            put_u32(&mut out, 0x0080_0026); // RETURN 0 1
            put_u32(&mut out, 0); // constants
            put_u32(&mut out, 1); // upvalues
            out.extend_from_slice(&[1, 0]);
            put_u32(&mut out, 0); // protos
            put_u32(&mut out, 0); // lines
            put_u32(&mut out, 0); // locals
            put_u32(&mut out, 0); // upval names
        }
        _ => {
            out.extend_from_slice(MARKER);
            out.extend_from_slice(&[4, 8, 8]);
            put_u64(&mut out, 0x5678);
            put_u64(&mut out, 370.5f64.to_bits());
            out.push(1); // sizeupvalues
            put_str(&mut out, b"=fuzz");
            push_uleb128(&mut out, 0); // linedefined
            push_uleb128(&mut out, 0); // lastlinedefined
            out.extend_from_slice(&[0, 1, 2]); // params, vararg, stack
            push_uleb128(&mut out, 1); // 1 instruction
            put_u32(&mut out, 0x0000_0047); // RETURN0 (op 71)
            push_uleb128(&mut out, 0); // constants
            push_uleb128(&mut out, 1); // upvalues
            out.extend_from_slice(&[1, 0, 0]);
            push_uleb128(&mut out, 0); // protos
            push_uleb128(&mut out, 0); // lineinfo
            push_uleb128(&mut out, 0); // abslineinfo
            push_uleb128(&mut out, 0); // locvars
            push_uleb128(&mut out, 0); // upval names
        }
    }

    if rng.chance(3, 5) {
        mutate(rng, &mut out);
    }
    out
}

/// Build a synthetic LuaJIT v2 dump (valid or mutated).
pub fn jit_chunk(rng: &mut Rng) -> Vec<u8> {
    let flags = rng.byte() & 0x1f;
    let be = flags & 1 != 0;
    let strip = flags & lua::jit::STRIP != 0;
    let mut pflags = if rng.chance(1, 2) { lua::jit::P_VARARG } else { 0 };
    if flags & lua::jit::FFI != 0 {
        pflags |= lua::jit::P_FFI;
    }
    if flags & lua::jit::BITOP != 0 {
        pflags |= lua::jit::P_BITOP;
    }
    let mut body = vec![pflags, 0, 2, 0]; // pflags, numparams, framesize, numuv
    push_uleb128(&mut body, 0); // numkgc
    push_uleb128(&mut body, 0); // numkn
    push_uleb128(&mut body, 1); // numbc
    if !strip {
        push_uleb128(&mut body, 0); // debug size
    }
    // 1 instruction: RET0 (opcode 75)
    let w = 75u32 | (1u32 << 16); // D = 1 (0+1)
    if be {
        body.extend_from_slice(&w.to_be_bytes());
    } else {
        body.extend_from_slice(&w.to_le_bytes());
    }

    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(b"\x1bLJ\x02");
    out.push(flags);
    if !strip {
        push_uleb128(&mut out, 4);
        out.extend_from_slice(b"fuzz");
    }
    push_uleb128(&mut out, body.len());
    out.extend_from_slice(&body);
    out.push(0); // terminator

    if rng.chance(3, 5) {
        mutate(rng, &mut out);
    }
    out
}

fn mutate(rng: &mut Rng, buf: &mut Vec<u8>) {
    let edits = rng.range(1, 4);
    for _ in 0..edits {
        match rng.below(5) {
            0 if !buf.is_empty() => {
                let i = rng.below(buf.len() as u64) as usize;
                buf[i] ^= 1 << rng.below(8);
            }
            1 if !buf.is_empty() => {
                let i = rng.below(buf.len() as u64) as usize;
                buf[i] = *rng.pick(&[0u8, 1, 2, 0x51, 0x52, 0x53, 0x54, 0x7f, 0x80, 0xff]);
            }
            2 if buf.len() < 256 => {
                let i = rng.below((buf.len() + 1) as u64) as usize;
                buf.insert(i, rng.byte());
            }
            3 if buf.len() > 1 => {
                let i = rng.below(buf.len() as u64) as usize;
                buf.remove(i);
            }
            _ if buf.len() > 1 => {
                let n = rng.range(1, buf.len());
                buf.truncate(n);
            }
            _ => {}
        }
    }
}
