//! WebAssembly Core 1.0/2.0/3.0 instruction, stream, and module generators.
use crate::rng::Rng;
use varcha::{Profile, State, wasm};

fn push_uleb(out: &mut Vec<u8>, mut v: u64) {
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

fn push_sleb(out: &mut Vec<u8>, mut v: i64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && b & 0x40 == 0) || (v == -1 && b & 0x40 != 0);
        out.push(if done { b } else { b | 0x80 });
        if done {
            break;
        }
    }
}

fn push_padded_uleb(out: &mut Vec<u8>, mut v: u64, pad: usize) {
    for i in 0..pad {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        out.push(if i + 1 == pad && v == 0 {
            b
        } else {
            b | 0x80
        });
    }
    if v != 0 {
        push_uleb(out, v);
    }
}

fn push_memarg(rng: &mut Rng, out: &mut Vec<u8>) {
    let multi = rng.chance(1, 3);
    let align = if rng.chance(4, 5) {
        *rng.pick(&[0u64, 1, 2, 3, 4])
    } else {
        rng.range(0, 66) as u64
    };
    if multi {
        push_uleb(out, align | 64);
        push_uleb(out, *rng.pick(&[0u64, 1, 2, 0xffff_ffff]));
    } else {
        push_uleb(out, align);
    }
    let off = match rng.below(5) {
        0 => 0,
        1 => *rng.pick(&[1u64, 4, 8, 16, u32::MAX as u64]),
        2 => (u32::MAX as u64) + 1,
        3 => u64::MAX,
        _ => rng.next_u64() & 0xffff,
    };
    if rng.chance(1, 16) {
        push_padded_uleb(out, off, rng.range(2, 10));
    } else {
        push_uleb(out, off);
    }
}

fn push_heap_type(rng: &mut Rng, out: &mut Vec<u8>) {
    if rng.chance(3, 4) {
        let b = *rng.pick(&[
            0x69u8, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0x73, 0x74,
        ]);
        out.push(b);
    } else {
        let idx = *rng.pick(&[0i64, 1, 5, 127, 128, 0x7fff_ffff]);
        push_sleb(out, idx);
    }
}

fn push_val_type(rng: &mut Rng, out: &mut Vec<u8>) {
    match rng.below(5) {
        0..=2 => out.push(*rng.pick(&[
            0x7fu8, 0x7e, 0x7d, 0x7c, 0x7b, 0x70, 0x6f, 0x6e, 0x6d, 0x6c, 0x6b, 0x6a, 0x69,
        ])),
        3 => {
            out.push(*rng.pick(&[0x63u8, 0x64]));
            push_heap_type(rng, out);
        }
        _ => out.push(rng.byte()),
    }
}

fn push_block_type(rng: &mut Rng, out: &mut Vec<u8>) {
    match rng.below(5) {
        0 => out.push(0x40),
        1 => out.push(*rng.pick(&[0x7fu8, 0x7e, 0x7d, 0x7c, 0x7b, 0x70, 0x6f])),
        2 => {
            out.push(*rng.pick(&[0x63u8, 0x64]));
            push_heap_type(rng, out);
        }
        3 => push_sleb(out, *rng.pick(&[0i64, 1, 64, 0x7fff_ffff, -1, -64, -128])),
        _ => {
            // Deliberately long/overlong block type bytes.
            out.push(0x63);
            let n = rng.range(1, 10);
            for _ in 0..n - 1 {
                out.push(0x80);
            }
            out.push(0x01);
        }
    }
}

pub fn random(rng: &mut Rng) -> Vec<u8> {
    let len = if rng.chance(1, 6) {
        rng.range(0, 4)
    } else {
        rng.range(1, 28)
    };
    let mut b = vec![0u8; len];
    rng.fill(&mut b);
    b
}

pub fn structured(rng: &mut Rng) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    match rng.below(20) {
        // Control blocks (block/loop/if) with scalar or reftype blocktypes.
        0 => {
            out.push(*rng.pick(&[0x02u8, 0x03, 0x04]));
            push_block_type(rng, &mut out);
        }
        // try_table (Core 3.0 exceptions) with 0..=4 catch clauses.
        1 => {
            out.push(0x1f);
            push_block_type(rng, &mut out);
            let n = rng.range(0, 4) as u64;
            push_uleb(&mut out, n);
            for _ in 0..n {
                let kind = *rng.pick(&[0u8, 1, 2, 3, 4]);
                out.push(kind);
                if matches!(kind, 0 | 1) {
                    push_uleb(&mut out, *rng.pick(&[0u64, 1, 7]));
                }
                push_uleb(&mut out, *rng.pick(&[0u64, 1, 2, 3]));
            }
        }
        // br_table with 0..=8 labels plus occasional huge count.
        2 => {
            out.push(0x0e);
            let n = if rng.chance(1, 16) {
                *rng.pick(&[16u64, 64, 0xffff_ffff])
            } else {
                rng.range(0, 8) as u64
            };
            push_uleb(&mut out, n);
            if n <= 64 {
                for _ in 0..=n {
                    push_uleb(&mut out, *rng.pick(&[0u64, 1, 2, 127, 0xffff_ffff]));
                }
            }
        }
        // Multi-type select (0..=4 value types).
        3 => {
            out.push(0x1c);
            let n = rng.range(0, 4) as u64;
            push_uleb(&mut out, n);
            for _ in 0..n {
                push_val_type(rng, &mut out);
            }
        }
        // Call, tail call, call_indirect, call_ref, throw.
        4 => {
            let op = *rng.pick(&[0x08u8, 0x0a, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15]);
            out.push(op);
            if matches!(op, 0x08 | 0x10 | 0x12 | 0x14 | 0x15) {
                push_uleb(&mut out, *rng.pick(&[0u64, 1, 127, 128, 0xffff_ffff]));
            } else if matches!(op, 0x11 | 0x13) {
                push_uleb(&mut out, *rng.pick(&[0u64, 1, 5]));
                push_uleb(&mut out, *rng.pick(&[0u64, 1, 2]));
            }
        }
        // Reference ops: ref.null, ref.is_null, ref.func, ref.eq, ref.as_non_null, br_on_null/non_null.
        5 => {
            let op = *rng.pick(&[0xd0u8, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6]);
            out.push(op);
            match op {
                0xd0 => push_heap_type(rng, &mut out),
                0xd2 | 0xd5 | 0xd6 => push_uleb(&mut out, *rng.pick(&[0u64, 1, 127, 0xffff_ffff])),
                _ => {}
            }
        }
        // Scalar loads/stores/memory.size/memory.grow.
        6 => {
            let op = rng.range(0x28, 0x40) as u8;
            out.push(op);
            if op >= 0x3f {
                push_uleb(&mut out, *rng.pick(&[0u64, 1, 2]));
            } else {
                push_memarg(rng, &mut out);
            }
        }
        // Constants (i32/i64/f32/f64).
        7 => {
            let op = rng.range(0x41, 0x44) as u8;
            out.push(op);
            match op {
                0x41 => push_sleb(
                    &mut out,
                    *rng.pick(&[0i64, 1, -1, 63, -64, i32::MIN as i64, i32::MAX as i64]),
                ),
                0x42 => push_sleb(
                    &mut out,
                    *rng.pick(&[0i64, 1, -1, i64::MIN, i64::MAX, 0x1234_5678_9abc]),
                ),
                0x43 => out.extend_from_slice(&rng.next_u32().to_le_bytes()),
                _ => out.extend_from_slice(&rng.next_u64().to_le_bytes()),
            }
        }
        // 0xfc misc/bulk/table ops.
        8 => {
            out.push(0xfc);
            let sub = if rng.chance(5, 6) {
                rng.range(0, 0x11) as u64
            } else {
                rng.range(0x12, 0x20) as u64
            };
            push_uleb(&mut out, sub);
            match sub {
                8 | 12 | 14 => {
                    push_uleb(&mut out, rng.below(4));
                    push_uleb(&mut out, rng.below(4));
                }
                9 | 10 | 11 | 13 | 15 | 16 | 17 => {
                    push_uleb(&mut out, rng.below(4));
                    if sub == 10 {
                        push_uleb(&mut out, rng.below(4));
                    }
                }
                _ => {}
            }
        }
        // 0xfd SIMD & relaxed SIMD (including v128.const, i8x16.shuffle, lanes, memargs).
        9..=12 => {
            out.push(0xfd);
            let sub = match rng.below(6) {
                0 => 0x0c, // v128.const
                1 => 0x0d, // i8x16.shuffle
                2 => rng.range(0x00, 0x14) as u64,
                3 => rng.range(0x15, 0x36) as u64,
                4 => rng.range(0x54, 0x5d) as u64,
                _ => rng.range(0x00, 0x115) as u64,
            };
            push_uleb(&mut out, sub);
            match sub {
                0x0c => {
                    let mut v = [0u8; 16];
                    rng.fill(&mut v);
                    out.extend_from_slice(&v);
                }
                0x0d => {
                    for _ in 0..16 {
                        let lane = if rng.chance(9, 10) {
                            rng.below(32) as u8
                        } else {
                            rng.byte()
                        };
                        out.push(lane);
                    }
                }
                0x00..=0x0b | 0x5c | 0x5d => push_memarg(rng, &mut out),
                0x54..=0x5b => {
                    push_memarg(rng, &mut out);
                    out.push(rng.byte() & 0x1f);
                }
                0x15..=0x34 => out.push(rng.byte() & 0x1f),
                _ => {}
            }
        }
        // 0xfe atomics / threads.
        13 | 14 => {
            out.push(0xfe);
            let sub = if rng.chance(5, 6) {
                rng.range(0x00, 0x4e) as u64
            } else {
                rng.range(0x4f, 0x60) as u64
            };
            push_uleb(&mut out, sub);
            if sub == 0x03 {
                out.push(0); // atomic.fence reserved byte
            } else if sub <= 0x4e {
                push_memarg(rng, &mut out);
            }
        }
        // 0xfb GC instructions.
        15 | 16 => {
            out.push(0xfb);
            let sub = if rng.chance(5, 6) {
                rng.range(0x00, 0x1e) as u64
            } else {
                rng.range(0x1f, 0x28) as u64
            };
            push_uleb(&mut out, sub);
            match sub {
                0x00 | 0x01 | 0x06 | 0x07 | 0x0b | 0x0c | 0x0f => {
                    push_uleb(&mut out, *rng.pick(&[0u64, 1, 7, 128]));
                }
                0x02..=0x05 | 0x09 | 0x0a | 0x10..=0x13 => {
                    push_uleb(&mut out, rng.below(16));
                    push_uleb(&mut out, rng.below(16));
                }
                0x08 => {
                    push_uleb(&mut out, rng.below(16));
                    push_uleb(&mut out, rng.below(16));
                }
                0x14..=0x17 => push_heap_type(rng, &mut out),
                0x18 | 0x19 => {
                    out.push(rng.byte() & 0x03);
                    push_uleb(&mut out, rng.below(8));
                    push_heap_type(rng, &mut out);
                    push_heap_type(rng, &mut out);
                }
                _ => {}
            }
        }
        // Truncated LEB128 edge cases.
        17 => {
            out.push(*rng.pick(&[0x0cu8, 0x10, 0x20, 0x41, 0x42, 0xfb, 0xfc, 0xfd, 0xfe]));
            let n = rng.range(0, 11);
            for _ in 0..n {
                out.push(0x80 | (rng.byte() & 0x7f));
            }
            if rng.chance(1, 3) {
                out.push(rng.byte() & 0x7f);
            }
        }
        // Scalar single-byte operators.
        _ => {
            let op = *rng.pick(&[
                0x00u8, 0x01, 0x05, 0x0b, 0x0c, 0x0d, 0x0f, 0x1a, 0x1b, 0x20, 0x21, 0x22, 0x23,
                0x24, 0x25, 0x26, 0x45, 0x6a, 0x6b, 0x6c, 0x7c, 0x92, 0xa0, 0xa7, 0xc0, 0xc4,
            ]);
            out.push(op);
            if matches!(op, 0x0c | 0x0d | 0x20..=0x26) {
                push_uleb(&mut out, *rng.pick(&[0u64, 1, 127, 128, 0xffff_ffff]));
            }
        }
    }
    if rng.chance(1, 10) && out.len() > 1 {
        let n = rng.range(1, out.len());
        out.truncate(n);
    }
    out
}

pub fn sequence(p: Profile, rng: &mut Rng, random_only: bool) -> Vec<u8> {
    let mut buf = Vec::new();
    let want = rng.range(2, 7);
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
            }
            Err(_) if !cand.is_empty() && rng.chance(1, 5) => {
                let n = rng.range(1, cand.len().min(6));
                buf.extend_from_slice(&cand[..n]);
                break;
            }
            _ => {}
        }
    }
    if rng.chance(1, 4) {
        let tail = if random_only {
            random(rng)
        } else {
            structured(rng)
        };
        if !tail.is_empty() {
            let n = rng.range(1, tail.len().min(4));
            buf.extend_from_slice(&tail[..n]);
        }
    }
    buf
}

fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    push_uleb(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

/// Build a synthetic WebAssembly module (often valid, sometimes mutated) to fuzz
/// `Module::parse`, `Module::validate`, `check_body`, and `replace_checked`.
pub fn module_blob(rng: &mut Rng, p: Profile) -> (Vec<u8>, bool) {
    let mut m = Vec::with_capacity(128);
    m.extend_from_slice(b"\0asm\x01\0\0\0");

    let want_valid = rng.chance(1, 2);
    let mut body_expr = Vec::new();
    match rng.below(5) {
        0 => {
            // () -> i32: i32.const k; end
            push_section(&mut m, 1, &[1, 0x60, 0, 1, 0x7f]);
            push_section(&mut m, 3, &[1, 0]);
            body_expr.push(0x41);
            push_sleb(&mut body_expr, *rng.pick(&[0i64, 1, -1, 42, i32::MAX as i64]));
            body_expr.push(0x0b);
        }
        1 => {
            // (i32, i32) -> i32: local.get 0; local.get 1; i32.add; end
            push_section(&mut m, 1, &[1, 0x60, 2, 0x7f, 0x7f, 1, 0x7f]);
            push_section(&mut m, 3, &[1, 0]);
            body_expr.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x6a, 0x0b]);
        }
        2 => {
            // () -> () with block + br_table
            push_section(&mut m, 1, &[1, 0x60, 0, 0]);
            push_section(&mut m, 3, &[1, 0]);
            body_expr.extend_from_slice(&[0x02, 0x40, 0x41, 0x00, 0x0e, 0x01, 0x00, 0x00, 0x0b, 0x0b]);
        }
        3 => {
            // () -> () with memory + load/store
            push_section(&mut m, 1, &[1, 0x60, 0, 0]);
            push_section(&mut m, 3, &[1, 0]);
            let lim_flags = if p.options & wasm::MEMORY64 != 0 { 0x04 } else { 0x00 };
            push_section(&mut m, 5, &[1, lim_flags, 1]);
            let addr_const = if p.options & wasm::MEMORY64 != 0 { 0x42 } else { 0x41 };
            body_expr.extend_from_slice(&[addr_const, 0x00, 0x41, 0x07, 0x36, 0x02, 0x00, 0x0b]);
        }
        _ => {
            // () -> () with tag section when EXCEPTIONS is enabled, else nop.
            push_section(&mut m, 1, &[1, 0x60, 0, 0]);
            push_section(&mut m, 3, &[1, 0]);
            if p.options & wasm::EXCEPTIONS != 0 {
                push_section(&mut m, 13, &[1, 0, 0]);
                body_expr.extend_from_slice(&[
                    0x1f, 0x40, 0x01, 0x00, 0x00, 0x00, 0x01, 0x0b, 0x0b,
                ]);
            } else {
                body_expr.extend_from_slice(&[0x01, 0x0b]);
            }
        }
    }

    // Optional export section.
    if rng.chance(1, 2) {
        push_section(&mut m, 7, &[1, 1, b'f', 0, 0]);
    }

    // Code section with 1 local declaration group (0 groups) + expression.
    let mut body = Vec::new();
    body.push(0); // 0 local declaration groups
    body.extend_from_slice(&body_expr);
    let mut code = Vec::new();
    code.push(1); // 1 body
    push_uleb(&mut code, body.len() as u64);
    code.extend_from_slice(&body);
    push_section(&mut m, 10, &code);

    // Optional custom section.
    if rng.chance(1, 3) {
        push_section(&mut m, 0, &[1, b'x', 0xaa, 0xbb]);
    }

    if want_valid {
        return (m, true);
    }

    // Mutate bytes to exercise parser/validator error paths without panics.
    if rng.chance(1, 5) {
        let len = rng.range(0, 48);
        let mut r = vec![0u8; len];
        rng.fill(&mut r);
        return (r, false);
    }
    let edits = rng.range(1, 4);
    for _ in 0..edits {
        match rng.below(5) {
            0 if !m.is_empty() => {
                let i = rng.below(m.len() as u64) as usize;
                m[i] ^= 1 << rng.below(8);
            }
            1 if !m.is_empty() => {
                let i = rng.below(m.len() as u64) as usize;
                m[i] = *rng.pick(&[0x00u8, 0x0b, 0x1f, 0x40, 0x7f, 0x80, 0xfb, 0xfc, 0xfd, 0xfe, 0xff]);
            }
            2 if m.len() < 256 => {
                let i = rng.below((m.len() + 1) as u64) as usize;
                m.insert(i, rng.byte());
            }
            3 if m.len() > 1 => {
                let i = rng.below(m.len() as u64) as usize;
                m.remove(i);
            }
            _ if m.len() > 1 => {
                let n = rng.range(1, m.len());
                m.truncate(n);
            }
            _ => {}
        }
    }
    (m, false)
}
