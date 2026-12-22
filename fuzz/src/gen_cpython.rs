//! CPython 3.11 / 3.12 wordcode and synthetic `.pyc` marshal v4 generators.
use crate::rng::Rng;
use varcha::{Profile, State, cpython};

pub fn random(rng: &mut Rng) -> Vec<u8> {
    let len = match rng.below(5) {
        0 => rng.range(0, 3),
        1..=2 => rng.range(2, 12),
        _ => rng.range(2, 30),
    };
    let mut b = vec![0u8; len];
    rng.fill(&mut b);
    b
}

pub fn structured(rng: &mut Rng, p: Profile) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    // 0..=4 EXTENDED_ARG prefixes (opcode 144, plus 34 EXTENDED_ARG_QUICK in 3.11 adaptive).
    let prefixes = if rng.chance(2, 5) {
        rng.range(1, 4)
    } else {
        0
    };
    for _ in 0..prefixes {
        let p_op = if p == cpython::PY311_ADAPTIVE && rng.chance(1, 3) {
            34u8
        } else {
            144u8
        };
        out.push(p_op);
        out.push(if rng.chance(1, 2) {
            *rng.pick(&[0u8, 1, 0x7f, 0x80, 0xff])
        } else {
            rng.byte()
        });
    }

    let op = match rng.below(6) {
        // Common opcodes with inline CACHE words in 3.11 / 3.12.
        0 | 1 => *rng.pick(&[
            25u8, 60, 92, 95, 106, 107, 116, 122, 123, 141, 160, 166, 171,
        ]),
        // Jump opcodes (forward & backward).
        2 => *rng.pick(&[
            93u8, 110, 111, 112, 114, 115, 123, 128, 129, 134, 140, 173, 174, 175, 176,
        ]),
        // 3.12 monitoring & special opcodes / 3.11-3.12 adaptive slots.
        3 => *rng.pick(&[
            0u8, 3, 17, 18, 22, 34, 42, 43, 44, 45, 55, 121, 173, 174, 175, 176, 237, 238, 239,
            240, 241, 242, 243, 244, 245, 246, 247, 248, 249, 250, 251, 252, 253, 254,
        ]),
        // Valid baseline opcode range.
        4 => rng.range(1, 176) as u8,
        // Any opcode byte 0..=255.
        _ => rng.byte(),
    };
    let arg = if rng.chance(1, 3) {
        *rng.pick(&[0u8, 1, 2, 3, 5, 127, 128, 255])
    } else {
        rng.byte()
    };
    out.push(op);
    out.push(arg);

    let caches = cpython::cache_words_for(p, op);
    if caches > 0 {
        let nonzero = p.options & cpython::ADAPTIVE != 0 || rng.chance(1, 8);
        for _ in 0..caches {
            if nonzero {
                out.push(rng.byte());
                out.push(rng.byte());
            } else {
                out.push(0);
                out.push(0);
            }
        }
    } else if rng.chance(1, 8) {
        out.push(0);
        out.push(0);
    }

    if rng.chance(1, 10) && out.len() > 1 {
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

fn push_marshal_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.push(b's');
    out.extend_from_slice(&(b.len() as i32).to_le_bytes());
    out.extend_from_slice(b);
}

fn push_marshal_str(out: &mut Vec<u8>, s: &str) {
    out.push(b'z'); // TYPE_SHORT_ASCII
    out.push(s.len() as u8);
    out.extend_from_slice(s.as_bytes());
}

/// Build a synthetic PEP 552 `.pyc` file (CPython 3.11 or 3.12), valid or mutated.
pub fn pyc_blob(rng: &mut Rng) -> Vec<u8> {
    let py312 = rng.chance(1, 2);
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(if py312 {
        &cpython::pyc::MAGIC_PY312_BYTES
    } else {
        &cpython::pyc::MAGIC_PY311_BYTES
    });
    // Header flags: timestamp (0) or hash (1 / 3).
    let flags: u32 = *rng.pick(&[0u32, 1, 3]);
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    let code: &[u8] = match rng.below(3) {
        // RESUME 0; LOAD_CONST 0; RETURN_VALUE
        0 => &[151, 0, 100, 0, 83, 0],
        // RESUME 0; NOP; LOAD_CONST 0; POP_JUMP_FORWARD_IF_FALSE +1; LOAD_CONST 0; RETURN_VALUE
        1 => &[151, 0, 9, 0, 100, 0, 114, 1, 100, 0, 83, 0],
        // RETURN_CONST 0 (3.12) or LOAD_CONST 0; RETURN_VALUE (3.11)
        _ if py312 => &[151, 0, 121, 0],
        _ => &[151, 0, 100, 0, 83, 0],
    };

    out.push(b'c'); // TYPE_CODE
    out.extend_from_slice(&0i32.to_le_bytes()); // argcount
    out.extend_from_slice(&0i32.to_le_bytes()); // posonlyargcount
    out.extend_from_slice(&0i32.to_le_bytes()); // kwonlyargcount
    out.extend_from_slice(&4i32.to_le_bytes()); // stacksize
    out.extend_from_slice(&0i32.to_le_bytes()); // flags
    push_marshal_bytes(&mut out, code);
    // co_consts: (None,)
    out.push(b')'); // TYPE_SMALL_TUPLE
    out.push(1);
    out.push(b'N');
    // co_names: ()
    out.push(b')');
    out.push(0);
    // co_localsplusnames: ()
    out.push(b')');
    out.push(0);
    // co_localspluskinds: b""
    push_marshal_bytes(&mut out, &[]);
    push_marshal_str(&mut out, "fuzz.py");
    push_marshal_str(&mut out, "<module>");
    push_marshal_str(&mut out, "<module>");
    out.extend_from_slice(&1i32.to_le_bytes()); // firstlineno
    push_marshal_bytes(&mut out, &[]); // linetable
    push_marshal_bytes(&mut out, &[]); // exceptiontable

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
                    out[i] = *rng.pick(&[0u8, b'c', b's', b')', b'r', b'N', b'0', 0x80, 0xff]);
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
