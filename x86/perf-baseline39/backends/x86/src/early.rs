//! Independent, opt-in 16-bit dialect switches. See EARLY.md.
use super::*;

/// Translate duplicate primary opcodes before deciding whether a ModRM
/// follows. The instruction retains the original byte for exact replay.
pub(super) fn alias(bits: u64, op: u16) -> u16 {
    match op {
        0x60..=0x6f if bits & EARLY_JCC != 0 => op | 0x10,
        0xc0 | 0xc1 | 0xc8 | 0xc9 if bits & EARLY_RET != 0 => op | 2,
        _ => op,
    }
}

/// The early LOCK rule concerns the original primary opcode space only.
/// Normalize aliases before testing. Do not waive any non-LOCK constraint,
/// or admit e.g. XBEGIN or prefixed vector instructions in a mixed profile.
#[inline]
pub(super) fn validation_mods(p: Profile, f: forms::Form, mods: u64) -> u64 {
    if mods & LOCK != 0
        && p.extensions_2 & EARLY_LOCK != 0
        && matches!(f.op, 0x00..=0x5f | 0x70..=0xbf | 0xc2..=0xc7 | 0xca..=0xef | 0xf4..=0xff | forms::XCHG_ACC)
        && !matches!((f.op, f.g), (0xc6 | 0xc7, 7))
    {
        mods & !LOCK
    } else {
        mods
    }
}

/// Check the staged encoding, including automatically inserted prefixes.
/// Do not scan operands or map opcodes for a colliding primary byte.
#[cfg(feature = "encode")]
pub(super) fn shadows(bits: u64, key: u16, bytes: &[u8]) -> bool {
    for &byte in bytes {
        let op = u16::from(byte);
        if alias(bits, op) != op {
            return true;
        }
        if !matches!(
            byte,
            0x26 | 0x2e | 0x36 | 0x3e | 0x64..=0x67 | 0xf0 | 0xf2 | 0xf3
        ) {
            return op == 0x0f && key != op && bits & POP_CS != 0;
        }
    }
    false
}
