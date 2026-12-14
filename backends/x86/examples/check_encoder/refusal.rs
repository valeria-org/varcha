//! Why Varcha refuses to build a NoInvalidCheck input. Every reason names
//! one structural rule. Where a one-field repair exists, the repaired bytes
//! must decode as an available instruction, which confirms the rule. No
//! repaired input is counted as an encodable original. See ENCODER.md.
use varcha_core::{Instruction, Operand, State};
use varcha_x86::*;

const LEGACY: [u8; 11] = [
    0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3,
];

fn valid(i: &Instruction<'_>, bytes: &[u8]) -> bool {
    decode(i.profile, bytes, i.ip, State::default(), true).is_ok_and(|(j, _)| {
        j.available
            && j.bytes.len() == bytes.len()
            && j.modifiers & (INVALID_ENCODING | INVALID_LOCK) == 0
    })
}

// Offset of a 62h, C4h or 8Fh vector prefix after the legacy prefixes.
fn vector_prefix(bytes: &[u8]) -> Option<(usize, u8)> {
    let at = bytes.iter().position(|b| !LEGACY.contains(b))?;
    Some((at, bytes[at]))
}

fn repaired(bytes: &[u8], at: usize, mask: u8, value: u8) -> Vec<u8> {
    let mut v = bytes.to_vec();
    v[at] = (v[at] & !mask) | value;
    v
}

fn duplicate(ops: &[Operand<'_>]) -> bool {
    ops.iter()
        .enumerate()
        .any(|(k, a)| matches!(a, Operand::Reg(_)) && ops[k + 1..].contains(a))
}

fn has(ops: &[Operand<'_>], test: impl Fn(Register) -> bool) -> bool {
    ops.iter()
        .any(|o| matches!(o, Operand::Reg(r) if Register::from_id(*r).is_ok_and(&test)))
}

/// `expected` holds the reference output, which differs from the input
/// where the reference dropped a reserved field.
pub(super) fn classify(i: &Instruction<'_>, expected: &[u8]) -> &'static str {
    let ops = i.operands();
    let m = i.modifiers;
    let bytes = i.bytes;
    if m & INVALID_LOCK != 0 {
        return if i.mnemonic == "mov" {
            "lock-control-register"
        } else {
            "lock-register-destination"
        };
    }
    if mpx_op(i).is_some() {
        return if has(ops, |r| r.is_bnd() && r.index() >= 4) {
            "mpx-bound-register"
        } else if address_bits(i.profile, m) == 16 {
            "mpx-16-bit-address"
        } else {
            "mpx-rip-relative"
        };
    }
    let Some((at, prefix)) = vector_prefix(bytes) else {
        return "other";
    };
    if mvex_options(i).is_some() || knc_form(i).is_some() && prefix == 0x62 {
        // P2 holds EH (bit 7), SSS (6:4) and the mask (2:0).
        let p2 = at + 3;
        let memory = ops.iter().any(|o| matches!(o, Operand::Mem(_)));
        let eh = bytes[p2] & 0x80 != 0;
        return if valid(i, &repaired(bytes, p2, 0x70, 0)) {
            match (memory, eh) {
                (true, _) => "mvex-reserved-conversion",
                (false, false) => "mvex-reserved-swizzle",
                (false, true) => "mvex-reserved-rounding",
            }
        } else if valid(i, &repaired(bytes, p2, 0x80, 0)) {
            "mvex-eviction-hint"
        } else if valid(i, &repaired(bytes, p2, 0xf0, 0)) {
            "mvex-eviction-and-conversion"
        } else if bytes[p2] & 7 == 0 && valid(i, &repaired(bytes, p2, 7, 1)) {
            "mvex-missing-mask"
        } else if matches!(ops, [Operand::Reg(z), Operand::Mem(x), ..] if *z == x.index) {
            "mvex-gather-overlap"
        } else {
            "mvex-other"
        };
    }
    if prefix == 0x62 {
        let p2 = at + 3;
        if m & ZEROING != 0 && matches!(ops.first(), Some(Operand::Mem(_))) {
            assert!(valid(i, &repaired(bytes, p2, 0x80, 0)));
            return "evex-zeroing-memory-destination";
        }
        if duplicate(ops) {
            return "evex-destination-overlap";
        }
        if let Some(x) = expected.get(at..at + 4) {
            let y = &bytes[at..at + 4];
            return match (x[1] ^ y[1], x[2] ^ y[2], x[3] ^ y[3]) {
                (0, 0, d) if d & 0x60 != 0 => "evex-reserved-length",
                (0, 0, d) if d & 0x10 != 0 => "evex-reserved-broadcast",
                (0, 0, d) if d & 0x08 != 0 => "evex-reserved-v4",
                (0, d, 0) if d & 0x78 != 0 => "evex-reserved-vvvv",
                (0, d, 0) if d & 0x80 != 0 => "evex-reserved-w",
                (d, 0, 0) if d & 0x10 != 0 => "evex-reserved-r4",
                _ => "evex-reserved-field",
            };
        }
    }
    if prefix == 0xc4 && has(ops, Register::is_tmm) {
        // The reference drops a register extension above tmm7 or adds
        // the SIB byte that tile memory operands require.
        return if duplicate(ops) {
            "amx-tile-overlap"
        } else if expected.len() != bytes.len() {
            "amx-missing-sib"
        } else {
            "amx-register-extension"
        };
    }
    match i.mnemonic {
        "mov" if has(ops, Register::is_cr) => "reserved-control-register",
        "mov" if has(ops, Register::is_dr) => "reserved-debug-register",
        "mov" => "reserved-segment-register",
        "montmul" => "montmul-address-size",
        "ptwrite" => "ptwrite-operand-size",
        _ => "other",
    }
}
