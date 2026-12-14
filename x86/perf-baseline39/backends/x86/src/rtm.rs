//! Restricted transactional memory. Execution state is external to the stream.
//! XBEGIN names a fallback, even when nested execution would use an outer one.
use super::*;

pub(super) fn fixed_modrm(op: u16, g: u8, subop: u8) -> Option<u8> {
    match (op, g, subop) {
        (0xc6 | 0xc7, 7, 0) => Some(0xf8),
        (0x101, 2, 5 | 6) => Some(0xd0 | subop),
        _ => None,
    }
}

pub(super) fn forbidden_prefix(op: u16, mods: u64) -> bool {
    op == 0x101 && mods & hints::PREFIXES != 0
}

pub(super) fn missing(p: Profile, op: u16, g: u8, subop: u8) -> bool {
    match (op, g, subop) {
        (0xc6 | 0xc7, 7, 0) | (0x101, 2, 5) => p.extensions & RTM == 0,
        (0x101, 2, 6) => p.extensions & (RTM | HLE) == 0,
        _ => false,
    }
}

/// Whether an instruction carries an RTM fallback address.
pub fn is_xbegin(i: &Instruction<'_>) -> bool {
    i.profile.target == Target::X86 && forms::key(i.code) == 0xc7 && (i.code >> 10) & 15 == 7
}

pub(super) fn target_bits(p: Profile, op: u16, g: u8, field_bytes: u8, mods: u64) -> u8 {
    if op == 0xc7 && g == 7 {
        if p.mode == 64 { 64 } else { 32 }
    } else {
        branch_bits(p, field_bytes, mods)
    }
}

/// Width used for address arithmetic on a decoded relative target.
/// XBEGIN always computes the fallback at EIP or RIP width.
pub fn relative_target_bits(i: &Instruction<'_>, field_bytes: u8) -> u8 {
    target_bits(
        i.profile,
        forms::key(i.code),
        ((i.code >> 10) & 15) as u8,
        field_bytes,
        i.modifiers,
    )
}

/// Construct an XBEGIN with a signed 16- or 32-bit fallback displacement.
#[cfg(feature = "encode")]
pub fn xbegin(p: Profile, fallback: u64, displacement_bits: u8) -> Result<Instruction<'static>> {
    if !matches!(displacement_bits, 16 | 32) {
        return Err(Error::Operand);
    }
    construct::make(
        p,
        0xc7,
        7,
        displacement_bits / 8,
        0,
        &[Operand::Target(fallback)],
    )
}
