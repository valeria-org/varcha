//! Resolve an explicit register index into a memory bit string.
//! See BITSTRINGS.md for the architectural definition and worked examples.
use super::*;

/// The operand-sized word and bit selected by a memory bit-test instruction.
/// This is an analysis result. The adjusted displacement need not be encodable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BitStringUse {
    /// Word containing the selected bit. Resolve this expression via
    /// [MemoryUse::effective_address] or [MemoryUse::virtual_address].
    pub memory: MemoryUse,
    /// Little-endian bit position in that word, starting at bit zero.
    pub bit: u8,
}

/// Resolve a register-indexed memory BT, BTS, BTR or BTC.
///
/// `index` is the original value of the second operand. Its low 16, 32 or
/// 64 bits are interpreted as signed, according to the **operand** size.
/// The word displacement is applied before address-size wrapping and
/// segment addition. A negative index can select a preceding word.
///
/// This leaves [usage] unchanged. Register destinations, immediate indices
/// and other instructions return [Error::Unsupported]. No memory is read,
/// and the result does not predict faults or bus transactions.
pub fn bit_string_use(i: &Instruction<'_>, index: u64) -> Result<BitStringUse> {
    check(i.profile)?;
    let op = forms::key(i.code);
    if !matches!(op, 0x1a3 | 0x1ab | 0x1b3 | 0x1bb) {
        return Err(Error::Unsupported);
    }
    let id = match i.operands() {
        [Operand::Reg(_), Operand::Reg(_)] => return Err(Error::Unsupported),
        [Operand::Mem(_), Operand::Reg(id)] => *id,
        _ => return Err(Error::Operand),
    };
    let bits = width(i);
    let signed = match bits {
        16 => i64::from(index as i16),
        32 => i64::from(index as i32),
        64 => index as i64,
        _ => return Err(Error::Operand),
    };
    let mods = i.modifiers;
    let addr = address_bits(i.profile, mods);
    let form = forms::form(op, forms::NONE, (bits / 8) as u8, addr, mods, 0)?;
    if form.id(mods) != i.code
        || mods & !(REX2 | LOCK | SEGMENT_MASK | ADDR_OVERRIDE | hints::PREFIXES) != 0
    {
        return Err(Error::Operand);
    }
    form.validate(i.profile, mods).map_err(|_| Error::Operand)?;
    if !i.available || !forms::available(form, i) {
        return Err(Error::Profile);
    }
    let mut nominal = None;
    usage(i, |u| {
        if let Usage::Memory(m) = u {
            nominal = Some(m);
        }
    })?;
    let mut memory = nominal.ok_or(Error::Operand)?;
    let limit = if i.profile.mode != 64 {
        8
    } else if mods & REX2 != 0 {
        32
    } else {
        16
    };
    let reg = Register::from_id(id)?;
    if !(33..=128).contains(&id)
        || reg.bits() != bits
        || reg.index() >= limit
        || memory.memory.width != bits
        || memory.vsib_bits != 0
        || memory.memory.target.is_some() && i.profile.mode != 64
    {
        return Err(Error::Operand);
    }
    // Validate the nominal address without requesting any actual values.
    memory
        .effective_address(0, |r, _, _| {
            (r != Register::AL && r.index() < limit).then_some(0)
        })
        .map_err(|_| Error::Operand)?;

    // The base can be unaligned. Select a whole word relative to that
    // base, never by clearing low address bits after summing the inputs.
    let bits = i64::from(bits);
    let delta = signed.div_euclid(bits) * (bits / 8);
    let bit = signed.rem_euclid(bits) as u8;
    let m = &mut memory.memory;
    m.displacement = m.displacement.wrapping_add(delta);
    if let Some(target) = m.target {
        m.target = Some(wrap(target.wrapping_add_signed(delta), addr));
    }
    Ok(BitStringUse { memory, bit })
}
