//! Intersegment CALL and JMP. The encoded offset precedes the selector.
//! Neither a selector nor its offset is a flat linear branch destination.
use super::*;

/// A pointer carried by a direct far CALL or JMP. Code-segment translation,
/// gate lookup, stack switching and descriptor checks are external CPU state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FarPointer {
    selector: u16,
    offset: u32,
    offset_bits: u8,
}

impl FarPointer {
    /// A pointer with a 16-bit offset (ptr16:16).
    pub const fn new16(selector: u16, offset: u16) -> Self {
        Self {
            selector,
            offset: offset as u32,
            offset_bits: 16,
        }
    }

    /// A pointer with a 32-bit offset (ptr16:32).
    pub const fn new32(selector: u16, offset: u32) -> Self {
        Self {
            selector,
            offset,
            offset_bits: 32,
        }
    }

    /// The 16-bit code segment selector.
    pub const fn selector(self) -> u16 {
        self.selector
    }

    /// The offset within the segment, zero-extended to 32 bits.
    pub const fn offset(self) -> u32 {
        self.offset
    }

    /// Width of the encoded offset in bits: 16 or 32.
    pub const fn offset_bits(self) -> u8 {
        self.offset_bits
    }

    /// One packed immediate, with the 16-bit selector above the offset.
    pub const fn operand(self) -> Operand<'static> {
        Operand::Imm(((self.selector as u64) << self.offset_bits) | self.offset as u64)
    }

    pub(super) fn unpack(operand: Operand<'_>, bits: u16) -> Result<Self> {
        let Operand::Imm(value) = operand else {
            return Err(Error::Operand);
        };
        match bits {
            16 if value >> 32 == 0 => Ok(Self::new16((value >> 16) as u16, value as u16)),
            32 if value >> 48 == 0 => Ok(Self::new32((value >> 32) as u16, value as u32)),
            16 | 32 => Err(Error::Range),
            _ => Err(Error::Operand),
        }
    }
}

pub(super) fn indirect(op: u16, group: u8) -> bool {
    op == 0xff && matches!(group, 3 | 5)
}

/// Offset component of a direct or memory far pointer, excluding its selector.
/// The returned width describes the encoded form even if execution is unavailable.
pub fn far_offset_bits(i: &Instruction<'_>) -> Option<u16> {
    if i.profile.target != Target::X86 {
        return None;
    }
    let op = forms::key(i.code);
    let group = ((i.code >> 10) & 15) as u8;
    let bits = width(i);
    if (matches!(op, 0x9a | 0xea) && group == forms::NONE && matches!(bits, 16 | 32))
        || (indirect(op, group) && matches!(bits, 16 | 32 | 64))
    {
        Some(bits)
    } else {
        None
    }
}

/// Unpack a direct far CALL or JMP. This never dereferences memory.
pub fn far_pointer(i: &Instruction<'_>) -> Option<FarPointer> {
    if !matches!(forms::key(i.code), 0x9a | 0xea) || i.operands().len() != 1 {
        return None;
    }
    FarPointer::unpack(i.operands[0], far_offset_bits(i)?).ok()
}

/// Direct far CALL with an inline selector and offset.
#[cfg(feature = "encode")]
pub fn far_call(p: Profile, pointer: FarPointer) -> Result<Instruction<'static>> {
    construct::make(
        p,
        0x9a,
        forms::NONE,
        pointer.offset_bits / 8,
        0,
        &[pointer.operand()],
    )
}

/// Direct far JMP with an inline selector and offset.
#[cfg(feature = "encode")]
pub fn far_jmp(p: Profile, pointer: FarPointer) -> Result<Instruction<'static>> {
    construct::make(
        p,
        0xea,
        forms::NONE,
        pointer.offset_bits / 8,
        0,
        &[pointer.operand()],
    )
}

/// Indirect far CALL or JMP. Memory width includes the 16-bit selector
/// and is 32, 48, or (on Intel in long mode only) 80 bits.
#[cfg(feature = "encode")]
pub fn far_indirect(p: Profile, call: bool, mem: Memory) -> Result<Instruction<'static>> {
    let size = match mem.width {
        32 => 2,
        48 => 4,
        80 => 8,
        _ => return Err(Error::Operand),
    };
    construct::make(
        p,
        0xff,
        if call { 3 } else { 5 },
        size,
        0,
        &[Operand::Mem(mem)],
    )
}
