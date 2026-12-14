//! Encoded segment selectors and stack forms.
//! A memory MOV transfers a selector, irrespective of the selected GPR size.
use super::*;

impl Register {
    /// The ES segment register (segment field 0).
    pub const ES: Self = Self(253);
    /// The CS segment register (segment field 1).
    pub const CS: Self = Self(254);
    /// The SS segment register (segment field 2).
    pub const SS: Self = Self(255);
    /// The DS segment register (segment field 3).
    pub const DS: Self = Self(256);
    /// The FS segment register (segment field 4).
    pub const FS: Self = Self(257);
    /// The GS segment register (segment field 5).
    pub const GS: Self = Self(258);

    /// Segment encoding field, in ES, CS, SS, DS, FS, GS order.
    pub const fn segment(index: u8) -> Result<Self> {
        if index >= 6 {
            return Err(Error::Operand);
        }
        Ok(Self(Self::ES.0 + index as u16))
    }

    /// True for any of the six architectural segment registers.
    pub const fn is_segment(self) -> bool {
        self.0 >= Self::ES.0 && self.0 <= Self::GS.0
    }

    /// The two remaining field values have IDs for structural decoding.
    /// They cannot be supplied to a checked encoder.
    pub(super) const fn segment_field(self) -> bool {
        self.0 >= Self::ES.0 && self.0 <= Self::ES.0 + 7
    }
}

pub(super) fn mov_selector(p: Profile, op: u16, reg: Register) -> bool {
    if p.extensions_2 & EARLY_SEGMENT != 0 {
        return (Register::ES.id()..=Register::DS.id()).contains(&reg.id());
    }
    reg.is_segment() && !(op == 0x8e && reg == Register::CS)
}

pub(super) fn invalid_operand(p: Profile, op: u16, ops: &[Operand<'_>]) -> bool {
    match op {
        0x8c | 0x8e => {
            let index = usize::from(op == 0x8c);
            !matches!(ops.get(index), Some(Operand::Reg(id)) if mov_selector(p, op, Register(*id)))
        }
        _ => false,
    }
}

pub(super) fn stack_register(op: u16) -> Option<Register> {
    Some(match op {
        0x06 | 0x07 => Register::ES,
        0x0e | 0x0f => Register::CS,
        0x16 | 0x17 => Register::SS,
        0x1e | 0x1f => Register::DS,
        0x1a0 | 0x1a1 => Register::FS,
        0x1a8 | 0x1a9 => Register::GS,
        _ => return None,
    })
}

/// Save or restore a segment selector using a specified stack operand
/// width in bits. Stack address width and descriptor state are external.
#[cfg(feature = "encode")]
pub fn segment_stack(
    p: Profile,
    segment: Register,
    pop: bool,
    bits: u8,
) -> Result<Instruction<'static>> {
    if !segment.is_segment()
        || pop && segment == Register::CS && (p.extensions_2 & POP_CS == 0 || bits != 16)
        || !matches!(bits, 16 | 32 | 64)
    {
        return Err(Error::Operand);
    }
    let opcode = match segment {
        Register::FS => 0x1a0,
        Register::GS => 0x1a8,
        _ => 0x06 + 8 * u16::from(segment.index()),
    } + u16::from(pop);
    construct::make(p, opcode, forms::NONE, bits / 8, 0, &[segment.operand()])
}
