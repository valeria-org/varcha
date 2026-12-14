//! Evaluate one nominal memory expression, using only caller-supplied values.
use super::*;

impl MemoryUse {
    /// Resolve the effective offset, before adding any segment base.
    /// See [Self::virtual_address] for the register and lane convention.
    pub fn effective_address(
        &self,
        element: u8,
        read: impl FnMut(Register, u8, u8) -> Option<u64>,
    ) -> Result<u64> {
        virtual_address(
            self.memory,
            self.address_bits,
            self.vsib_bits,
            None,
            element,
            read,
        )
    }

    /// Resolve this memory use, including its segment base when present.
    ///
    /// The callback receives (register, element, element_bits). Both numbers
    /// are zero for scalar inputs, including segment **bases**. Supply zero
    /// for a flat segment. A VSIB index selects one 32- or 64-bit lane.
    /// Missing values return [Error::Context]. A lane outside the physical
    /// register, or a nonzero lane on a scalar address, returns [Error::Operand].
    ///
    /// This evaluates the nominal expression reported by [usage]. Inspect
    /// [UsageSummary::unknown] for dynamic adjustments or further accesses.
    /// No memory is read, and no segment limit, paging or fault checks run.
    pub fn virtual_address(
        &self,
        element: u8,
        read: impl FnMut(Register, u8, u8) -> Option<u64>,
    ) -> Result<u64> {
        virtual_address(
            self.memory,
            self.address_bits,
            self.vsib_bits,
            self.segment,
            element,
            read,
        )
    }
}

/// Evaluate a standalone x86 memory expression using the same rules as
/// [MemoryUse::virtual_address]. Use [usage] for instruction-dependent
/// adjustments such as POP, tile strides and MPX pointer registers.
pub fn virtual_address(
    memory: Memory,
    address_bits: u8,
    vsib_bits: u8,
    segment: Option<Register>,
    element: u8,
    mut read: impl FnMut(Register, u8, u8) -> Option<u64>,
) -> Result<u64> {
    let m = memory;
    if !matches!(address_bits, 16 | 32 | 64)
        || segment.is_some_and(|s| !s.is_segment())
        || !matches!(m.scale, 0 | 1 | 2 | 4 | 8)
        || address_bits == 16 && (m.scale > 1 || vsib_bits != 0)
        || m.target.is_some() && (m.base != 0 || m.index != 0 || m.scale > 1)
        || vsib_bits == 0 && element != 0
    {
        return Err(Error::Operand);
    }
    // Validate the entire expression before requesting any input. A missing
    // base must not hide an invalid lane or an inconsistent index register.
    let base = (m.base != 0).then(|| R::from_id(m.base)).transpose()?;
    let index = (m.index != 0).then(|| R::from_id(m.index)).transpose()?;
    let scalar = |reg: R| (33..=128).contains(&reg.id()) && reg.bits() == u16::from(address_bits);
    if base.is_some_and(|r| !scalar(r)) {
        return Err(Error::Operand);
    }
    match (index, vsib_bits) {
        (None, 0) => (),
        (Some(r), 0) if r == R::AL || scalar(r) => (),
        (Some(r), 32 | 64)
            if (133..=228).contains(&r.id())
                && u16::from(element) < r.bits() / u16::from(vsib_bits) => {}
        _ => return Err(Error::Operand),
    }

    let mut offset = m.target.unwrap_or(m.displacement as u64);
    if let Some(reg) = base {
        offset = offset.wrapping_add(read(reg, 0, 0).ok_or(Error::Context)?);
    }
    if let Some(reg) = index {
        let value = read(reg, element, vsib_bits).ok_or(Error::Context)?;
        let value = match vsib_bits {
            32 => value as i32 as u64,
            _ if reg == R::AL => u64::from(value as u8),
            _ => value,
        };
        // As in the encoder, a zero scale from a default-initialized memory
        // operand denotes unit scale.
        offset = offset.wrapping_add(value.wrapping_mul(u64::from(m.scale.max(1))));
    }
    let offset = wrap(offset, address_bits);
    if let Some(reg) = segment {
        Ok(offset.wrapping_add(read(reg, 0, 0).ok_or(Error::Context)?))
    } else {
        Ok(offset)
    }
}
