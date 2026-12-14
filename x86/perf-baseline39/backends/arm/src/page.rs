//! An explicitly associated A64 ADRP and one LO12 consumer.
//! Templates retain their non-address operands, register classes and form.
//! Layout binds the two statements to an absolute, source or symbolic address.
//! This module handles the architectural checks without interpreting labels.
use super::*;

const LOW: u64 = 4095;

/// The checked first member. Only X0 through X30 can carry a page address.
#[derive(Clone, Copy, Debug)]
pub struct Head<'a> {
    instruction: Instruction<'a>,
    register: u16,
    page: u64,
}

/// Checked adjacent instructions with a byte-scaled low field.
#[derive(Clone, Copy, Debug)]
pub struct Pair<'a> {
    head: Head<'a>,
    low: Instruction<'a>,
    offset: u64,
    scale: u8,
}

impl<'a> Head<'a> {
    /// Check the ADRP template independently of its eventual destination.
    pub fn new(instruction: Instruction<'a>) -> Result<Self> {
        if instruction.profile.target != Target::Arm
            || instruction.profile.mode != 64
            || !instruction.available
        {
            return Err(Error::Profile);
        }
        if !matches!(instruction.bytes.len(), 0 | 4) {
            return Err(Error::Context);
        }
        let [Reg(register @ 32..=62), To(page), ..] = instruction.operands else {
            return Err(Error::Operand);
        };
        if instruction.code != 0x9000_0000 {
            return Err(Error::Operand);
        }
        if page & LOW != 0 {
            return Err(Error::Alignment);
        }
        // Check the instruction's shape even for an unresolved or edited
        // template whose final label is out of reach from the original PC.
        let mut check = instruction;
        check.operands[1] = To(instruction.ip & !LOW);
        encode(&check, instruction.ip, &mut [0; 4])?;
        Ok(Self {
            instruction,
            register,
            page,
        })
    }

    /// Check a 64-bit, unshifted ADD immediate or an unsigned-offset transfer
    /// through the ADRP destination. A decoded span must remain contiguous.
    /// Two constructed templates have no original addresses to preserve.
    pub fn pair(self, low: Instruction<'a>) -> Result<Pair<'a>> {
        let high = self.instruction;
        if high.profile != low.profile || !low.available {
            return Err(Error::Profile);
        }
        if high.bytes.is_empty() != low.bytes.is_empty()
            || !high.bytes.is_empty()
                && (low.bytes.len() != 4 || high.ip.checked_add(4) != Some(low.ip))
        {
            return Err(Error::Context);
        }
        let (offset, scale) = match low.operands {
            [Reg(_), Reg(base), Imm(off), Imm(0), Operand::None]
                if low.code == 0x9100_0000 && base == self.register =>
            {
                (off, 1)
            }
            [Reg(_), Mem(m), Operand::None, Operand::None, Operand::None]
                if matches!(low.code & 0x3f00_0000, 0x3900_0000 | 0x3d00_0000)
                    && m.base == self.register
                    && m.target.is_none()
                    && matches!(m.width, 8 | 16 | 32 | 64 | 128) =>
            {
                (
                    u64::try_from(m.displacement).map_err(|_| Error::Range)?,
                    (m.width / 8) as u8,
                )
            }
            _ => return Err(Error::Operand),
        };
        // A scaled unsigned offset may span multiple pages in the ISA.
        // LO12 explicitly denotes an offset inside one 4 KiB page.
        if offset > LOW {
            return Err(Error::Range);
        }
        encode(&low, low.ip, &mut [0; 4])?;
        Ok(Pair {
            head: self,
            low,
            offset,
            scale,
        })
    }
}

impl Pair<'_> {
    /// Complete address represented by the two original fields.
    pub fn address(&self) -> u64 {
        self.head.page | self.offset
    }

    /// Byte alignment required of the complete address.
    /// Sign-extending loads use the datum size, independent of destination width.
    pub fn scale(&self) -> u8 {
        self.scale
    }

    /// Rebuild both instructions at their final addresses. Page arithmetic is
    /// exact in a linear address space and cannot wrap through zero.
    /// Validate both members even for a sizing call with an empty buffer.
    pub fn encode(&self, ip: u64, target: u64, out: &mut [u8]) -> Result<usize> {
        let next = ip.checked_add(8).ok_or(Error::Overflow)? - 4;
        if ip & 3 != 0 || target & (u64::from(self.scale) - 1) != 0 {
            return Err(Error::Alignment);
        }
        let delta = i128::from(target >> 12) - i128::from(ip >> 12);
        if !(-(1 << 20)..(1 << 20)).contains(&delta) {
            return Err(Error::Range);
        }
        let mut high = self.head.instruction;
        let mut low = self.low;
        high.operands[1] = To(target & !LOW);
        let offset = target & LOW;
        if let Mem(ref mut memory) = low.operands[1] {
            memory.displacement = offset as i64;
        } else {
            low.operands[2] = Imm(offset);
        }
        let mut bytes = [0; 8];
        encode(&high, ip, &mut bytes[..4])?;
        encode(&low, next, &mut bytes[4..])?;
        varcha_core::emit(out, &bytes)
    }
}
