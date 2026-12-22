//! SAVE/RESTORE. A register bit is its architectural GPR number.
//! Arguments are saved at the incoming SP and are never restored.
use super::*;

/// Decoded MIPS16e `save`/`restore` stack frame descriptor.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Frame {
    /// Bitmask of saved argument GPRs (`$4..=$7`).
    pub arguments: u32,
    /// Stack frame size adjustment in bytes.
    pub bytes: u16,
    /// Bitmask of saved or restored GPRs.
    pub registers: u32,
}

impl Frame {
    pub(super) fn unpack(h: u32, w: u32) -> Result<Self> {
        let fields = h & 15;
        if fields == 15 {
            return Err(Error::Invalid);
        }
        let args = match fields {
            11 => 0,
            14 => 4,
            _ => fields >> 2,
        };
        let statics = match fields {
            11 => 4,
            14 => 0,
            _ => fields & 3,
        };
        let xs = h >> 8 & 7;
        let mut registers = ((1u32 << statics) - 1) << (8 - statics);
        registers |= ((1 << xs.min(6)) - 1) << 18;
        if xs == 7 {
            registers |= 1 << 30;
        }
        if w & 64 != 0 {
            registers |= 1 << 31;
        }
        if w & 32 != 0 {
            registers |= 1 << 16;
        }
        if w & 16 != 0 {
            registers |= 1 << 17;
        }
        let units = if h == 0 && w & 15 == 0 {
            16
        } else {
            h & 240 | w & 15
        };
        Ok(Self {
            arguments: ((1 << args) - 1) << 4,
            bytes: (units * 8) as u16,
            registers,
        })
    }

    /// Extract and validate a [`Frame`] from a `save` or `restore` instruction.
    pub fn from_instruction(i: &Instruction<'_>) -> Result<Self> {
        check(i.profile, i.ip)?;
        if i.profile.options & MIPS16 == 0 {
            return Err(Error::Profile);
        }
        let (f, ext) = Form::from_code(i.code)?;
        if !matches!(f, Save | Restore) {
            return Err(Error::Operand);
        }
        let [Imm(args), Imm(bytes), Imm(regs)] = i.operands() else {
            return Err(Error::Operand);
        };
        let result = Self {
            arguments: u32::try_from(*args).map_err(|_| Error::Range)?,
            bytes: u16::try_from(*bytes).map_err(|_| Error::Range)?,
            registers: u32::try_from(*regs).map_err(|_| Error::Range)?,
        };
        result.bits(ext)?;
        Ok(result)
    }

    /// Return the three immediate operands representing this frame.
    pub fn operands(self) -> [Operand<'static>; 3] {
        [
            Imm(self.arguments.into()),
            Imm(self.bytes.into()),
            Imm(self.registers.into()),
        ]
    }

    pub(super) fn bits(self, extended: bool) -> Result<u32> {
        if self.bytes & 7 != 0 {
            return Err(Error::Alignment);
        }
        if self.bytes > 2040 || !extended && !(8..=128).contains(&self.bytes) {
            return Err(Error::Range);
        }
        let args = self.arguments.count_ones();
        let statics = (self.registers & 0xf0).count_ones();
        if args + statics > 4 {
            return Err(Error::Operand);
        }
        let fields = match (args, statics) {
            (0, 4) => 11,
            (4, 0) => 14,
            _ => args << 2 | statics,
        };
        let xs = (self.registers & 0x40fc_0000).count_ones();
        let units = u32::from(self.bytes) / 8;
        let w = (self.registers >> 25 & 64)
            | (self.registers >> 11 & 32)
            | (self.registers >> 13 & 16)
            | (units & 15);
        let h = if extended {
            0xf000 | xs << 8 | (units & 240) | fields
        } else {
            0
        };
        // Check the argument prefix, suffix of statics, consecutive xsregs
        // and all foreign bits in the public masks. No mask is truncated.
        if Self::unpack(h, w)? != self {
            return Err(Error::Operand);
        }
        Ok((h & 0x7ff) << 16 | w)
    }

    /// The stack transfers in architectural access order. Offsets are bytes
    /// relative to the original SP. RESTORE loads the high-address registers
    /// first after adding the frame size to its base.
    pub fn transfers(self, restore: bool) -> Result<impl Iterator<Item = (u8, i16)>> {
        self.bits(true)?;
        let incoming = if restore { 0 } else { self.arguments };
        let start = if restore { self.bytes as i16 } else { 0 };
        let args = (4u8..=7)
            .filter(move |r| incoming & (1 << r) != 0)
            .map(|r| (r, i16::from(r - 4) * 4));
        let regs = (4u8..=31)
            .rev()
            .filter(move |r| self.registers & (1 << r) != 0)
            .enumerate()
            .map(move |(n, r)| (r, start - 4 * (n as i16 + 1)));
        Ok(args.chain(regs))
    }
}

#[cfg(feature = "format")]
pub(crate) fn render(
    i: &Instruction<'_>,
    out: &mut varcha_core::printing::Printer<'_, '_>,
) -> core::fmt::Result {
    use varcha_core::printing::Role;
    let frame = Frame::from_instruction(i).map_err(|_| core::fmt::Error)?;
    let mut first = true;
    for (n, mask) in [(0, frame.arguments), (1, 0), (2, frame.registers)] {
        if n == 1 {
            out.separator(first)?;
            first = false;
            out.operand(n);
            out.unsigned(frame.bytes.into())?;
            continue;
        }
        for r in [31, 16, 17, 18, 19, 20, 21, 22, 23, 30, 4, 5, 6, 7] {
            if mask & (1u32 << r) != 0 {
                out.separator(first)?;
                first = false;
                out.operand(n);
                out.tag(Role::Register, format_args!("${r}"))?;
            }
        }
    }
    Ok(())
}
