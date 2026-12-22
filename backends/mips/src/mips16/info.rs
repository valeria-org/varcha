use super::*;

/// Explicit and implicit register accesses for normal completion. Counts of
/// data bytes exclude instruction fetch. For conditional stores and partial
/// word transfers, counts are upper bounds. See `e2::detail` for the lower
/// bounds and address-dependent counts. GPR 0 is the hardwired constant.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Access {
    /// Bitmask of GPRs read (excluding `$0`).
    pub gpr_read: u32,
    /// Bitmask of GPRs written (excluding `$0`).
    pub gpr_written: u32,
    /// Whether the HI register is read.
    pub hi_read: bool,
    /// Whether the LO register is read.
    pub lo_read: bool,
    /// Whether the HI register is written.
    pub hi_written: bool,
    /// Whether the LO register is written.
    pub lo_written: bool,
    /// Upper bound on data bytes read from memory.
    pub memory_read: u8,
    /// Upper bound on data bytes written to memory.
    pub memory_written: u8,
    /// Whether the instruction observes PC.
    pub reads_pc: bool,
    /// Value written to GPR 31 on a call, including the MIPS16e ISA bit.
    pub link: Option<u32>,
    /// Known additive adjustment, for SAVE, RESTORE and ADJSP.
    pub stack_adjustment: Option<i16>,
    /// JALX toggles the current ISA mode. Register jumps select from bit 0.
    pub exchange: bool,
    /// Whether bit 0 of the target register selects ISA mode.
    pub mode_from_register: bool,
}

pub(super) fn explicit(i: &Instruction<'_>, width: u16, store: bool) -> Result<Access> {
    let mut a = Access::default();
    let bit = |r: u16| 1u32.checked_shl(r.into()).ok_or(Error::Operand);
    for (n, op) in i.operands().iter().enumerate() {
        match *op {
            Reg(r) if r != 0 => {
                if i.effects.reads & (1 << n) != 0 {
                    a.gpr_read |= bit(r)?;
                }
                if i.effects.writes & (1 << n) != 0 {
                    a.gpr_written |= bit(r)?;
                }
            }
            Mem(m) => {
                if m.target.is_none() && m.base != 0 {
                    a.gpr_read |= bit(m.base)?;
                }
                let bytes = (width / 8) as u8;
                if store {
                    a.memory_written = bytes;
                } else {
                    a.memory_read = bytes;
                }
            }
            _ => {}
        }
    }
    Ok(a)
}

/// Inspect a decoded or assembled record, including implicit T ($24), link
/// and stack register transfers. Rebuild stale records after changing form.
pub fn access(i: &Instruction<'_>) -> Result<Access> {
    check(i.profile, i.ip)?;
    if i.profile.options & MIPS16 == 0 {
        return Err(Error::Profile);
    }
    if let Some(form) = e2::Form::from_code(i.code) {
        return e2::access(i, form);
    }
    let (form, _) = Form::from_code(i.code)?;
    let mut a = explicit(i, form.width(), matches!(form, Sb | Sh | Sw | SwSp | SwRa))?;
    a.reads_pc = matches!(
        form,
        B | Bteqz | Btnez | Beqz | Bnez | Jal | Jalx | Jalr | Jalrc | AddiuPc | LwPc
    );
    a.mode_from_register = matches!(form, Jr | Jrc | JrRa | JrcRa | Jalr | Jalrc);
    a.exchange = form == Jalx;
    match form {
        Save | Restore => {
            let frame = Frame::from_instruction(i)?;
            a.gpr_read |= 1 << 29;
            a.gpr_written |= 1 << 29;
            if form == Save {
                let stored = frame.registers | frame.arguments;
                a.gpr_read |= stored;
                a.memory_written = stored.count_ones() as u8 * 4;
                a.stack_adjustment = Some(-(frame.bytes as i16));
            } else {
                a.gpr_written |= frame.registers;
                a.memory_read = frame.registers.count_ones() as u8 * 4;
                a.stack_adjustment = Some(frame.bytes as i16);
            }
        }
        AdjustSp => {
            let Signed(n) = i.operands[1] else {
                return Err(Error::Operand);
            };
            a.stack_adjustment = Some(i16::try_from(n).map_err(|_| Error::Range)?);
        }
        Jal | Jalx | Jalr | Jalrc => {
            let delta = match form {
                Jalrc => 2,
                Jalr => 4,
                _ => 6,
            };
            a.link = Some((i.ip as u32).wrapping_add(delta) | 1);
            a.gpr_written |= 1 << 31;
        }
        Cmp | Cmpi | Slt | Sltu | Slti | Sltiu => a.gpr_written |= 1 << 24,
        Bteqz | Btnez => a.gpr_read |= 1 << 24,
        Mult | Multu | Div | Divu => {
            a.hi_written = true;
            a.lo_written = true;
        }
        Mfhi => a.hi_read = true,
        Mflo => a.lo_read = true,
        _ => {}
    }
    Ok(a)
}
