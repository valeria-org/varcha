//! Typed Power (`PPC32`/`PPC64`, `POWER8`–`POWER10`, and `VLE`) block
//! construction over the common layout engine.
#[cfg(feature = "alloc")]
pub use crate::block_asm::Assembled;
use crate::{Error, Instruction, Label, Operand, Outcome, Statement, Target, power};

/// A typed Power block builder. Label-bearing branch helpers defer displacement
/// encoding to layout, which widens `se_b`, `se_bl`, and `se_bc` on VLE and
/// expands out-of-range conditional branches under `BranchPolicy::Direct` or
/// `BranchPolicy::Indirect`.
pub type Assembler<'buf, 'data> = crate::block_asm::Builder<'buf, 'data, { Target::Power as u16 }>;

impl<'buf, 'data> Assembler<'buf, 'data> {
    fn emit_static(&mut self, result: crate::Result<Instruction<'static>>) -> Outcome<()> {
        let i = result.map_err(|e| self.error(e))?;
        self.append(Statement::Instruction(i))
    }

    fn emit_target_ref(
        &mut self,
        result: crate::Result<Instruction<'static>>,
        label: Label,
    ) -> Outcome<()> {
        let i = result.map_err(|e| self.error(e))?;
        let slot = i
            .operands()
            .iter()
            .position(|o| matches!(o, Operand::Target(_)))
            .ok_or_else(|| self.error(Error::Operand))?;
        self.push(Statement::Reference(i, slot, label))
    }

    /// Check `i`, refresh derived fields, detach any source bytes, and append it.
    pub fn exact(&mut self, i: &Instruction<'data>) -> Outcome<()> {
        if i.profile != self.profile {
            return Err(self.error(Error::Profile));
        }
        let owned = power::exact(i).map_err(|e| self.error(e))?;
        self.append(Statement::Instruction(owned))
    }

    /// Check `i`, detach any source bytes, and bind `operand` to `label`.
    pub fn reference(
        &mut self,
        i: &Instruction<'data>,
        operand: usize,
        label: Label,
    ) -> Outcome<()> {
        if i.profile != self.profile {
            return Err(self.error(Error::Profile));
        }
        let owned = power::exact(i).map_err(|e| self.error(e))?;
        self.push(Statement::Reference(owned, operand, label))
    }

    /// Append an instruction selected by mnemonic at address `0`.
    pub fn select(&mut self, mnemonic: &str, args: &[Operand<'_>]) -> Outcome<()> {
        self.select_at(0, mnemonic, args)
    }

    /// Append an instruction selected by mnemonic at explicit address `ip`.
    pub fn select_at(&mut self, ip: u64, mnemonic: &str, args: &[Operand<'_>]) -> Outcome<()> {
        self.emit_static(power::select(self.profile, ip, mnemonic, args))
    }

    /// Append `nop` (`se_nop` on VLE profiles).
    pub fn nop(&mut self) -> Outcome<()> {
        let name = if self.profile.options & power::VLE != 0 {
            "se_nop"
        } else {
            "nop"
        };
        self.select(name, &[])
    }

    /// Append `blr` (`se_blr` on VLE profiles).
    pub fn blr(&mut self) -> Outcome<()> {
        let name = if self.profile.options & power::VLE != 0 {
            "se_blr"
        } else {
            "blr"
        };
        self.select(name, &[])
    }

    /// Append classic `addi rt, ra, imm`.
    pub fn addi(&mut self, rt: u8, ra: u8, imm: i16) -> Outcome<()> {
        self.emit_static(power::addi(self.profile, 0, rt, ra, imm))
    }

    /// Append `b label` (`se_b`, widened to `e_b` when needed on VLE).
    pub fn b(&mut self, label: Label) -> Outcome<()> {
        let inst = if self.profile.options & power::VLE != 0 {
            power::select(self.profile, 0, "se_b", &[Operand::Target(0)])
        } else {
            power::branch(self.profile, 0, 0, false, false)
        };
        self.emit_target_ref(inst, label)
    }

    /// Append `bl label` (`se_bl`, widened to `e_bl` when needed on VLE).
    pub fn bl(&mut self, label: Label) -> Outcome<()> {
        let inst = if self.profile.options & power::VLE != 0 {
            power::select(self.profile, 0, "se_bl", &[Operand::Target(0)])
        } else {
            power::branch(self.profile, 0, 0, false, true)
        };
        self.emit_target_ref(inst, label)
    }

    /// Append conditional branch `bc bo, bi, label` (`e_bc` on VLE profiles).
    pub fn bc(&mut self, bo: u8, bi: u8, label: Label) -> Outcome<()> {
        let name = if self.profile.options & power::VLE != 0 {
            "e_bc"
        } else {
            "bc"
        };
        let args = [
            Operand::Imm(u64::from(bo)),
            Operand::Imm(u64::from(bi)),
            Operand::Target(0),
        ];
        self.emit_target_ref(power::select(self.profile, 0, name, &args), label)
    }
}
