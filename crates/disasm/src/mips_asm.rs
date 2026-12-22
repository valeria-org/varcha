//! Typed MIPS (`MIPS32`/`MIPS64`, microMIPS, and `MIPS16e`/`MIPS16e2`) block
//! construction over the common layout engine.
#[cfg(feature = "alloc")]
pub use crate::block_asm::Assembled;
use crate::{Error, Instruction, Label, Operand, Outcome, Statement, Target, mips};

/// A typed MIPS block builder. Label-bearing branch and jump helpers defer
/// displacement encoding to layout, keeping delay-slot groups adjacent.
pub type Assembler<'buf, 'data> = crate::block_asm::Builder<'buf, 'data, { Target::Mips as u16 }>;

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
        let owned = mips::exact(i).map_err(|e| self.error(e))?;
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
        let owned = mips::exact(i).map_err(|e| self.error(e))?;
        self.push(Statement::Reference(owned, operand, label))
    }

    /// Append an instruction selected by mnemonic at address `0`.
    pub fn select(&mut self, mnemonic: &str, args: &[Operand<'_>]) -> Outcome<()> {
        self.select_at(0, mnemonic, args)
    }

    /// Append an instruction selected by mnemonic at explicit address `ip`.
    pub fn select_at(&mut self, ip: u64, mnemonic: &str, args: &[Operand<'_>]) -> Outcome<()> {
        self.emit_static(mips::select(self.profile, ip, mnemonic, args))
    }

    /// Append `nop`.
    pub fn nop(&mut self) -> Outcome<()> {
        self.select("nop", &[])
    }

    /// Append `addiu rt, rs, imm` using the profile's encoding (standard, microMIPS, or MIPS16e).
    pub fn addiu(&mut self, rt: u8, rs: u8, imm: i16) -> Outcome<()> {
        self.emit_static(mips::addiu(self.profile, 0, rt, rs, imm))
    }

    /// Append `beq rs, rt, label` (or MIPS16e `b`/`beqz` when applicable).
    pub fn beq(&mut self, rs: u8, rt: u8, label: Label) -> Outcome<()> {
        self.emit_target_ref(mips::beq(self.profile, 0, rs, rt, 0, false), label)
    }

    /// Append `beql rs, rt, label` (pre-R6 standard MIPS branch-likely).
    pub fn beql(&mut self, rs: u8, rt: u8, label: Label) -> Outcome<()> {
        self.emit_target_ref(mips::beq(self.profile, 0, rs, rt, 0, true), label)
    }

    /// Append `bne rs, rt, label`.
    pub fn bne(&mut self, rs: u8, rt: u8, label: Label) -> Outcome<()> {
        let args = [
            Operand::Reg(u16::from(rs)),
            Operand::Reg(u16::from(rt)),
            Operand::Target(0),
        ];
        self.emit_target_ref(mips::select(self.profile, 0, "bne", &args), label)
    }

    /// Append an unconditional branch `b label`.
    pub fn b(&mut self, label: Label) -> Outcome<()> {
        self.emit_target_ref(
            mips::select(self.profile, 0, "b", &[Operand::Target(0)]),
            label,
        )
    }

    /// Append a Release 6 compact unconditional branch `bc label` (no delay slot).
    pub fn bc(&mut self, label: Label) -> Outcome<()> {
        self.emit_target_ref(
            mips::select(self.profile, 0, "bc", &[Operand::Target(0)]),
            label,
        )
    }

    /// Append a jump `j label`.
    pub fn j(&mut self, label: Label) -> Outcome<()> {
        self.emit_target_ref(
            mips::select(self.profile, 0, "j", &[Operand::Target(0)]),
            label,
        )
    }

    /// Append a jump-and-link `jal label`.
    pub fn jal(&mut self, label: Label) -> Outcome<()> {
        self.emit_target_ref(
            mips::select(self.profile, 0, "jal", &[Operand::Target(0)]),
            label,
        )
    }
}
