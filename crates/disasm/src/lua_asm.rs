//! Typed PUC Lua and LuaJIT block construction over the common layout engine.
#[cfg(feature = "alloc")]
pub use crate::block_asm::Assembled;
use crate::{Error, Instruction, Label, Outcome, Statement, Target, lua};
use varcha_core::Operand;

/// A typed Lua or LuaJIT block builder. Label-bearing branch helpers defer
/// relative word offsets to layout and enforce companion-word integrity.
pub type Assembler<'buf, 'data> = crate::block_asm::Builder<'buf, 'data, { Target::Lua as u16 }>;

impl<'buf, 'data> Assembler<'buf, 'data> {
    fn emit_checked(&mut self, result: crate::Result<Instruction<'data>>) -> Outcome<()> {
        let i = result.map_err(|e| self.error(e))?;
        self.append(Statement::Instruction(i))
    }

    /// Check `i`, refresh derived fields, detach any source bytes, and append it.
    pub fn exact(&mut self, i: &Instruction<'data>) -> Outcome<()> {
        if i.profile != self.profile {
            return Err(self.error(Error::Profile));
        }
        let owned = lua::exact(i).map_err(|e| self.error(e))?;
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
        let owned = lua::exact(i).map_err(|e| self.error(e))?;
        self.push(Statement::Reference(owned, operand, label))
    }

    /// Append an instruction constructed from a raw dialect opcode number and operands.
    pub fn emit_op(&mut self, opcode: u8, operands: &[Operand<'data>]) -> Outcome<()> {
        self.emit_checked(lua::assemble(self.profile, opcode, operands))
    }

    /// Append an instruction selected by case-insensitive ASCII mnemonic and operands.
    pub fn select(&mut self, mnemonic: &str, operands: &[Operand<'data>]) -> Outcome<()> {
        self.emit_checked(lua::select(self.profile, 0, mnemonic, operands))
    }

    /// Append an unconditional `JMP` targeting `label` using the active dialect's
    /// canonical opcode and operand shape.
    pub fn jump(&mut self, label: Label) -> Outcome<()> {
        let (opcode, slot, ops): (u8, usize, &[Operand<'static>]) = match self.profile.mode {
            51 => (22, 0, &[Operand::Target(0)]),
            52 => (23, 1, &[Operand::Imm(0), Operand::Target(0)]),
            53 => (30, 1, &[Operand::Imm(0), Operand::Target(0)]),
            54 => (56, 0, &[Operand::Target(0)]),
            210 | 211 => (88, 1, &[Operand::Reg(0), Operand::Target(0)]),
            _ => return Err(self.error(Error::Profile)),
        };
        let i = lua::assemble(self.profile, opcode, ops).map_err(|e| self.error(e))?;
        self.push(Statement::Reference(i, slot, label))
    }

    /// Append any branch opcode whose [`Operand::Target`] sits in `target_slot`,
    /// binding it to `label`.
    pub fn branch_op(
        &mut self,
        opcode: u8,
        operands: &[Operand<'data>],
        target_slot: usize,
        label: Label,
    ) -> Outcome<()> {
        let i = lua::assemble(self.profile, opcode, operands).map_err(|e| self.error(e))?;
        self.push(Statement::Reference(i, target_slot, label))
    }
}
