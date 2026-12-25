//! Typed CPython 3.11/3.12 baseline block construction over the common layout engine.
#[cfg(feature = "alloc")]
pub use crate::block_asm::Assembled;
use crate::{Error, Instruction, Label, Outcome, Statement, Target, cpython};
use varcha_core::Operand;

/// A typed CPython baseline wordcode block builder. Label-bearing jumps let
/// layout insert the minimum required `EXTENDED_ARG` prefixes automatically.
pub type Assembler<'buf, 'data> =
    crate::block_asm::Builder<'buf, 'data, { Target::CPython as u16 }>;

impl<'buf, 'data> Assembler<'buf, 'data> {
    fn emit_static(&mut self, result: crate::Result<Instruction<'static>>) -> Outcome<()> {
        let i = result.map_err(|e| self.error(e))?;
        self.append(Statement::Instruction(i))
    }

    /// Check `i`, refresh derived fields, detach any source bytes, and append it.
    pub fn exact(&mut self, i: &Instruction<'data>) -> Outcome<()> {
        if i.profile != self.profile {
            return Err(self.error(Error::Profile));
        }
        let owned = cpython::exact(i).map_err(|e| self.error(e))?;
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
        let owned = cpython::exact(i).map_err(|e| self.error(e))?;
        self.push(Statement::Reference(owned, operand, label))
    }

    /// Append a baseline instruction from an opcode byte and [`cpython::Argument`].
    pub fn op(&mut self, code: u8, arg: cpython::Argument) -> Outcome<()> {
        self.emit_static(cpython::assemble_for(self.profile, code, arg))
    }

    /// Append an argumentless baseline instruction (`code < 90`).
    pub fn op_none(&mut self, code: u8) -> Outcome<()> {
        self.op(code, cpython::Argument::None)
    }

    /// Append a non-jump baseline instruction with packed `oparg`.
    pub fn op_arg(&mut self, code: u8, arg: u32) -> Outcome<()> {
        self.op(code, cpython::Argument::Oparg(arg))
    }

    /// Append `COMPARE_OP` with the active release's canonical specialization mask.
    pub fn compare(&mut self, predicate: cpython::Comparison) -> Outcome<()> {
        self.emit_static(cpython::compare(self.profile, predicate))
    }

    /// Append `LOAD_ATTR`, `LOAD_METHOD`, or `LOAD_SUPER_ATTR` for the active release.
    pub fn load_attr(
        &mut self,
        index: u32,
        method: bool,
        receiver: cpython::Receiver,
    ) -> Outcome<()> {
        self.emit_static(cpython::load_attr(self.profile, index, method, receiver))
    }

    /// Append a baseline instruction selected by mnemonic and operands.
    pub fn select(&mut self, mnemonic: &str, args: &[Operand<'_>]) -> Outcome<()> {
        self.emit_static(cpython::select(self.profile, 0, mnemonic, args))
    }

    /// Append any jump opcode bound to `label`, computing `EXTENDED_ARG` prefixes at layout time.
    pub fn jump(&mut self, code: u8, label: Label) -> Outcome<()> {
        let i = cpython::assemble_for(self.profile, code, cpython::Argument::Target(0))
            .map_err(|e| self.error(e))?;
        self.push(Statement::Reference(i, 0, label))
    }

    /// Append `JUMP_FORWARD` (110) bound to `label`.
    pub fn jump_forward(&mut self, label: Label) -> Outcome<()> {
        self.jump(110, label)
    }

    /// Append `JUMP_BACKWARD` (140) bound to `label`.
    pub fn jump_backward(&mut self, label: Label) -> Outcome<()> {
        self.jump(140, label)
    }

    /// Append `POP_JUMP_FORWARD_IF_FALSE` (114) bound to `label`.
    pub fn pop_jump_if_false(&mut self, label: Label) -> Outcome<()> {
        self.jump(114, label)
    }

    /// Append `POP_JUMP_FORWARD_IF_TRUE` (115) bound to `label`.
    pub fn pop_jump_if_true(&mut self, label: Label) -> Outcome<()> {
        self.jump(115, label)
    }
}
