//! Typed WebAssembly block construction over the common layout engine.
#[cfg(feature = "alloc")]
pub use crate::block_asm::Assembled;
use crate::{Error, Instruction, Label, Outcome, Statement, Target, wasm};
use varcha_core::Operand;

/// A typed WebAssembly operator stream builder. Uses the shared layout engine
/// for sequential packing, raw data, alignment, and label placement.
pub type Assembler<'buf, 'data> = crate::block_asm::Builder<'buf, 'data, { Target::Wasm as u16 }>;

impl<'buf, 'data> Assembler<'buf, 'data> {
    fn emit_checked(&mut self, result: crate::Result<Instruction<'data>>) -> Outcome<()> {
        let i = result.map_err(|e| self.error(e))?;
        self.append(Statement::Instruction(i))
    }

    fn emit_static(&mut self, result: crate::Result<Instruction<'static>>) -> Outcome<()> {
        let i = result.map_err(|e| self.error(e))?;
        self.append(Statement::Instruction(i))
    }

    /// Check `i`, refresh derived fields, detach any source bytes, and append it.
    pub fn exact(&mut self, i: &Instruction<'data>) -> Outcome<()> {
        if i.profile != self.profile {
            return Err(self.error(Error::Profile));
        }
        let owned = wasm::exact(i).map_err(|e| self.error(e))?;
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
        let owned = wasm::exact(i).map_err(|e| self.error(e))?;
        self.push(Statement::Reference(owned, operand, label))
    }

    /// Append an instruction constructed from full opcode ID `code` and operands.
    pub fn inst(&mut self, code: u32, ops: &[Operand<'data>]) -> Outcome<()> {
        self.emit_checked(wasm::instruction(self.profile, code, ops))
    }

    /// Append an instruction selected by mnemonic, operands, and optional exact opcode ID.
    pub fn select(
        &mut self,
        mnemonic: &str,
        operands: &[Operand<'data>],
        code: Option<u32>,
    ) -> Outcome<()> {
        self.emit_checked(wasm::select_code(self.profile, 0, mnemonic, operands, code))
    }

    /// Append an instruction built from a complete encoded template slice.
    pub fn from_encoding(&mut self, wire: &'data [u8]) -> Outcome<()> {
        self.emit_checked(wasm::from_encoding(self.profile, wire))
    }

    /// Append a direct or indirect tail call (`TAIL_CALL` option required).
    pub fn tail_call(&mut self, target: wasm::TailCall) -> Outcome<()> {
        self.emit_static(wasm::tail_call(self.profile, target))
    }

    /// Append `br_table` encoding `depths` into caller-owned `storage`.
    pub fn br_table(
        &mut self,
        depths: &[u32],
        default: u32,
        storage: &'data mut [u8],
    ) -> Outcome<()> {
        self.emit_checked(wasm::br_table(self.profile, depths, default, storage))
    }

    /// Append `unreachable`.
    pub fn unreachable(&mut self) -> Outcome<()> {
        self.inst(0x00, &[])
    }
    /// Append `nop`.
    pub fn nop(&mut self) -> Outcome<()> {
        self.inst(0x01, &[])
    }
    /// Append `block` with signed block type `block_type` (e.g. `-64` for empty).
    pub fn block_op(&mut self, block_type: i64) -> Outcome<()> {
        self.inst(0x02, &[Operand::Signed(block_type)])
    }
    /// Append `loop` with signed block type `block_type`.
    pub fn loop_op(&mut self, block_type: i64) -> Outcome<()> {
        self.inst(0x03, &[Operand::Signed(block_type)])
    }
    /// Append `if` with signed block type `block_type`.
    pub fn if_op(&mut self, block_type: i64) -> Outcome<()> {
        self.inst(0x04, &[Operand::Signed(block_type)])
    }
    /// Append `else`.
    pub fn else_op(&mut self) -> Outcome<()> {
        self.inst(0x05, &[])
    }
    /// Append `end`.
    pub fn end(&mut self) -> Outcome<()> {
        self.inst(0x0b, &[])
    }
    /// Append `br` with relative frame `depth`.
    pub fn br(&mut self, depth: u32) -> Outcome<()> {
        self.inst(0x0c, &[Operand::Depth(depth)])
    }
    /// Append `br_if` with relative frame `depth`.
    pub fn br_if(&mut self, depth: u32) -> Outcome<()> {
        self.inst(0x0d, &[Operand::Depth(depth)])
    }
    /// Append `return`.
    pub fn return_op(&mut self) -> Outcome<()> {
        self.inst(0x0f, &[])
    }
    /// Append `call` to function index `func`.
    pub fn call(&mut self, func: u32) -> Outcome<()> {
        self.inst(0x10, &[Operand::Index(func)])
    }
    /// Append `drop`.
    pub fn drop_val(&mut self) -> Outcome<()> {
        self.inst(0x1a, &[])
    }
    /// Append `local.get`.
    pub fn local_get(&mut self, idx: u32) -> Outcome<()> {
        self.inst(0x20, &[Operand::Index(idx)])
    }
    /// Append `local.set`.
    pub fn local_set(&mut self, idx: u32) -> Outcome<()> {
        self.inst(0x21, &[Operand::Index(idx)])
    }
    /// Append `local.tee`.
    pub fn local_tee(&mut self, idx: u32) -> Outcome<()> {
        self.inst(0x22, &[Operand::Index(idx)])
    }
    /// Append `i32.const`.
    pub fn i32_const(&mut self, value: i32) -> Outcome<()> {
        self.inst(0x41, &[Operand::Signed(i64::from(value))])
    }
    /// Append `i64.const`.
    pub fn i64_const(&mut self, value: i64) -> Outcome<()> {
        self.inst(0x42, &[Operand::Signed(value)])
    }
    /// Append `i32.add`.
    pub fn i32_add(&mut self) -> Outcome<()> {
        self.inst(0x6a, &[])
    }
    /// Append `i64.add`.
    pub fn i64_add(&mut self) -> Outcome<()> {
        self.inst(0x7c, &[])
    }
}
