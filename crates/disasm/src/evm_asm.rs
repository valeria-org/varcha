//! Typed legacy EVM block construction over the common layout engine.
#[cfg(feature = "alloc")]
pub use crate::block_asm::Assembled;
use crate::{Error, Instruction, Label, Outcome, Statement, Target, evm};
use varcha_core::Operand;

/// A typed legacy EVM block builder. Label-bearing `PUSH` methods compute the
/// shortest legal big-endian width for the active fork at layout time.
///
/// Use [Self::jump_address] (or [Self::jump_address_fixed]) immediately before
/// `JUMP` or `JUMPI` so layout validates the destination `JUMPDEST`.
pub type Assembler<'buf, 'data> = crate::block_asm::Builder<'buf, 'data, { Target::Evm as u16 }>;

impl<'buf, 'data> Assembler<'buf, 'data> {
    fn emit_checked(&mut self, result: crate::Result<Instruction<'data>>) -> Outcome<()> {
        let i = result.map_err(|e| self.error(e))?;
        self.append(Statement::Instruction(i))
    }

    fn emit_static(&mut self, result: crate::Result<Instruction<'static>>) -> Outcome<()> {
        let i = result.map_err(|e| self.error(e))?;
        self.append(Statement::Instruction(i))
    }

    /// Return the active EVM fork selected by this builder's profile.
    pub fn fork(&self) -> evm::Fork {
        evm::fork(self.profile).expect("validated EVM builder profile")
    }

    /// Check `i`, refresh derived fields, detach any source bytes, and append it.
    pub fn exact(&mut self, i: &Instruction<'data>) -> Outcome<()> {
        if i.profile != self.profile {
            return Err(self.error(Error::Profile));
        }
        let owned = evm::exact(i).map_err(|e| self.error(e))?;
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
        let owned = evm::exact(i).map_err(|e| self.error(e))?;
        self.push(Statement::Reference(owned, operand, label))
    }

    /// Append an operand-free EVM instruction by raw opcode byte.
    pub fn simple(&mut self, byte: u8) -> Outcome<()> {
        self.emit_static(evm::simple(self.fork(), byte))
    }

    /// Append `STOP` (`0x00`).
    pub fn stop(&mut self) -> Outcome<()> {
        self.simple(0x00)
    }
    /// Append `ADD` (`0x01`).
    pub fn add(&mut self) -> Outcome<()> {
        self.simple(0x01)
    }
    /// Append `MUL` (`0x02`).
    pub fn mul(&mut self) -> Outcome<()> {
        self.simple(0x02)
    }
    /// Append `SUB` (`0x03`).
    pub fn sub(&mut self) -> Outcome<()> {
        self.simple(0x03)
    }
    /// Append `POP` (`0x50`).
    pub fn pop(&mut self) -> Outcome<()> {
        self.simple(0x50)
    }
    /// Append `MLOAD` (`0x51`).
    pub fn mload(&mut self) -> Outcome<()> {
        self.simple(0x51)
    }
    /// Append `MSTORE` (`0x52`).
    pub fn mstore(&mut self) -> Outcome<()> {
        self.simple(0x52)
    }
    /// Append `SLOAD` (`0x54`).
    pub fn sload(&mut self) -> Outcome<()> {
        self.simple(0x54)
    }
    /// Append `SSTORE` (`0x55`).
    pub fn sstore(&mut self) -> Outcome<()> {
        self.simple(0x55)
    }
    /// Append `JUMP` (`0x56`).
    pub fn jump(&mut self) -> Outcome<()> {
        self.simple(0x56)
    }
    /// Append `JUMPI` (`0x57`).
    pub fn jumpi(&mut self) -> Outcome<()> {
        self.simple(0x57)
    }
    /// Append `JUMPDEST` (`0x5b`).
    pub fn jumpdest(&mut self) -> Outcome<()> {
        self.simple(0x5b)
    }
    /// Append `PUSH0` (`0x5f`, Shanghai and later).
    pub fn push0(&mut self) -> Outcome<()> {
        self.simple(0x5f)
    }
    /// Append `RETURN` (`0xf3`).
    pub fn ret(&mut self) -> Outcome<()> {
        self.simple(0xf3)
    }
    /// Append `REVERT` (`0xfd`, Byzantium and later).
    pub fn revert(&mut self) -> Outcome<()> {
        self.simple(0xfd)
    }
    /// Append `INVALID` (`0xfe`).
    pub fn invalid(&mut self) -> Outcome<()> {
        self.simple(0xfe)
    }

    /// Append `DUP1`..`DUP16` (`depth` in `1..=16`).
    pub fn dup(&mut self, depth: u8) -> Outcome<()> {
        self.emit_static(evm::dup(self.fork(), depth))
    }

    /// Append `SWAP1`..`SWAP16` (`distance` in `1..=16`).
    pub fn swap(&mut self, distance: u8) -> Outcome<()> {
        self.emit_static(evm::swap(self.fork(), distance))
    }

    /// Append an exact-width `PUSH` borrowing `value` (`0..=32` bytes).
    pub fn push_bytes(&mut self, value: &'data [u8]) -> Outcome<()> {
        self.emit_checked(evm::push(self.fork(), value))
    }

    /// Append the shortest legal `PUSH` encoding `value` on this fork.
    pub fn push_u64(&mut self, value: u64) -> Outcome<()> {
        self.append(Statement::Instruction(evm::push_u64(self.fork(), value)))
    }

    /// Append the shortest legal `PUSH` encoding big-endian bytes `value`.
    pub fn push_minimal(&mut self, value: &'data [u8]) -> Outcome<()> {
        self.emit_checked(evm::push_minimal(self.fork(), value))
    }

    /// Append a fixed-width `PUSH` with an explicit target immediate.
    pub fn push_target(&mut self, width: u8, target: u64) -> Outcome<()> {
        self.emit_static(evm::push_target(self.fork(), width, target))
    }

    /// Append an auto-width data `PUSH` bound to `label` (not marked as a jump target).
    pub fn push_address(&mut self, label: Label) -> Outcome<()> {
        let i = evm::push_address(self.fork(), 0);
        self.push(Statement::Reference(i, 0, label))
    }

    /// Append an auto-width `PUSH` marked with [`evm::JUMP_TARGET`] and bound to `label`.
    /// Must be followed immediately by `JUMP` or `JUMPI`.
    pub fn jump_address(&mut self, label: Label) -> Outcome<()> {
        let i = evm::jump_address(self.fork(), 0, 0).map_err(|e| self.error(e))?;
        self.push(Statement::Reference(i, 0, label))
    }

    /// Append a fixed-width `PUSH` marked with [`evm::JUMP_TARGET`] and bound to `label`.
    pub fn jump_address_fixed(&mut self, width: u8, label: Label) -> Outcome<()> {
        let i = evm::jump_address(self.fork(), 0, width).map_err(|e| self.error(e))?;
        self.push(Statement::Reference(i, 0, label))
    }

    /// Append an instruction selected by case-insensitive mnemonic and operands.
    pub fn select(&mut self, mnemonic: &str, ip: u64, operands: &[Operand<'data>]) -> Outcome<()> {
        self.emit_checked(evm::select(self.profile, ip, mnemonic, operands))
    }
}
