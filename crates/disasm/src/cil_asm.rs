//! Typed CIL block construction over the common layout engine.
#[cfg(feature = "alloc")]
pub use crate::block_asm::Assembled;
use crate::{Error, Instruction, Label, Outcome, Statement, Target};
use ::cil::{asm, mono};
use varcha_core::Operand;

/// A typed CIL block builder. Label-bearing branch methods defer displacements
/// to layout, which automatically widens short branches and `leave.s` under
/// `BranchPolicy::Widen`.
///
/// Use [Self::exact] for a checked instruction without source provenance, or
/// [Self::push] to preserve a decoded instruction's original source span or to
/// append instructions that borrow caller-owned prefix or `switch` storage.
pub type Assembler<'buf, 'data> = crate::block_asm::Builder<'buf, 'data, { Target::Cil as u16 }>;

impl<'buf, 'data> Assembler<'buf, 'data> {
    fn emit_built(&mut self, result: crate::Result<Instruction<'data>>) -> Outcome<()> {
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
        let owned = ::cil::exact(i).map_err(|e| self.error(e))?;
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
        let owned = ::cil::exact(i).map_err(|e| self.error(e))?;
        self.push(Statement::Reference(owned, operand, label))
    }

    /// Append an operand-free ECMA-335 instruction from [`asm::Simple`].
    pub fn simple(&mut self, op: asm::Simple) -> Outcome<()> {
        self.emit_static(asm::simple(self.profile, op))
    }

    /// Append an operand-free ECMA-335 instruction by wire opcode ID.
    pub fn simple_code(&mut self, code: u32) -> Outcome<()> {
        self.emit_static(asm::simple_code(self.profile, code))
    }

    /// Append `nop`.
    pub fn nop(&mut self) -> Outcome<()> {
        self.simple(asm::Simple::Nop)
    }
    /// Append `dup`.
    pub fn dup(&mut self) -> Outcome<()> {
        self.simple(asm::Simple::Dup)
    }
    /// Append `pop`.
    pub fn pop(&mut self) -> Outcome<()> {
        self.simple(asm::Simple::Pop)
    }
    /// Append `ret`.
    pub fn ret(&mut self) -> Outcome<()> {
        self.simple(asm::Simple::Ret)
    }
    /// Append `add`.
    pub fn add(&mut self) -> Outcome<()> {
        self.simple(asm::Simple::Add)
    }
    /// Append `sub`.
    pub fn sub(&mut self) -> Outcome<()> {
        self.simple(asm::Simple::Sub)
    }
    /// Append `mul`.
    pub fn mul(&mut self) -> Outcome<()> {
        self.simple(asm::Simple::Mul)
    }
    /// Append `ceq`.
    pub fn ceq(&mut self) -> Outcome<()> {
        self.simple(asm::Simple::Ceq)
    }
    /// Append `throw`.
    pub fn throw(&mut self) -> Outcome<()> {
        self.simple(asm::Simple::Throw)
    }
    /// Append `endfinally`.
    pub fn endfinally(&mut self) -> Outcome<()> {
        self.simple(asm::Simple::Endfinally)
    }
    /// Append `endfilter`.
    pub fn endfilter(&mut self) -> Outcome<()> {
        self.simple(asm::Simple::Endfilter)
    }
    /// Append `rethrow`.
    pub fn rethrow(&mut self) -> Outcome<()> {
        self.simple(asm::Simple::Rethrow)
    }

    /// Append a constant load using the smallest applicable encoding.
    pub fn constant(&mut self, value: asm::Constant) -> Outcome<()> {
        self.emit_static(asm::constant(self.profile, value))
    }
    /// Append `ldc.i4` (automatically picking compact forms for `-1..=8` and `i8`).
    pub fn ldc_i4(&mut self, value: i32) -> Outcome<()> {
        self.constant(asm::Constant::I4(value))
    }
    /// Append `ldc.i8`.
    pub fn ldc_i8(&mut self, value: i64) -> Outcome<()> {
        self.constant(asm::Constant::I8(value))
    }
    /// Append `ldc.r4` using exact IEEE-754 bits.
    pub fn ldc_r4(&mut self, bits: u32) -> Outcome<()> {
        self.constant(asm::Constant::R4(bits))
    }
    /// Append `ldc.r8` using exact IEEE-754 bits.
    pub fn ldc_r8(&mut self, bits: u64) -> Outcome<()> {
        self.constant(asm::Constant::R8(bits))
    }

    /// Append an argument or local variable access using the smallest encoding.
    pub fn variable(&mut self, op: asm::Variable, slot: u16) -> Outcome<()> {
        self.emit_static(asm::variable(self.profile, op, slot))
    }
    /// Append `ldarg` for `slot`.
    pub fn ldarg(&mut self, slot: u16) -> Outcome<()> {
        self.variable(asm::Variable::Ldarg, slot)
    }
    /// Append `ldarga` for `slot`.
    pub fn ldarga(&mut self, slot: u16) -> Outcome<()> {
        self.variable(asm::Variable::Ldarga, slot)
    }
    /// Append `starg` for `slot`.
    pub fn starg(&mut self, slot: u16) -> Outcome<()> {
        self.variable(asm::Variable::Starg, slot)
    }
    /// Append `ldloc` for `slot`.
    pub fn ldloc(&mut self, slot: u16) -> Outcome<()> {
        self.variable(asm::Variable::Ldloc, slot)
    }
    /// Append `ldloca` for `slot`.
    pub fn ldloca(&mut self, slot: u16) -> Outcome<()> {
        self.variable(asm::Variable::Ldloca, slot)
    }
    /// Append `stloc` for `slot`.
    pub fn stloc(&mut self, slot: u16) -> Outcome<()> {
        self.variable(asm::Variable::Stloc, slot)
    }

    /// Append a metadata-token-bearing instruction after checking its tag.
    pub fn token(&mut self, op: asm::Reference, value: u32) -> Outcome<()> {
        self.emit_static(asm::token(self.profile, op, value))
    }
    /// Append a metadata-token-bearing instruction by wire opcode ID.
    pub fn token_code(&mut self, code: u32, value: u32) -> Outcome<()> {
        self.emit_static(asm::token_code(self.profile, code, value))
    }
    /// Append `call` to metadata token `method`.
    pub fn call(&mut self, method: u32) -> Outcome<()> {
        self.token(asm::Reference::Call, method)
    }
    /// Append `callvirt` to metadata token `method`.
    pub fn callvirt(&mut self, method: u32) -> Outcome<()> {
        self.token(asm::Reference::Callvirt, method)
    }
    /// Append `calli` using `StandAloneSig` token `signature`.
    pub fn calli(&mut self, signature: u32) -> Outcome<()> {
        self.token(asm::Reference::Calli, signature)
    }
    /// Append `newobj` for constructor token `ctor`.
    pub fn newobj(&mut self, ctor: u32) -> Outcome<()> {
        self.token(asm::Reference::Newobj, ctor)
    }
    /// Append `ldstr` for `#US` token `string_token`.
    pub fn ldstr(&mut self, string_token: u32) -> Outcome<()> {
        self.token(asm::Reference::Ldstr, string_token)
    }
    /// Append `ldfld` for field token `field`.
    pub fn ldfld(&mut self, field: u32) -> Outcome<()> {
        self.token(asm::Reference::Ldfld, field)
    }
    /// Append `ldflda` for field token `field`.
    pub fn ldflda(&mut self, field: u32) -> Outcome<()> {
        self.token(asm::Reference::Ldflda, field)
    }
    /// Append `stfld` for field token `field`.
    pub fn stfld(&mut self, field: u32) -> Outcome<()> {
        self.token(asm::Reference::Stfld, field)
    }
    /// Append `ldsfld` for field token `field`.
    pub fn ldsfld(&mut self, field: u32) -> Outcome<()> {
        self.token(asm::Reference::Ldsfld, field)
    }
    /// Append `stsfld` for field token `field`.
    pub fn stsfld(&mut self, field: u32) -> Outcome<()> {
        self.token(asm::Reference::Stsfld, field)
    }
    /// Append `box` for type token `ty`.
    pub fn box_val(&mut self, ty: u32) -> Outcome<()> {
        self.token(asm::Reference::Box, ty)
    }
    /// Append `unbox.any` for type token `ty`.
    pub fn unbox_any(&mut self, ty: u32) -> Outcome<()> {
        self.token(asm::Reference::UnboxAny, ty)
    }
    /// Append `castclass` for type token `ty`.
    pub fn castclass(&mut self, ty: u32) -> Outcome<()> {
        self.token(asm::Reference::Castclass, ty)
    }
    /// Append `isinst` for type token `ty`.
    pub fn isinst(&mut self, ty: u32) -> Outcome<()> {
        self.token(asm::Reference::Isinst, ty)
    }
    /// Append `ldtoken` for metadata handle token `handle`.
    pub fn ldtoken(&mut self, handle: u32) -> Outcome<()> {
        self.token(asm::Reference::Ldtoken, handle)
    }
    /// Append `ldftn` for method token `method`.
    pub fn ldftn(&mut self, method: u32) -> Outcome<()> {
        self.token(asm::Reference::Ldftn, method)
    }
    /// Append `ldvirtftn` for method token `method`.
    pub fn ldvirtftn(&mut self, method: u32) -> Outcome<()> {
        self.token(asm::Reference::Ldvirtftn, method)
    }

    /// Append a standalone prefix record in `RAW_PREFIXES` mode.
    pub fn raw_prefix(&mut self, op: asm::Prefix) -> Outcome<()> {
        self.emit_static(asm::prefix(self.profile, op))
    }

    /// Attach grouped prefixes onto `instruction`, borrowing `storage` until assembly.
    pub fn prefixed(
        &mut self,
        instruction: Instruction<'data>,
        prefixes: &[asm::Prefix],
        storage: &'data mut [u8],
    ) -> Outcome<()> {
        if instruction.profile != self.profile {
            return Err(self.error(Error::Profile));
        }
        self.emit_built(asm::prefixed(instruction, prefixes, storage))
    }

    /// Append a `switch` table using fixed absolute `targets` at `ip`, borrowing `storage`.
    pub fn switch(&mut self, ip: u64, targets: &[u64], storage: &'data mut [u8]) -> Outcome<()> {
        self.emit_built(asm::switch(self.profile, ip, targets, storage))
    }

    /// Append an instruction selected by exact mnemonic spelling, borrowing `storage` for `switch`.
    pub fn select(
        &mut self,
        mnemonic: &str,
        ip: u64,
        args: &[Operand<'_>],
        storage: &'data mut [u8],
    ) -> Outcome<()> {
        self.emit_built(asm::select(self.profile, mnemonic, ip, args, storage))
    }

    /// Append a Mono-private `F0` instruction by semantic [`mono::Operation`].
    pub fn mono(&mut self, op: mono::Operation, arg: mono::Argument) -> Outcome<()> {
        self.emit_static(mono::assemble(self.profile, op, arg))
    }

    /// Append a label-bound direct branch or `leave`. Layout resolves the displacement
    /// and may widen short forms under `BranchPolicy::Widen`.
    pub fn branch(
        &mut self,
        op: asm::Branch,
        width: asm::BranchWidth,
        label: Label,
    ) -> Outcome<()> {
        let i = asm::branch(self.profile, op, width, 0).map_err(|e| self.error(e))?;
        self.push(Statement::Reference(i, 0, label))
    }

    /// Append `br.s` bound to `label` (widens to `br` when needed).
    pub fn br(&mut self, label: Label) -> Outcome<()> {
        self.branch(asm::Branch::Br, asm::BranchWidth::Short, label)
    }
    /// Append `brfalse.s` bound to `label` (widens to `brfalse` when needed).
    pub fn brfalse(&mut self, label: Label) -> Outcome<()> {
        self.branch(asm::Branch::Brfalse, asm::BranchWidth::Short, label)
    }
    /// Append `brtrue.s` bound to `label` (widens to `brtrue` when needed).
    pub fn brtrue(&mut self, label: Label) -> Outcome<()> {
        self.branch(asm::Branch::Brtrue, asm::BranchWidth::Short, label)
    }
    /// Append `beq.s` bound to `label` (widens to `beq` when needed).
    pub fn beq(&mut self, label: Label) -> Outcome<()> {
        self.branch(asm::Branch::Beq, asm::BranchWidth::Short, label)
    }
    /// Append `bne.un.s` bound to `label` (widens to `bne.un` when needed).
    pub fn bne_un(&mut self, label: Label) -> Outcome<()> {
        self.branch(asm::Branch::BneUn, asm::BranchWidth::Short, label)
    }
    /// Append `blt.s` bound to `label` (widens to `blt` when needed).
    pub fn blt(&mut self, label: Label) -> Outcome<()> {
        self.branch(asm::Branch::Blt, asm::BranchWidth::Short, label)
    }
    /// Append `ble.s` bound to `label` (widens to `ble` when needed).
    pub fn ble(&mut self, label: Label) -> Outcome<()> {
        self.branch(asm::Branch::Ble, asm::BranchWidth::Short, label)
    }
    /// Append `bgt.s` bound to `label` (widens to `bgt` when needed).
    pub fn bgt(&mut self, label: Label) -> Outcome<()> {
        self.branch(asm::Branch::Bgt, asm::BranchWidth::Short, label)
    }
    /// Append `bge.s` bound to `label` (widens to `bge` when needed).
    pub fn bge(&mut self, label: Label) -> Outcome<()> {
        self.branch(asm::Branch::Bge, asm::BranchWidth::Short, label)
    }
    /// Append `leave.s` bound to `label` (widens to `leave` when needed).
    pub fn leave(&mut self, label: Label) -> Outcome<()> {
        self.branch(asm::Branch::Leave, asm::BranchWidth::Short, label)
    }
}
