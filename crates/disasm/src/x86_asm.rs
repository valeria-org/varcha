#[cfg(feature = "alloc")]
pub use crate::block_asm::Assembled;
use crate::x86::{
    self, Condition, Mnemonic, Modifiers, MvexOptions, Register, VectorMnemonic, VectorOptions,
};
use crate::{Error, Instruction, Label, Memory, Operand, Outcome, Profile, Statement, Target};

/// Scalar operands accepted by the mnemonic emitter. Signed numbers use
/// sign extension where a shorter equivalent encoding exists. Use
/// `Operand::Target` to distinguish absolute destinations from immediates.
pub trait Argument {
    /// The operand for this value: a register, a memory operand, a signed
    /// or unsigned immediate, or the operand itself.
    fn into_operand(self) -> Operand<'static>;
}
impl Argument for Operand<'static> {
    fn into_operand(self) -> Operand<'static> {
        self
    }
}
impl Argument for Register {
    fn into_operand(self) -> Operand<'static> {
        self.into()
    }
}
impl Argument for Memory {
    fn into_operand(self) -> Operand<'static> {
        Operand::Mem(self)
    }
}
impl Argument for i32 {
    fn into_operand(self) -> Operand<'static> {
        Operand::Signed(self.into())
    }
}
impl Argument for i64 {
    fn into_operand(self) -> Operand<'static> {
        Operand::Signed(self)
    }
}
impl Argument for u32 {
    fn into_operand(self) -> Operand<'static> {
        Operand::Imm(self.into())
    }
}
impl Argument for u64 {
    fn into_operand(self) -> Operand<'static> {
        Operand::Imm(self)
    }
}

/// Tuple or slice accepted by `Assembler::emit`. Native x86 instructions
/// retain no references to these arguments.
pub trait Arguments {
    /// Select a scalar form of `op` for these operands on profile `p` with
    /// `flags`, as [`x86::select`].
    fn select(
        self,
        p: Profile,
        op: Mnemonic,
        flags: Modifiers,
    ) -> crate::Result<Instruction<'static>>;
}
impl Arguments for () {
    fn select(
        self,
        p: Profile,
        op: Mnemonic,
        flags: Modifiers,
    ) -> crate::Result<Instruction<'static>> {
        x86::select(p, op, &[], flags)
    }
}
impl<A: Argument> Arguments for (A,) {
    fn select(
        self,
        p: Profile,
        op: Mnemonic,
        flags: Modifiers,
    ) -> crate::Result<Instruction<'static>> {
        x86::select(p, op, &[self.0.into_operand()], flags)
    }
}
impl<A: Argument, B: Argument> Arguments for (A, B) {
    fn select(
        self,
        p: Profile,
        op: Mnemonic,
        flags: Modifiers,
    ) -> crate::Result<Instruction<'static>> {
        x86::select(
            p,
            op,
            &[self.0.into_operand(), self.1.into_operand()],
            flags,
        )
    }
}
impl<A: Argument, B: Argument, C: Argument> Arguments for (A, B, C) {
    fn select(
        self,
        p: Profile,
        op: Mnemonic,
        flags: Modifiers,
    ) -> crate::Result<Instruction<'static>> {
        x86::select(
            p,
            op,
            &[
                self.0.into_operand(),
                self.1.into_operand(),
                self.2.into_operand(),
            ],
            flags,
        )
    }
}
impl Arguments for &[Operand<'_>] {
    fn select(
        self,
        p: Profile,
        op: Mnemonic,
        flags: Modifiers,
    ) -> crate::Result<Instruction<'static>> {
        x86::select(p, op, self, flags)
    }
}
impl<const N: usize> Arguments for [Operand<'_>; N] {
    fn select(
        self,
        p: Profile,
        op: Mnemonic,
        flags: Modifiers,
    ) -> crate::Result<Instruction<'static>> {
        x86::select(p, op, &self, flags)
    }
}

/// Typed x86 block assembler. Use caller storage or opt in to growing storage with alloc.
pub type Assembler<'buf, 'data> = crate::block_asm::Builder<'buf, 'data, { Target::X86 as u16 }>;

impl<'buf, 'data> Assembler<'buf, 'data> {
    /// Select a scalar form of `op` for `args` with `flags`, as
    /// [`x86::select`], and append it as [Self::exact] does.
    pub fn emit(&mut self, op: Mnemonic, args: impl Arguments, flags: Modifiers) -> Outcome<()> {
        let i = args
            .select(self.profile, op, flags)
            .map_err(|e| self.error(e))?;
        self.exact(&i)
    }
    /// Select a SIMD, mask or AMX-AVX form by mnemonic, as
    /// [`x86::select_vector`]. The constraints choose a prefix family,
    /// vector width, EVEX decorators and address modifiers.
    pub fn emit_vector(
        &mut self,
        op: VectorMnemonic,
        args: &[Operand<'_>],
        options: VectorOptions,
    ) -> Outcome<()> {
        let i = x86::select_vector(self.profile, op, args, options).map_err(|e| self.error(e))?;
        self.exact(&i)
    }
    /// Select a Knights Corner form by published name, as [`x86::select_knc`].
    /// A direct mask branch takes its short form, which layout may widen.
    pub fn emit_knc(
        &mut self,
        name: &str,
        args: &[Operand<'_>],
        options: MvexOptions,
    ) -> Outcome<()> {
        let i = x86::select_knc(self.profile, name, args, options).map_err(|e| self.error(e))?;
        self.exact(&i)
    }
    /// Keep a precise form and operands. Detach from any original byte stream.
    pub fn exact(&mut self, i: &Instruction<'_>) -> Outcome<()> {
        if i.profile != self.profile {
            return Err(self.error(Error::Profile));
        }
        let owned = x86::exact(i, i.operands()).map_err(|e| self.error(e))?;
        self.append(Statement::Instruction(owned))
    }
    /// Associate an operand with a label: a direct transfer, a PC-relative
    /// memory operand, or an absolute address that [`x86::address_operand`]
    /// accepts. Those are an absolute memory operand (ModRM disp16 or
    /// disp32 without base or index, or an accumulator moffs), an
    /// immediate field (`mov eax, offset label`, `push offset label`) and
    /// the offset of a direct far pointer, whose selector stays. The label's
    /// address replaces the operand's value. Layout reports `Range` when
    /// the field cannot hold it.
    pub fn reference(&mut self, i: &Instruction<'_>, operand: usize, label: Label) -> Outcome<()> {
        if i.profile != self.profile {
            return Err(self.error(Error::Profile));
        }
        let owned = x86::exact(i, i.operands()).map_err(|e| self.error(e))?;
        self.check_reference(&owned, operand)?;
        self.append(Statement::Reference(owned, operand, label))
    }
    /// Select a scalar form by name as [Self::emit], then bind operand
    /// `operand` to `label` as [Self::reference]. The placeholder value
    /// selects the form, so request `Modifiers::FULL_IMMEDIATE` for an
    /// address immediate that a short sign-extended form cannot hold.
    pub fn emit_reference(
        &mut self,
        op: Mnemonic,
        args: impl Arguments,
        flags: Modifiers,
        operand: usize,
        label: Label,
    ) -> Outcome<()> {
        let i = args
            .select(self.profile, op, flags)
            .map_err(|e| self.error(e))?;
        self.reference(&i, operand, label)
    }
    /// Append the direct transfer `op` to `label`, selected with `flags` for
    /// a placeholder target of zero. Layout computes the displacement and
    /// widens a short form as the branch policy permits.
    pub fn branch(&mut self, op: Mnemonic, label: Label, flags: Modifiers) -> Outcome<()> {
        let i = x86::select(self.profile, op, &[Operand::Target(0)], flags)
            .map_err(|e| self.error(e))?;
        self.reference(&i, 0, label)
    }
    /// Append Jcc with condition `cc` to `label`, as [Self::branch].
    pub fn jcc(&mut self, cc: Condition, label: Label) -> Outcome<()> {
        self.branch(Mnemonic::Jcc(cc), label, Modifiers::NONE)
    }
    /// Append JZ (JE) to `label`.
    pub fn jz(&mut self, label: Label) -> Outcome<()> {
        self.jcc(Condition::E, label)
    }
    /// Append JNZ (JNE) to `label`.
    pub fn jnz(&mut self, label: Label) -> Outcome<()> {
        self.jcc(Condition::Ne, label)
    }
    /// Append JMP to `label`, as [Self::branch].
    pub fn jmp(&mut self, label: Label) -> Outcome<()> {
        self.branch(Mnemonic::Jmp, label, Modifiers::NONE)
    }
    /// Encode APX JMPABS with a fixed-width 64-bit absolute target.
    pub fn jmpabs(&mut self, label: Label) -> Outcome<()> {
        let i = x86::jmpabs(self.profile, 0).map_err(|e| self.error(e))?;
        self.reference(&i, 0, label)
    }
    /// Append CALL to `label`, as [Self::branch].
    pub fn call(&mut self, label: Label) -> Outcome<()> {
        self.branch(Mnemonic::Call, label, Modifiers::NONE)
    }
    /// Append MOV `dst`, `src`.
    pub fn mov(&mut self, dst: impl Argument, src: impl Argument) -> Outcome<()> {
        self.emit(Mnemonic::Mov, (dst, src), Modifiers::NONE)
    }
    /// Append ADD `dst`, `src`.
    pub fn add(&mut self, dst: impl Argument, src: impl Argument) -> Outcome<()> {
        self.emit(Mnemonic::Add, (dst, src), Modifiers::NONE)
    }
    /// Append SUB `dst`, `src`.
    pub fn sub(&mut self, dst: impl Argument, src: impl Argument) -> Outcome<()> {
        self.emit(Mnemonic::Sub, (dst, src), Modifiers::NONE)
    }
    /// Append CMP `a`, `b`.
    pub fn cmp(&mut self, a: impl Argument, b: impl Argument) -> Outcome<()> {
        self.emit(Mnemonic::Cmp, (a, b), Modifiers::NONE)
    }
    /// Append RET.
    pub fn ret(&mut self) -> Outcome<()> {
        self.emit(Mnemonic::Ret, (), Modifiers::NONE)
    }
    /// Append NOP.
    pub fn nop(&mut self) -> Outcome<()> {
        self.emit(Mnemonic::Nop, (), Modifiers::NONE)
    }
}
