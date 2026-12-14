use crate::x86::{self, Condition, Mnemonic, Modifiers, Register};
use crate::{
    Block, Error, Failure, Instruction, Label, Mapping, Memory, Operand, Options, Outcome, Profile,
    Statement, Target, assemble_with,
};

/// Scalar operands accepted by the mnemonic emitter. Signed numbers use
/// sign extension where a shorter equivalent encoding exists. Use
/// `Operand::Target` to distinguish absolute destinations from immediates.
pub trait Argument {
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

enum Storage<'buf, 'data> {
    Fixed(&'buf mut [Statement<'data>]),
    #[cfg(feature = "alloc")]
    Owned(alloc::vec::Vec<Statement<'data>>),
}

/// Typed block builder. All diagnostics carry the originating statement.
/// An unsuccessful emission neither advances the builder nor changes the
/// next operation's modifiers. Use `with_storage` without an allocator.
pub struct Assembler<'buf, 'data> {
    profile: Profile,
    storage: Storage<'buf, 'data>,
    count: usize,
    next_label: u32,
}

#[cfg(feature = "alloc")]
impl<'data> Assembler<'data, 'data> {
    /// Grow the statements as needed. The borrowed data passed to `data`
    /// must live for the duration of assembly.
    pub fn new(profile: Profile) -> crate::Result<Self> {
        Self::start(profile, Storage::Owned(alloc::vec::Vec::new()), 0)
    }
}
impl<'buf, 'data> Assembler<'buf, 'data> {
    fn start(
        profile: Profile,
        storage: Storage<'buf, 'data>,
        next_label: u32,
    ) -> crate::Result<Self> {
        if profile.target != Target::X86 {
            return Err(Error::Profile);
        }
        // This verifies the mode and option bits using the same backend
        // profile check as every instruction, including the empty-block case.
        x86::nop(profile)?;
        Ok(Self {
            profile,
            storage,
            count: 0,
            next_label,
        })
    }
    pub fn with_storage(
        profile: Profile,
        slots: &'buf mut [Statement<'data>],
    ) -> crate::Result<Self> {
        Self::with_label_base(profile, slots, 0)
    }
    pub fn with_label_base(
        profile: Profile,
        slots: &'buf mut [Statement<'data>],
        first: u32,
    ) -> crate::Result<Self> {
        Self::start(profile, Storage::Fixed(slots), first)
    }
    pub const fn profile(&self) -> Profile {
        self.profile
    }
    pub const fn len(&self) -> usize {
        self.count
    }
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }
    fn error(&self, reason: Error) -> Failure {
        Failure {
            statement: self.count,
            reason,
        }
    }
    fn append(&mut self, statement: Statement<'data>) -> Outcome<()> {
        let at = self.count;
        let next = at
            .checked_add(1)
            .ok_or_else(|| self.error(Error::Overflow))?;
        match &mut self.storage {
            Storage::Fixed(slots) => {
                *slots.get_mut(at).ok_or(Failure {
                    statement: at,
                    reason: Error::Scratch(next),
                })? = statement;
            }
            #[cfg(feature = "alloc")]
            Storage::Owned(items) => {
                items.try_reserve(1).map_err(|_| Failure {
                    statement: at,
                    reason: Error::Overflow,
                })?;
                items.push(statement);
            }
        }
        self.count = next;
        Ok(())
    }
    pub fn label(&mut self) -> Outcome<Label> {
        let id = self.next_label;
        self.next_label = id
            .checked_add(1)
            .ok_or_else(|| self.error(Error::Overflow))?;
        Ok(Label(id))
    }
    pub fn bind(&mut self, label: Label) -> Outcome<()> {
        self.append(Statement::Bind(label))
    }
    pub fn align(&mut self, alignment: u32, fill: u8) -> Outcome<()> {
        if !alignment.is_power_of_two() {
            return Err(self.error(Error::Alignment));
        }
        self.append(Statement::Align { alignment, fill })
    }
    pub fn data(&mut self, data: &'data [u8]) -> Outcome<()> {
        self.append(Statement::Data(data))
    }
    pub fn emit(&mut self, op: Mnemonic, args: impl Arguments, flags: Modifiers) -> Outcome<()> {
        let i = args
            .select(self.profile, op, flags)
            .map_err(|e| self.error(e))?;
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
    /// Associate a direct transfer or a PC-relative memory operand with a label.
    pub fn reference(&mut self, i: &Instruction<'_>, operand: usize, label: Label) -> Outcome<()> {
        if i.profile != self.profile {
            return Err(self.error(Error::Profile));
        }
        let owned = x86::exact(i, i.operands()).map_err(|e| self.error(e))?;
        if !matches!(
            owned.operands().get(operand),
            Some(
                Operand::Target(_)
                    | Operand::Mem(Memory {
                        target: Some(_),
                        ..
                    })
            )
        ) {
            return Err(self.error(Error::Operand));
        }
        self.append(Statement::Reference(owned, operand, label))
    }
    pub fn branch(&mut self, op: Mnemonic, label: Label, flags: Modifiers) -> Outcome<()> {
        let i = x86::select(self.profile, op, &[Operand::Target(0)], flags)
            .map_err(|e| self.error(e))?;
        self.reference(&i, 0, label)
    }
    pub fn jcc(&mut self, cc: Condition, label: Label) -> Outcome<()> {
        self.branch(Mnemonic::Jcc(cc), label, Modifiers::NONE)
    }
    pub fn jz(&mut self, label: Label) -> Outcome<()> {
        self.jcc(Condition::E, label)
    }
    pub fn jnz(&mut self, label: Label) -> Outcome<()> {
        self.jcc(Condition::Ne, label)
    }
    pub fn jmp(&mut self, label: Label) -> Outcome<()> {
        self.branch(Mnemonic::Jmp, label, Modifiers::NONE)
    }
    /// Encode APX JMPABS with a fixed-width 64-bit absolute target.
    pub fn jmpabs(&mut self, label: Label) -> Outcome<()> {
        let i = x86::jmpabs(self.profile, 0).map_err(|e| self.error(e))?;
        self.reference(&i, 0, label)
    }
    pub fn call(&mut self, label: Label) -> Outcome<()> {
        self.branch(Mnemonic::Call, label, Modifiers::NONE)
    }
    pub fn mov(&mut self, dst: impl Argument, src: impl Argument) -> Outcome<()> {
        self.emit(Mnemonic::Mov, (dst, src), Modifiers::NONE)
    }
    pub fn add(&mut self, dst: impl Argument, src: impl Argument) -> Outcome<()> {
        self.emit(Mnemonic::Add, (dst, src), Modifiers::NONE)
    }
    pub fn sub(&mut self, dst: impl Argument, src: impl Argument) -> Outcome<()> {
        self.emit(Mnemonic::Sub, (dst, src), Modifiers::NONE)
    }
    pub fn cmp(&mut self, a: impl Argument, b: impl Argument) -> Outcome<()> {
        self.emit(Mnemonic::Cmp, (a, b), Modifiers::NONE)
    }
    pub fn ret(&mut self) -> Outcome<()> {
        self.emit(Mnemonic::Ret, (), Modifiers::NONE)
    }
    pub fn nop(&mut self) -> Outcome<()> {
        self.emit(Mnemonic::Nop, (), Modifiers::NONE)
    }
    pub fn block(&self, base: u64) -> Block<'_> {
        let statements = match &self.storage {
            Storage::Fixed(slots) => &slots[..self.count],
            #[cfg(feature = "alloc")]
            Storage::Owned(items) => items.as_slice(),
        };
        Block { base, statements }
    }
    /// Layout into caller buffers. Supply one mapping per statement.
    pub fn assemble_into(
        &self,
        base: u64,
        map: &mut [Mapping],
        out: &mut [u8],
        options: Options<'_>,
    ) -> Outcome<usize> {
        assemble_with(&[self.block(base)], map, out, options)
    }
    #[cfg(feature = "alloc")]
    pub fn assemble(&self, base: u64) -> Outcome<Assembled> {
        self.assemble_with(base, Options::default())
    }
    #[cfg(feature = "alloc")]
    pub fn assemble_with(&self, base: u64, options: Options<'_>) -> Outcome<Assembled> {
        let blocks = [self.block(base)];
        let (bytes, map) = crate::assemble_owned_with(&blocks, options)?;
        let mut records = alloc::vec::Vec::new();
        crate::visit_layout(&blocks, &map, &bytes, |r| records.push(r))?;
        Ok(Assembled {
            base,
            bytes,
            map,
            records,
        })
    }
}

#[cfg(feature = "alloc")]
#[derive(Debug, Clone)]
pub struct Assembled {
    pub base: u64,
    pub bytes: alloc::vec::Vec<u8>,
    pub map: alloc::vec::Vec<Mapping>,
    pub records: alloc::vec::Vec<crate::Record>,
}
