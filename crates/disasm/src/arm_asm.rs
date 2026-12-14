//! A64 block construction using the backend's checked family constructors.
#[cfg(feature = "alloc")]
pub use crate::block_asm::Assembled;
use crate::{Error, Instruction, Label, Operand, Outcome, Statement, Target, arm};
use Operand::{Imm, Reg};
use arm::{branch64::TestBit, integer::AddSub};

/// A typed A64 block builder. Label methods defer displacements to layout.
/// Use [Self::exact] for a selected extension form or [Self::push] to keep
/// the source mapping of a decoded instruction.
pub type Assembler<'buf, 'data> = crate::block_asm::Builder<'buf, 'data, { Target::Arm as u16 }>;

/// W(31) and X(31) name the zero registers. Stack pointers are explicit.
/// Indices above 31 fail at the statement that uses the register.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Gpr {
    W(u8),
    X(u8),
    Sp,
    Wsp,
}
impl Gpr {
    fn operand(self) -> crate::Result<Operand<'static>> {
        Ok(Reg(match self {
            Self::W(n @ 0..=31) => n.into(),
            Self::X(n @ 0..=31) => 32 + u16::from(n),
            Self::Sp => arm::SP,
            Self::Wsp => arm::WSP,
            _ => return Err(Error::Operand),
        }))
    }
    const fn wide(self) -> bool {
        matches!(self, Self::X(_) | Self::Sp)
    }
    const fn width_bit(self) -> u32 {
        (self.wide() as u32) << 31
    }
}

/// A register with no shift, or an unsigned immediate with optional LSL #12.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Addend {
    Register(Gpr),
    Immediate(u32),
}
impl From<Gpr> for Addend {
    fn from(value: Gpr) -> Self {
        Self::Register(value)
    }
}
impl From<u32> for Addend {
    fn from(value: u32) -> Self {
        Self::Immediate(value)
    }
}

/// The four-bit A64 condition field, including the two unconditional values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Condition {
    Eq = 0,
    Ne = 1,
    Hs = 2,
    Lo = 3,
    Mi = 4,
    Pl = 5,
    Vs = 6,
    Vc = 7,
    Hi = 8,
    Ls = 9,
    Ge = 10,
    Lt = 11,
    Gt = 12,
    Le = 13,
    Al = 14,
    Nv = 15,
}

impl<'buf, 'data> Assembler<'buf, 'data> {
    fn reg(&self, reg: Gpr) -> Outcome<Operand<'static>> {
        reg.operand().map_err(|e| self.error(e))
    }

    /// Check the current form, refresh effects and detach the source span.
    pub fn exact(&mut self, i: &Instruction<'_>) -> Outcome<()> {
        self.detached(i, None)
    }

    /// Replace a target operand with a label and drop the original span.
    pub fn reference(&mut self, i: &Instruction<'_>, operand: usize, label: Label) -> Outcome<()> {
        self.detached(i, Some((operand, label)))
    }

    fn detached(&mut self, i: &Instruction<'_>, binding: Option<(usize, Label)>) -> Outcome<()> {
        if i.profile != self.profile {
            return Err(self.error(Error::Profile));
        }
        let owned = arm::exact(i).map_err(|e| self.error(e))?;
        match binding {
            Some((operand, label)) => self.push(Statement::Reference(owned, operand, label)),
            None => self.append(Statement::Instruction(owned)),
        }
    }

    /// Emit any of the integer catalog's canonical forms. The address
    /// argument is used for validating any absolute target before layout.
    pub fn integer(
        &mut self,
        form: arm::integer::Form,
        ip: u64,
        args: &[Operand<'_>],
        condition: Option<Condition>,
    ) -> Outcome<()> {
        let i = form
            .assemble(self.profile, ip, args, condition.map(|cc| cc as u8))
            .map_err(|e| self.error(e))?;
        self.append(Statement::Instruction(i))
    }

    /// Use [arm::select] for a typed mnemonic, including scalar FP and memory forms.
    /// The IP validates absolute targets. Layout computes the final displacement.
    pub fn emit(
        &mut self,
        name: &str,
        ip: u64,
        args: &[Operand<'_>],
        condition: Option<Condition>,
    ) -> Outcome<()> {
        let i = arm::select(self.profile, ip, name, args, condition.map(|cc| cc as u8))
            .map_err(|e| self.error(e))?;
        self.append(Statement::Instruction(i))
    }

    fn arithmetic(&mut self, op: AddSub, dst: Gpr, lhs: Gpr, rhs: Addend) -> Outcome<()> {
        let operand = match rhs {
            Addend::Register(r) => self.reg(r)?,
            Addend::Immediate(n) => Imm(n.into()),
        };
        let i = op
            .assemble(self.profile, 0, self.reg(dst)?, self.reg(lhs)?, operand)
            .map_err(|e| self.error(e))?;
        self.append(Statement::Instruction(i))
    }

    pub fn add(&mut self, dst: Gpr, lhs: Gpr, rhs: impl Into<Addend>) -> Outcome<()> {
        self.arithmetic(AddSub::Add, dst, lhs, rhs.into())
    }
    pub fn adds(&mut self, dst: Gpr, lhs: Gpr, rhs: impl Into<Addend>) -> Outcome<()> {
        self.arithmetic(AddSub::Adds, dst, lhs, rhs.into())
    }
    pub fn sub(&mut self, dst: Gpr, lhs: Gpr, rhs: impl Into<Addend>) -> Outcome<()> {
        self.arithmetic(AddSub::Sub, dst, lhs, rhs.into())
    }
    pub fn subs(&mut self, dst: Gpr, lhs: Gpr, rhs: impl Into<Addend>) -> Outcome<()> {
        self.arithmetic(AddSub::Subs, dst, lhs, rhs.into())
    }
    pub fn cmp(&mut self, lhs: Gpr, rhs: impl Into<Addend>) -> Outcome<()> {
        self.subs(if lhs.wide() { Gpr::X(31) } else { Gpr::W(31) }, lhs, rhs)
    }

    /// Append the destination to the supplied operands. This works for
    /// short conditional branches, HBC and the FEAT_CMPBR catalog too.
    pub fn branch_to(
        &mut self,
        form: arm::branch64::Form,
        args: &[Operand<'_>],
        condition: Option<Condition>,
        label: Label,
    ) -> Outcome<()> {
        if args.len() > 2 {
            return Err(self.error(Error::Operand));
        }
        let mut operands = [Operand::Target(0); 3];
        operands[..args.len()].copy_from_slice(args);
        let i = form
            .assemble(
                self.profile,
                0,
                &operands[..=args.len()],
                condition.map(|cc| cc as u8),
            )
            .map_err(|e| self.error(e))?;
        self.push(Statement::Reference(i, args.len(), label))
    }
    fn branch_form(&self, code: u32) -> Outcome<arm::branch64::Form> {
        arm::branch64::Form::from_code(code).ok_or_else(|| self.error(Error::Unsupported))
    }
    pub fn b(&mut self, label: Label) -> Outcome<()> {
        self.branch_to(self.branch_form(0x1400_0000)?, &[], None, label)
    }
    pub fn bl(&mut self, label: Label) -> Outcome<()> {
        self.branch_to(self.branch_form(0x9400_0000)?, &[], None, label)
    }
    pub fn b_cond(&mut self, cc: Condition, label: Label) -> Outcome<()> {
        self.branch_to(self.branch_form(0x5400_0000)?, &[], Some(cc), label)
    }
    pub fn cbz(&mut self, r: Gpr, label: Label) -> Outcome<()> {
        self.branch_to(
            self.branch_form(0x3400_0000 | r.width_bit())?,
            &[self.reg(r)?],
            None,
            label,
        )
    }
    pub fn cbnz(&mut self, r: Gpr, label: Label) -> Outcome<()> {
        self.branch_to(
            self.branch_form(0x3500_0000 | r.width_bit())?,
            &[self.reg(r)?],
            None,
            label,
        )
    }
    fn test_bit(&mut self, op: TestBit, r: Gpr, bit: u8, label: Label) -> Outcome<()> {
        let i = op
            .assemble(self.profile, 0, self.reg(r)?, bit.into(), 0)
            .map_err(|e| self.error(e))?;
        self.push(Statement::Reference(i, 2, label))
    }
    pub fn tbz(&mut self, r: Gpr, bit: u8, label: Label) -> Outcome<()> {
        self.test_bit(TestBit::Tbz, r, bit, label)
    }
    pub fn tbnz(&mut self, r: Gpr, bit: u8, label: Label) -> Outcome<()> {
        self.test_bit(TestBit::Tbnz, r, bit, label)
    }
    fn indirect(&mut self, code: u32, r: Gpr) -> Outcome<()> {
        let i = self
            .branch_form(code)?
            .assemble(self.profile, 0, &[self.reg(r)?], None)
            .map_err(|e| self.error(e))?;
        self.append(Statement::Instruction(i))
    }
    pub fn br(&mut self, r: Gpr) -> Outcome<()> {
        self.indirect(0xd61f_0000, r)
    }
    pub fn blr(&mut self, r: Gpr) -> Outcome<()> {
        self.indirect(0xd63f_0000, r)
    }
    pub fn ret(&mut self) -> Outcome<()> {
        self.indirect(0xd65f_0000, Gpr::X(30))
    }
    pub fn adr(&mut self, r: Gpr, label: Label) -> Outcome<()> {
        let i = arm::integer::Form::from_code(0x1000_0000)
            .ok_or_else(|| self.error(Error::Unsupported))?
            .assemble(self.profile, 0, &[self.reg(r)?, Operand::Target(0)], None)
            .map_err(|e| self.error(e))?;
        self.push(Statement::Reference(i, 1, label))
    }
    /// Load a PC-relative literal at a label: LDR to a W, X or SIMD&FP
    /// register, LDRSW to an X register, or PRFM with a hint number in
    /// `Operand::Imm`. The datum must be word aligned within 1 MiB of
    /// the load. Layout reports `Range` or `Alignment` otherwise. It does
    /// not expand a literal load.
    pub fn literal(&mut self, name: &str, rt: Operand<'_>, label: Label) -> Outcome<()> {
        let i = arm::select(self.profile, 0, name, &[rt, Operand::Target(0)], None)
            .map_err(|e| self.error(e))?;
        let slot = i
            .operands()
            .iter()
            .position(|o| {
                matches!(
                    o,
                    Operand::Target(_)
                        | Operand::Mem(crate::Memory {
                            target: Some(_),
                            ..
                        })
                )
            })
            .ok_or_else(|| self.error(Error::Operand))?;
        self.push(Statement::Reference(i, slot, label))
    }
    pub fn nop(&mut self) -> Outcome<()> {
        let i = arm::system::Hint::from_immediate(0)
            .ok_or_else(|| self.error(Error::Unsupported))?
            .assemble(self.profile, 0)
            .map_err(|e| self.error(e))?;
        self.append(Statement::Instruction(i))
    }
}
