//! A64, A32, and T32/Thumb-16 block construction using the backend's checked
//! family constructors.
#[cfg(feature = "alloc")]
pub use crate::block_asm::Assembled;
use crate::{Error, Instruction, Label, Memory, Operand, Outcome, State, Statement, Target, arm};
use Operand::{Imm, Reg};
use arm::{branch64::TestBit, integer::AddSub};

/// A typed Arm (A64, A32, or T32/Thumb-16) block builder. Label methods defer
/// displacements to layout. Use [Self::exact] for a selected extension form or
/// [Self::push] to keep the source mapping of a decoded instruction.
pub type Assembler<'buf, 'data> = crate::block_asm::Builder<'buf, 'data, { Target::Arm as u16 }>;

/// W(31) and X(31) name the zero registers. Stack pointers are explicit.
/// Indices above 31 fail at the statement that uses the register.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Gpr {
    /// The 32-bit register Wn. W(31) is WZR.
    W(u8),
    /// The 64-bit register Xn. X(31) is XZR.
    X(u8),
    /// The 64-bit stack pointer SP.
    Sp,
    /// The 32-bit stack pointer WSP.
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
    /// A register operand, not shifted.
    Register(Gpr),
    /// An unsigned immediate. The ADD/SUB constructor checks that it fits
    /// the 12-bit field, optionally shifted left by 12.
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
    /// Equal (Z set).
    Eq = 0,
    /// Not equal (Z clear).
    Ne = 1,
    /// Unsigned higher or same (C set). Also spelled CS.
    Hs = 2,
    /// Unsigned lower (C clear). Also spelled CC.
    Lo = 3,
    /// Negative (N set).
    Mi = 4,
    /// Positive or zero (N clear).
    Pl = 5,
    /// Overflow (V set).
    Vs = 6,
    /// No overflow (V clear).
    Vc = 7,
    /// Unsigned higher (C set and Z clear).
    Hi = 8,
    /// Unsigned lower or same (C clear or Z set).
    Ls = 9,
    /// Signed greater or equal (N equals V).
    Ge = 10,
    /// Signed less than (N differs from V).
    Lt = 11,
    /// Signed greater than (Z clear and N equals V).
    Gt = 12,
    /// Signed less or equal (Z set or N differs from V).
    Le = 13,
    /// Always.
    Al = 14,
    /// Always. Encoded as 15 but behaves as AL.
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

    /// Append ADD `dst`, `lhs`, `rhs`. A failure names this statement and
    /// carries [`Error::Operand`] for a register number above 31, or the error
    /// of the ADD constructor, for example for an immediate that does not fit.
    pub fn add(&mut self, dst: Gpr, lhs: Gpr, rhs: impl Into<Addend>) -> Outcome<()> {
        self.arithmetic(AddSub::Add, dst, lhs, rhs.into())
    }
    /// Append ADDS `dst`, `lhs`, `rhs`, which also sets NZCV. Errors as for
    /// [`Self::add`].
    pub fn adds(&mut self, dst: Gpr, lhs: Gpr, rhs: impl Into<Addend>) -> Outcome<()> {
        self.arithmetic(AddSub::Adds, dst, lhs, rhs.into())
    }
    /// Append SUB `dst`, `lhs`, `rhs`. Errors as for [`Self::add`].
    pub fn sub(&mut self, dst: Gpr, lhs: Gpr, rhs: impl Into<Addend>) -> Outcome<()> {
        self.arithmetic(AddSub::Sub, dst, lhs, rhs.into())
    }
    /// Append SUBS `dst`, `lhs`, `rhs`, which also sets NZCV. Errors as for
    /// [`Self::add`].
    pub fn subs(&mut self, dst: Gpr, lhs: Gpr, rhs: impl Into<Addend>) -> Outcome<()> {
        self.arithmetic(AddSub::Subs, dst, lhs, rhs.into())
    }
    /// Append CMP `lhs`, `rhs`: SUBS into the zero register of `lhs`'s width.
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
    /// Append an A32 or wide T32 relative branch to `label`.
    /// Register-indirect branch forms fail with [`Error::Operand`].
    pub fn branch32(
        &mut self,
        op: arm::branch32::Op,
        cc: arm::Condition32,
        label: Label,
    ) -> Outcome<()> {
        let (i, _) = op
            .assemble(self.profile, 0, cc, State::default(), Operand::Target(4))
            .map_err(|e| self.error(e))?;
        self.push(Statement::Reference(i, 0, label))
    }
    /// Append a two-byte Thumb instruction with `args`.
    /// Use [`Self::b_cond`] or [`Self::thumb16_branch`] for label branches.
    pub fn thumb16(&mut self, op: arm::thumb16::Op, args: &[Operand<'_>]) -> Outcome<()> {
        let (i, _) = op
            .assemble(
                self.profile,
                0,
                arm::Condition32::Al,
                State::default(),
                args,
            )
            .map_err(|e| self.error(e))?;
        self.append(Statement::Instruction(i))
    }
    /// Append a two-byte Thumb PC-relative instruction targeting `label`.
    /// Supplies the placeholder target after `args` (up to four leading
    /// operands), covering `B`, `Cbz`, `Cbnz`, `Adr`, and `LdrLiteral`.
    /// For conditional `BCond`, use [`Self::b_cond`].
    pub fn thumb16_branch(
        &mut self,
        op: arm::thumb16::Op,
        args: &[Operand<'_>],
        label: Label,
    ) -> Outcome<()> {
        if args.len() > 4 {
            return Err(self.error(Error::Operand));
        }
        let mut operands = [Operand::None; 5];
        operands[..args.len()].copy_from_slice(args);
        operands[args.len()] = if op == arm::thumb16::Op::LdrLiteral {
            Operand::Mem(Memory {
                base: 15,
                width: 32,
                target: Some(4),
                ..Memory::default()
            })
        } else {
            Operand::Target(4)
        };
        let (i, _) = op
            .assemble(
                self.profile,
                0,
                arm::Condition32::Al,
                State::default(),
                &operands[..=args.len()],
            )
            .map_err(|e| self.error(e))?;
        self.push(Statement::Reference(i, args.len(), label))
    }
    /// Append A32 `ADR` or Thumb `ADR` targeting `label`. In Thumb mode,
    /// `wide: false` emits the narrow encoding (widened to `ADR.W` by layout
    /// when needed) and `wide: true` emits `ADR.W` directly.
    pub fn adr32(&mut self, wide: bool, rd: u8, label: Label) -> Outcome<()> {
        let i = match (self.profile.mode, wide) {
            (32, false) => arm::adr32(self.profile, 0, arm::Condition32::Al, rd, 8),
            (16, false) => arm::thumb16::Op::Adr
                .assemble(
                    self.profile,
                    0,
                    arm::Condition32::Al,
                    State::default(),
                    &[Reg(u16::from(rd)), Operand::Target(4)],
                )
                .map(|(i, _)| i),
            (16, true) => arm::thumb_imm::assemble(
                self.profile,
                0,
                State::default(),
                arm::thumb_imm::Op::Adr,
                &[Reg(u16::from(rd)), Operand::Target(4)],
            ),
            _ => Err(Error::Profile),
        }
        .map_err(|e| self.error(e))?;
        self.push(Statement::Reference(i, 1, label))
    }
    /// Append B to `label`. Layout computes the displacement, widening narrow
    /// Thumb `B` to `B.W` when needed.
    pub fn b(&mut self, label: Label) -> Outcome<()> {
        match self.profile.mode {
            64 => self.branch_to(self.branch_form(0x1400_0000)?, &[], None, label),
            32 => self.branch32(arm::branch32::Op::B, arm::Condition32::Al, label),
            16 => self.thumb16_branch(arm::thumb16::Op::B, &[], label),
            _ => Err(self.error(Error::Profile)),
        }
    }
    /// Append BL to `label`, a call that writes the return address to X30 or LR.
    pub fn bl(&mut self, label: Label) -> Outcome<()> {
        match self.profile.mode {
            64 => self.branch_to(self.branch_form(0x9400_0000)?, &[], None, label),
            32 => self.branch32(arm::branch32::Op::Bl, arm::Condition32::Al, label),
            16 => self.branch32(arm::branch32::Op::BlThumb, arm::Condition32::Al, label),
            _ => Err(self.error(Error::Profile)),
        }
    }
    /// Append B.`cc` to `label`. On A32, `Condition::Nv` fails with
    /// [`Error::Operand`]. On Thumb, `Condition::Al` emits unconditional `B`,
    /// `Condition::Nv` fails with [`Error::Operand`], and narrow `B.cc` widens
    /// to `B.W` when needed.
    pub fn b_cond(&mut self, cc: Condition, label: Label) -> Outcome<()> {
        match self.profile.mode {
            64 => self.branch_to(self.branch_form(0x5400_0000)?, &[], Some(cc), label),
            32 => {
                let c =
                    arm::Condition32::try_from(cc as u8).map_err(|_| self.error(Error::Operand))?;
                self.branch32(arm::branch32::Op::B, c, label)
            }
            16 => match cc {
                Condition::Al => self.b(label),
                Condition::Nv => Err(self.error(Error::Operand)),
                _ => {
                    let c = arm::Condition32::try_from(cc as u8)
                        .map_err(|_| self.error(Error::Operand))?;
                    let (i, _) = arm::thumb16::Op::BCond
                        .assemble(self.profile, 0, c, State::default(), &[Operand::Target(4)])
                        .map_err(|e| self.error(e))?;
                    self.push(Statement::Reference(i, 0, label))
                }
            },
            _ => Err(self.error(Error::Profile)),
        }
    }
    /// Append CBZ: branch to `label` when `r` is zero. The width of `r`
    /// selects the 32- or 64-bit form.
    pub fn cbz(&mut self, r: Gpr, label: Label) -> Outcome<()> {
        self.branch_to(
            self.branch_form(0x3400_0000 | r.width_bit())?,
            &[self.reg(r)?],
            None,
            label,
        )
    }
    /// Append CBNZ: branch to `label` when `r` is not zero. The width of `r`
    /// selects the 32- or 64-bit form.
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
    /// Append TBZ: branch to `label` when bit number `bit` of `r` is zero.
    /// A bit number outside the register width fails with [`Error::Range`].
    pub fn tbz(&mut self, r: Gpr, bit: u8, label: Label) -> Outcome<()> {
        self.test_bit(TestBit::Tbz, r, bit, label)
    }
    /// Append TBNZ: branch to `label` when bit number `bit` of `r` is one.
    /// A bit number outside the register width fails with [`Error::Range`].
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
    /// Append BR: jump to the address in `r`.
    pub fn br(&mut self, r: Gpr) -> Outcome<()> {
        self.indirect(0xd61f_0000, r)
    }
    /// Append BLR: call the address in `r`, writing the return address to X30.
    pub fn blr(&mut self, r: Gpr) -> Outcome<()> {
        self.indirect(0xd63f_0000, r)
    }
    /// Append RET through X30.
    pub fn ret(&mut self) -> Outcome<()> {
        self.indirect(0xd65f_0000, Gpr::X(30))
    }
    /// Append ADR: write the address of `label` to `r`. Layout computes the
    /// PC-relative offset.
    pub fn adr(&mut self, r: Gpr, label: Label) -> Outcome<()> {
        let i = arm::integer::Form::from_code(0x1000_0000)
            .ok_or_else(|| self.error(Error::Unsupported))?
            .assemble(self.profile, 0, &[self.reg(r)?, Operand::Target(0)], None)
            .map_err(|e| self.error(e))?;
        self.push(Statement::Reference(i, 1, label))
    }
    /// Load a PC-relative literal at a label: LDR to a W, X or SIMD&FP
    /// register, LDRSW to an X register, or PRFM with a hint number in
    /// `Operand::Imm`. The datum must be word aligned, or layout reports
    /// `Alignment`. Beyond 1 MiB of the load, layout expands a load into a
    /// general-purpose register other than the zero register under
    /// [`BranchPolicy::Direct`](crate::BranchPolicy::Direct), `Indirect` and
    /// the A64 veneer policies, to ADRP into that register and the load
    /// with the low twelve address bits. Under an A64 veneer policy, other
    /// literal loads and PRFM use X16 or X17 instead. ADD applies the low
    /// bits when they are not a multiple of the datum size. Otherwise, and
    /// beyond 4 GiB, layout reports `Range`.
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
    /// Append NOP in the builder's execution state (A64, A32, or Thumb).
    pub fn nop(&mut self) -> Outcome<()> {
        let i = match self.profile.mode {
            64 => arm::system::Hint::from_immediate(0)
                .ok_or_else(|| self.error(Error::Unsupported))?
                .assemble(self.profile, 0)
                .map_err(|e| self.error(e))?,
            32 => {
                let op = arm::control32::Op::named(self.profile, "nop", 0)
                    .ok_or_else(|| self.error(Error::Unsupported))?;
                arm::control32::assemble(
                    self.profile,
                    0,
                    arm::Condition32::Al,
                    State::default(),
                    op,
                    &[],
                )
                .map_err(|e| self.error(e))?
            }
            16 => {
                arm::thumb16::Op::Nop
                    .assemble(self.profile, 0, arm::Condition32::Al, State::default(), &[])
                    .map_err(|e| self.error(e))?
                    .0
            }
            _ => return Err(self.error(Error::Profile)),
        };
        self.append(Statement::Instruction(i))
    }
}
