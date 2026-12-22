//! Typed RISC-V (`RV32`/`RV64`) block construction over the common layout engine.
#[cfg(feature = "alloc")]
pub use crate::block_asm::Assembled;
use crate::{Error, Instruction, Label, Memory, Outcome, Statement, Target, riscv};
use varcha_core::Operand;

/// A typed RISC-V block builder. Label-bearing branch and jump helpers defer
/// displacements to layout, which widens `c.j`, `c.jal`, `c.beqz`, and `c.bnez`
/// under `BranchPolicy::Widen` and expands out-of-range `b<cc>` to
/// `b<inv_cc> + jal` under `BranchPolicy::Direct`.
pub type Assembler<'buf, 'data> = crate::block_asm::Builder<'buf, 'data, { Target::Riscv as u16 }>;

impl<'buf, 'data> Assembler<'buf, 'data> {
    fn emit_static(&mut self, result: crate::Result<Instruction<'static>>) -> Outcome<()> {
        let i = result.map_err(|e| self.error(e))?;
        self.append(Statement::Instruction(i))
    }

    fn emit_pair(&mut self, result: crate::Result<[Instruction<'static>; 2]>) -> Outcome<()> {
        let [head, tail] = result.map_err(|e| self.error(e))?;
        self.append(Statement::Instruction(head))?;
        self.append(Statement::Instruction(tail))
    }

    fn reg(id: u16) -> Result<Operand<'static>, Error> {
        if id < 32 {
            Ok(Operand::Reg(id))
        } else {
            Err(Error::Operand)
        }
    }

    fn mem(base: u16, displacement: i64, width: u16) -> Result<Operand<'static>, Error> {
        if base < 32 {
            Ok(Operand::Mem(Memory {
                base,
                index: 0,
                scale: 0,
                displacement,
                width,
                target: None,
            }))
        } else {
            Err(Error::Operand)
        }
    }

    /// Check `i`, refresh derived fields, detach any source bytes, and append it.
    pub fn exact(&mut self, i: &Instruction<'data>) -> Outcome<()> {
        if i.profile != self.profile {
            return Err(self.error(Error::Profile));
        }
        let owned = riscv::exact(i).map_err(|e| self.error(e))?;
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
        let owned = riscv::exact(i).map_err(|e| self.error(e))?;
        self.push(Statement::Reference(owned, operand, label))
    }

    /// Append an instruction selected by mnemonic at address `0`.
    pub fn select(&mut self, mnemonic: &str, args: &[Operand<'_>]) -> Outcome<()> {
        self.select_at(0, mnemonic, args)
    }

    /// Append an instruction selected by mnemonic at explicit address `ip`.
    pub fn select_at(&mut self, ip: u64, mnemonic: &str, args: &[Operand<'_>]) -> Outcome<()> {
        self.emit_static(riscv::select(self.profile, ip, mnemonic, args))
    }

    /// Append a fixed `auipc rd, hi20; addi rd, rd, lo12` pair targeting absolute
    /// `target` from explicit `ip`.
    pub fn auipc_addi(&mut self, ip: u64, rd: u16, target: u64) -> Outcome<()> {
        self.emit_pair(riscv::auipc_addi(self.profile, ip, rd, target))
    }

    /// Append a fixed `auipc temp, hi20; jalr rd, temp, lo12` pair targeting
    /// absolute `target` from explicit `ip`.
    pub fn auipc_jalr(&mut self, ip: u64, rd: u16, temp: u16, target: u64) -> Outcome<()> {
        self.emit_pair(riscv::auipc_jalr(self.profile, ip, rd, temp, target))
    }

    /// Append a PC-relative `auipc rd, %pcrel_hi(label)` bound at layout time.
    pub fn auipc_label(&mut self, rd: u16, label: Label) -> Outcome<()> {
        let rd = Self::reg(rd).map_err(|e| self.error(e))?;
        let mut i = Instruction::new(
            self.profile,
            0,
            &[],
            riscv::Form::Auipc as u32,
            riscv::Form::Auipc.mnemonic(),
        );
        i.advance = 4;
        i.operands[0] = rd;
        i.operands[1] = Operand::Target(0);
        self.push(Statement::Reference(i, 1, label))
    }

    /// Append a layout-resolved PC-relative `auipc rd, hi20; addi rd, rd, lo12`
    /// pair materializing `label` into `rd`.
    pub fn auipc_addi_label(&mut self, rd: u16, label: Label) -> Outcome<()> {
        let reg = Self::reg(rd).map_err(|e| self.error(e))?;
        self.auipc_label(rd, label)?;
        let mut addi = Instruction::new(
            self.profile,
            0,
            &[],
            riscv::Form::Addi as u32,
            riscv::Form::Addi.mnemonic(),
        );
        addi.advance = 4;
        addi.operands[0] = reg;
        addi.operands[1] = reg;
        addi.operands[2] = Operand::Target(0);
        self.push(Statement::Reference(addi, 2, label))
    }

    /// Append a layout-resolved PC-relative `auipc temp, hi20; jalr rd, temp, lo12`
    /// pair calling or jumping to `label`.
    pub fn auipc_jalr_label(&mut self, rd: u16, temp: u16, label: Label) -> Outcome<()> {
        let rd_op = Self::reg(rd).map_err(|e| self.error(e))?;
        let temp_op = Self::reg(temp).map_err(|e| self.error(e))?;
        self.auipc_label(temp, label)?;
        let mut jalr = Instruction::new(
            self.profile,
            0,
            &[],
            riscv::Form::Jalr as u32,
            riscv::Form::Jalr.mnemonic(),
        );
        jalr.advance = 4;
        jalr.operands[0] = rd_op;
        jalr.operands[1] = temp_op;
        jalr.operands[2] = Operand::Target(0);
        self.push(Statement::Reference(jalr, 2, label))
    }

    fn emit_form(&mut self, form: riscv::Form, ops: &[Operand<'static>]) -> Outcome<()> {
        let mut i = Instruction::new(self.profile, 0, &[], form as u32, form.mnemonic());
        i.advance = form.len() as u64;
        i.modifiers = if form.is_compressed() {
            riscv::MOD_COMPRESSED
        } else {
            0
        };
        i.flow = match form {
            riscv::Form::CJal | riscv::Form::Jal => crate::Flow::Call,
            riscv::Form::CJ => crate::Flow::Branch,
            riscv::Form::CBeqz
            | riscv::Form::CBnez
            | riscv::Form::Beq
            | riscv::Form::Bne
            | riscv::Form::Blt
            | riscv::Form::Bge
            | riscv::Form::Bltu
            | riscv::Form::Bgeu => crate::Flow::Conditional,
            _ => crate::Flow::Next,
        };
        i.operands[..ops.len()].copy_from_slice(ops);
        self.emit_static(riscv::exact(&i))
    }

    fn branch_ref(
        &mut self,
        form: riscv::Form,
        ops: &[Operand<'static>],
        slot: usize,
        label: Label,
    ) -> Outcome<()> {
        let mut i = Instruction::new(self.profile, 0, &[], form as u32, form.mnemonic());
        i.advance = form.len() as u64;
        i.available = form.available_on(self.profile);
        i.modifiers = if form.is_compressed() {
            riscv::MOD_COMPRESSED
        } else {
            0
        };
        i.flow = match form {
            riscv::Form::CJ => crate::Flow::Branch,
            riscv::Form::CJal => crate::Flow::Call,
            riscv::Form::Jal if ops[0] == Operand::Reg(riscv::REG_ZERO) => crate::Flow::Branch,
            riscv::Form::Jal => crate::Flow::Call,
            _ => crate::Flow::Conditional,
        };
        i.operands[..ops.len()].copy_from_slice(ops);
        if !i.available {
            return Err(self.error(Error::Profile));
        }
        self.push(Statement::Reference(i, slot, label))
    }

    /// Append `nop` (compressed `c.nop` when `C`/`Zca` is enabled).
    pub fn nop(&mut self) -> Outcome<()> {
        self.select("nop", &[])
    }
    /// Append `ret` (compressed `c.jr ra` when `C`/`Zca` is enabled).
    pub fn ret(&mut self) -> Outcome<()> {
        self.select("ret", &[])
    }
    /// Append `ecall`.
    pub fn ecall(&mut self) -> Outcome<()> {
        self.select("ecall", &[])
    }
    /// Append `ebreak` (compressed `c.ebreak` when `C`/`Zca` is enabled).
    pub fn ebreak(&mut self) -> Outcome<()> {
        self.select("ebreak", &[])
    }

    /// Append `mv rd, rs`.
    pub fn mv(&mut self, rd: u16, rs: u16) -> Outcome<()> {
        let rd = Self::reg(rd).map_err(|e| self.error(e))?;
        let rs = Self::reg(rs).map_err(|e| self.error(e))?;
        self.select("mv", &[rd, rs])
    }
    /// Append `li rd, imm`.
    pub fn li(&mut self, rd: u16, imm: i64) -> Outcome<()> {
        let rd = Self::reg(rd).map_err(|e| self.error(e))?;
        self.select("li", &[rd, Operand::Signed(imm)])
    }
    /// Append `lui rd, imm20`.
    pub fn lui(&mut self, rd: u16, imm20: u32) -> Outcome<()> {
        let rd = Self::reg(rd).map_err(|e| self.error(e))?;
        self.select("lui", &[rd, Operand::Imm(u64::from(imm20))])
    }

    fn r_type(&mut self, form: riscv::Form, rd: u16, rs1: u16, rs2: u16) -> Outcome<()> {
        let rd = Self::reg(rd).map_err(|e| self.error(e))?;
        let rs1 = Self::reg(rs1).map_err(|e| self.error(e))?;
        let rs2 = Self::reg(rs2).map_err(|e| self.error(e))?;
        self.emit_form(form, &[rd, rs1, rs2])
    }
    fn i_type(&mut self, form: riscv::Form, rd: u16, rs1: u16, imm: i64) -> Outcome<()> {
        let rd = Self::reg(rd).map_err(|e| self.error(e))?;
        let rs1 = Self::reg(rs1).map_err(|e| self.error(e))?;
        self.emit_form(form, &[rd, rs1, Operand::Signed(imm)])
    }
    fn sh_type(&mut self, form: riscv::Form, rd: u16, rs1: u16, shamt: u32) -> Outcome<()> {
        let rd = Self::reg(rd).map_err(|e| self.error(e))?;
        let rs1 = Self::reg(rs1).map_err(|e| self.error(e))?;
        self.emit_form(form, &[rd, rs1, Operand::Imm(u64::from(shamt))])
    }

    /// Append 32-bit `add rd, rs1, rs2`.
    pub fn add(&mut self, rd: u16, rs1: u16, rs2: u16) -> Outcome<()> {
        self.r_type(riscv::Form::Add, rd, rs1, rs2)
    }
    /// Append 32-bit `sub rd, rs1, rs2`.
    pub fn sub(&mut self, rd: u16, rs1: u16, rs2: u16) -> Outcome<()> {
        self.r_type(riscv::Form::Sub, rd, rs1, rs2)
    }
    /// Append 32-bit `and rd, rs1, rs2`.
    pub fn and(&mut self, rd: u16, rs1: u16, rs2: u16) -> Outcome<()> {
        self.r_type(riscv::Form::And, rd, rs1, rs2)
    }
    /// Append 32-bit `or rd, rs1, rs2`.
    pub fn or(&mut self, rd: u16, rs1: u16, rs2: u16) -> Outcome<()> {
        self.r_type(riscv::Form::Or, rd, rs1, rs2)
    }
    /// Append 32-bit `xor rd, rs1, rs2`.
    pub fn xor(&mut self, rd: u16, rs1: u16, rs2: u16) -> Outcome<()> {
        self.r_type(riscv::Form::Xor, rd, rs1, rs2)
    }
    /// Append 32-bit `addi rd, rs1, imm`.
    pub fn addi(&mut self, rd: u16, rs1: u16, imm: i64) -> Outcome<()> {
        self.i_type(riscv::Form::Addi, rd, rs1, imm)
    }
    /// Append 32-bit `andi rd, rs1, imm`.
    pub fn andi(&mut self, rd: u16, rs1: u16, imm: i64) -> Outcome<()> {
        self.i_type(riscv::Form::Andi, rd, rs1, imm)
    }
    /// Append 32-bit `ori rd, rs1, imm`.
    pub fn ori(&mut self, rd: u16, rs1: u16, imm: i64) -> Outcome<()> {
        self.i_type(riscv::Form::Ori, rd, rs1, imm)
    }
    /// Append 32-bit `xori rd, rs1, imm`.
    pub fn xori(&mut self, rd: u16, rs1: u16, imm: i64) -> Outcome<()> {
        self.i_type(riscv::Form::Xori, rd, rs1, imm)
    }
    /// Append 32-bit `slli rd, rs1, shamt`.
    pub fn slli(&mut self, rd: u16, rs1: u16, shamt: u32) -> Outcome<()> {
        self.sh_type(riscv::Form::Slli, rd, rs1, shamt)
    }
    /// Append 32-bit `srli rd, rs1, shamt`.
    pub fn srli(&mut self, rd: u16, rs1: u16, shamt: u32) -> Outcome<()> {
        self.sh_type(riscv::Form::Srli, rd, rs1, shamt)
    }
    /// Append 32-bit `srai rd, rs1, shamt`.
    pub fn srai(&mut self, rd: u16, rs1: u16, shamt: u32) -> Outcome<()> {
        self.sh_type(riscv::Form::Srai, rd, rs1, shamt)
    }

    /// Append 32-bit `lw rd, disp(base)`.
    pub fn lw(&mut self, rd: u16, base: u16, disp: i64) -> Outcome<()> {
        let rd = Self::reg(rd).map_err(|e| self.error(e))?;
        let mem = Self::mem(base, disp, 32).map_err(|e| self.error(e))?;
        self.emit_form(riscv::Form::Lw, &[rd, mem])
    }
    /// Append 32-bit `ld rd, disp(base)` (`RV64`).
    pub fn ld(&mut self, rd: u16, base: u16, disp: i64) -> Outcome<()> {
        let rd = Self::reg(rd).map_err(|e| self.error(e))?;
        let mem = Self::mem(base, disp, 64).map_err(|e| self.error(e))?;
        self.emit_form(riscv::Form::Ld, &[rd, mem])
    }
    /// Append 32-bit `sw rs2, disp(base)`.
    pub fn sw(&mut self, rs2: u16, base: u16, disp: i64) -> Outcome<()> {
        let rs2 = Self::reg(rs2).map_err(|e| self.error(e))?;
        let mem = Self::mem(base, disp, 32).map_err(|e| self.error(e))?;
        self.emit_form(riscv::Form::Sw, &[rs2, mem])
    }
    /// Append 32-bit `sd rs2, disp(base)` (`RV64`).
    pub fn sd(&mut self, rs2: u16, base: u16, disp: i64) -> Outcome<()> {
        let rs2 = Self::reg(rs2).map_err(|e| self.error(e))?;
        let mem = Self::mem(base, disp, 64).map_err(|e| self.error(e))?;
        self.emit_form(riscv::Form::Sd, &[rs2, mem])
    }

    /// Append 32-bit `jal rd, label`.
    pub fn jal(&mut self, rd: u16, label: Label) -> Outcome<()> {
        let rd = Self::reg(rd).map_err(|e| self.error(e))?;
        self.branch_ref(riscv::Form::Jal, &[rd, Operand::Target(0)], 1, label)
    }
    /// Append 32-bit `jal zero, label`.
    pub fn j(&mut self, label: Label) -> Outcome<()> {
        self.jal(riscv::REG_ZERO, label)
    }
    /// Append 16-bit `c.j label` (widens to `jal zero, label` under `BranchPolicy::Widen`).
    pub fn c_j(&mut self, label: Label) -> Outcome<()> {
        self.branch_ref(riscv::Form::CJ, &[Operand::Target(0)], 0, label)
    }
    /// Append 16-bit `c.jal label` (`RV32`, widens to `jal ra, label` under `BranchPolicy::Widen`).
    pub fn c_jal(&mut self, label: Label) -> Outcome<()> {
        self.branch_ref(riscv::Form::CJal, &[Operand::Target(0)], 0, label)
    }
    /// Append 16-bit `c.beqz rs1, label` (`rs1` in `x8..=x15`; widens to `beq` under `BranchPolicy::Widen`).
    pub fn c_beqz(&mut self, rs1: u16, label: Label) -> Outcome<()> {
        if !(8..=15).contains(&rs1) {
            return Err(self.error(Error::Operand));
        }
        self.branch_ref(
            riscv::Form::CBeqz,
            &[Operand::Reg(rs1), Operand::Target(0)],
            1,
            label,
        )
    }
    /// Append 16-bit `c.bnez rs1, label` (`rs1` in `x8..=x15`; widens to `bne` under `BranchPolicy::Widen`).
    pub fn c_bnez(&mut self, rs1: u16, label: Label) -> Outcome<()> {
        if !(8..=15).contains(&rs1) {
            return Err(self.error(Error::Operand));
        }
        self.branch_ref(
            riscv::Form::CBnez,
            &[Operand::Reg(rs1), Operand::Target(0)],
            1,
            label,
        )
    }

    fn cond_branch(&mut self, form: riscv::Form, rs1: u16, rs2: u16, label: Label) -> Outcome<()> {
        let rs1 = Self::reg(rs1).map_err(|e| self.error(e))?;
        let rs2 = Self::reg(rs2).map_err(|e| self.error(e))?;
        self.branch_ref(form, &[rs1, rs2, Operand::Target(0)], 2, label)
    }

    /// Append 32-bit `beq rs1, rs2, label` (expands to `bne + jal` under `BranchPolicy::Direct`).
    pub fn beq(&mut self, rs1: u16, rs2: u16, label: Label) -> Outcome<()> {
        self.cond_branch(riscv::Form::Beq, rs1, rs2, label)
    }
    /// Append 32-bit `bne rs1, rs2, label`.
    pub fn bne(&mut self, rs1: u16, rs2: u16, label: Label) -> Outcome<()> {
        self.cond_branch(riscv::Form::Bne, rs1, rs2, label)
    }
    /// Append 32-bit `blt rs1, rs2, label`.
    pub fn blt(&mut self, rs1: u16, rs2: u16, label: Label) -> Outcome<()> {
        self.cond_branch(riscv::Form::Blt, rs1, rs2, label)
    }
    /// Append 32-bit `bge rs1, rs2, label`.
    pub fn bge(&mut self, rs1: u16, rs2: u16, label: Label) -> Outcome<()> {
        self.cond_branch(riscv::Form::Bge, rs1, rs2, label)
    }
    /// Append 32-bit `bltu rs1, rs2, label`.
    pub fn bltu(&mut self, rs1: u16, rs2: u16, label: Label) -> Outcome<()> {
        self.cond_branch(riscv::Form::Bltu, rs1, rs2, label)
    }
    /// Append 32-bit `bgeu rs1, rs2, label`.
    pub fn bgeu(&mut self, rs1: u16, rs2: u16, label: Label) -> Outcome<()> {
        self.cond_branch(riscv::Form::Bgeu, rs1, rs2, label)
    }

    /// Append `jr rs1` (`jalr zero, rs1, 0`).
    pub fn jr(&mut self, rs1: u16) -> Outcome<()> {
        self.jalr(riscv::REG_ZERO, rs1, 0)
    }
    /// Append 32-bit `jalr rd, rs1, imm`.
    pub fn jalr(&mut self, rd: u16, rs1: u16, imm: i64) -> Outcome<()> {
        self.i_type(riscv::Form::Jalr, rd, rs1, imm)
    }
}
