//! Architectural side-effect analysis for RISC-V instructions.

use crate::forms::Form;
use crate::{MOD_AQ, MOD_RL, REG_F0, REG_RA, REG_SP, REG_X0};
use varcha_core::{Error, Flow, Instruction, Operand, Result};

/// Detailed architectural side effects of one RISC-V instruction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Effect {
    /// Bitmask of GPRs `x0..x31` read as data inputs (bit 0 is always clear).
    pub gpr_read: u32,
    /// Bitmask of GPRs `x0..x31` written (bit 0 is always clear because `x0` discards writes).
    pub gpr_write: u32,
    /// Bitmask of FPRs `f0..f31` read.
    pub fpr_read: u32,
    /// Bitmask of FPRs `f0..f31` written.
    pub fpr_write: u32,
    /// Memory transfer width in bits (`0` when no memory access occurs).
    pub mem_bits: u16,
    /// True if the instruction reads memory (loads, `lr.*`, AMOs).
    pub mem_read: bool,
    /// True if the instruction writes memory (stores, `sc.*`, AMOs).
    pub mem_write: bool,
    /// True if the instruction is an atomic memory operation (`lr.*`, `sc.*`, `amo*`).
    pub atomic: bool,
    /// Ordering bits (`bit 0 = aq`, `bit 1 = rl`).
    pub ordering: u8,
    /// 12-bit CSR number accessed (`0..=0xfff`), if any.
    pub csr: Option<u16>,
    /// True if the instruction reads the CSR.
    pub csr_read: bool,
    /// True if the instruction writes the CSR.
    pub csr_write: bool,
    /// True if the instruction reads `frm` / `fcsr`.
    pub reads_fcsr: bool,
    /// True if the instruction may write `fflags` / `fcsr`.
    pub writes_fcsr: bool,
    /// True if the instruction acts as a memory, instruction, or TLB barrier.
    pub fence: bool,
    /// Structural control-flow class.
    pub flow: Flow,
}

impl Effect {
    #[inline]
    fn read_op(&mut self, op: Operand<'_>) {
        match op {
            Operand::Reg(r @ 1..=31) => self.gpr_read |= 1u32 << r,
            Operand::Reg(r @ 32..=63) => self.fpr_read |= 1u32 << (r - REG_F0),
            Operand::Mem(m) => {
                if m.base > REG_X0 && m.base < 32 {
                    self.gpr_read |= 1u32 << m.base;
                }
                if m.width != 0 {
                    self.mem_bits = m.width;
                }
            }
            _ => {}
        }
    }

    #[inline]
    fn write_op(&mut self, op: Operand<'_>) {
        match op {
            Operand::Reg(r @ 1..=31) => self.gpr_write |= 1u32 << r,
            Operand::Reg(r @ 32..=63) => self.fpr_write |= 1u32 << (r - REG_F0),
            _ => {}
        }
    }
}

/// Operand-slot read/write masks stored in [`varcha_core::Effects`].
///
/// Bit `n` corresponds to explicit operand slot `n`.
pub(crate) const fn operand_rw_masks(form: Form) -> (u8, u8) {
    match form {
        // Zero operands
        Form::CNop
        | Form::FenceTso
        | Form::FenceI
        | Form::Ecall
        | Form::Ebreak
        | Form::CEbreak
        | Form::Uret
        | Form::Sret
        | Form::Mret
        | Form::Dret
        | Form::Wfi
        | Form::WrsNto
        | Form::WrsSto
        | Form::SfenceWInval
        | Form::SfenceInvalIr => (0, 0),

        // Target / register jumps
        Form::CJ | Form::CJal => (0, 0),
        Form::CJr | Form::CJalr => (0b001, 0),
        Form::Jal => (0b010, 0b001),

        // Branches
        Form::CBeqz | Form::CBnez => (0b011, 0),
        Form::Beq | Form::Bne | Form::Blt | Form::Bge | Form::Bltu | Form::Bgeu => (0b111, 0),

        // Fence / sfence
        Form::Fence | Form::SfenceVma | Form::SinvalVma => (0b011, 0),

        // Stores (slot 0 is value read, slot 1 is memory addr read & memory written)
        Form::Sb
        | Form::Sh
        | Form::Sw
        | Form::Sd
        | Form::CSw
        | Form::CSd
        | Form::CSwsp
        | Form::CSdsp
        | Form::CSb
        | Form::CSh
        | Form::Fsh
        | Form::Fsw
        | Form::Fsd
        | Form::Fsq
        | Form::CFsd
        | Form::CFsw
        | Form::CFsdsp
        | Form::CFswsp => (0b011, 0),

        // Loads / 2-op rd <- op1
        Form::Lui
        | Form::Auipc
        | Form::CLi
        | Form::CLui
        | Form::Lb
        | Form::Lh
        | Form::Lw
        | Form::Ld
        | Form::Lbu
        | Form::Lhu
        | Form::Lwu
        | Form::CLw
        | Form::CLd
        | Form::CLwsp
        | Form::CLdsp
        | Form::CLbu
        | Form::CLhu
        | Form::CLh
        | Form::Flh
        | Form::Flw
        | Form::Fld
        | Form::Flq
        | Form::CFld
        | Form::CFlw
        | Form::CFldsp
        | Form::CFlwsp
        | Form::LrW
        | Form::LrD
        | Form::CMv
        | Form::CZextB
        | Form::CSextB
        | Form::CZextH
        | Form::CSextH
        | Form::CZextW
        | Form::CNot
        | Form::Clz
        | Form::Clzw
        | Form::Ctz
        | Form::Ctzw
        | Form::Cpop
        | Form::Cpopw
        | Form::SextB
        | Form::SextH
        | Form::ZextH32
        | Form::ZextH64
        | Form::OrcB
        | Form::Brev8
        | Form::Rev8_32
        | Form::Rev8_64
        | Form::Zip
        | Form::Unzip
        | Form::Aes64im
        | Form::Sha256sum0
        | Form::Sha256sum1
        | Form::Sha256sig0
        | Form::Sha256sig1
        | Form::Sha512sum0
        | Form::Sha512sum1
        | Form::Sha512sig0
        | Form::Sha512sig1
        | Form::Sm3p0
        | Form::Sm3p1
        | Form::FsqrtS
        | Form::FsqrtD
        | Form::FsqrtH
        | Form::FsqrtQ
        | Form::FcvtSD
        | Form::FcvtSH
        | Form::FcvtSQ
        | Form::FcvtDS
        | Form::FcvtDH
        | Form::FcvtDQ
        | Form::FcvtHS
        | Form::FcvtHD
        | Form::FcvtHQ
        | Form::FcvtQS
        | Form::FcvtQD
        | Form::FcvtQH
        | Form::FroundS
        | Form::FroundD
        | Form::FroundH
        | Form::FroundQ
        | Form::FroundnxS
        | Form::FroundnxD
        | Form::FroundnxH
        | Form::FroundnxQ
        | Form::FcvtWS
        | Form::FcvtWuS
        | Form::FcvtLS
        | Form::FcvtLuS
        | Form::FcvtWD
        | Form::FcvtWuD
        | Form::FcvtLD
        | Form::FcvtLuD
        | Form::FcvtWH
        | Form::FcvtWuH
        | Form::FcvtLH
        | Form::FcvtLuH
        | Form::FcvtWQ
        | Form::FcvtWuQ
        | Form::FcvtLQ
        | Form::FcvtLuQ
        | Form::FcvtmodWD
        | Form::FcvtSW
        | Form::FcvtSWu
        | Form::FcvtSL
        | Form::FcvtSLu
        | Form::FcvtDW
        | Form::FcvtDWu
        | Form::FcvtDL
        | Form::FcvtDLu
        | Form::FcvtHW
        | Form::FcvtHWu
        | Form::FcvtHL
        | Form::FcvtHLu
        | Form::FcvtQW
        | Form::FcvtQWu
        | Form::FcvtQL
        | Form::FcvtQLu
        | Form::FmvXW
        | Form::FmvXD
        | Form::FmvXH
        | Form::FmvhXD
        | Form::FmvhXQ
        | Form::FclassS
        | Form::FclassD
        | Form::FclassH
        | Form::FclassQ
        | Form::FmvWX
        | Form::FmvDX
        | Form::FmvHX
        | Form::FliS
        | Form::FliD
        | Form::FliH
        | Form::FliQ => (0b010, 0b001),

        // 4-operand (FMA and byte-select crypto)
        Form::FmaddS
        | Form::FmaddD
        | Form::FmaddH
        | Form::FmaddQ
        | Form::FmsubS
        | Form::FmsubD
        | Form::FmsubH
        | Form::FmsubQ
        | Form::FnmsubS
        | Form::FnmsubD
        | Form::FnmsubH
        | Form::FnmsubQ
        | Form::FnmaddS
        | Form::FnmaddD
        | Form::FnmaddH
        | Form::FnmaddQ
        | Form::Aes32esi
        | Form::Aes32esmi
        | Form::Aes32dsi
        | Form::Aes32dsmi
        | Form::Sm4ed
        | Form::Sm4ks => (0b1110, 0b0001),

        // 3-operand rd <- op1, op2
        _ => (0b110, 0b001),
    }
}

/// Compute the architectural side effects of a decoded or assembled RISC-V instruction.
pub fn effects(i: &Instruction<'_>) -> Result<Effect> {
    crate::check_profile(i.profile)?;
    let form = Form::from_code(i.code).ok_or(Error::Invalid)?;
    Ok(compute_effect(form, &i.operands, i.modifiers, i.flow))
}

pub(crate) fn compute_effect(
    form: Form,
    operands: &[Operand<'_>; 5],
    modifiers: u64,
    flow: Flow,
) -> Effect {
    let mut e = Effect {
        flow,
        ordering: ((modifiers & MOD_AQ != 0) as u8) | (((modifiers & MOD_RL != 0) as u8) << 1),
        ..Effect::default()
    };

    let (rmask, wmask) = operand_rw_masks(form);
    for (idx, op) in operands.iter().enumerate() {
        let bit = 1u8 << idx;
        if rmask & bit != 0 {
            e.read_op(*op);
        }
        if wmask & bit != 0 {
            e.write_op(*op);
        }
    }

    match form {
        // Implicit link register writes for compressed jumps.
        Form::CJal | Form::CJalr => {
            e.gpr_write |= 1u32 << REG_RA;
        }
        Form::CAddi4spn => {
            e.gpr_read |= 1u32 << REG_SP;
        }
        // Memory loads
        Form::Lb
        | Form::Lh
        | Form::Lw
        | Form::Ld
        | Form::Lbu
        | Form::Lhu
        | Form::Lwu
        | Form::CLw
        | Form::CLd
        | Form::CLwsp
        | Form::CLdsp
        | Form::CLbu
        | Form::CLhu
        | Form::CLh
        | Form::Flh
        | Form::Flw
        | Form::Fld
        | Form::Flq
        | Form::CFld
        | Form::CFlw
        | Form::CFldsp
        | Form::CFlwsp => {
            e.mem_read = true;
        }
        // Memory stores
        Form::Sb
        | Form::Sh
        | Form::Sw
        | Form::Sd
        | Form::CSw
        | Form::CSd
        | Form::CSwsp
        | Form::CSdsp
        | Form::CSb
        | Form::CSh
        | Form::Fsh
        | Form::Fsw
        | Form::Fsd
        | Form::Fsq
        | Form::CFsd
        | Form::CFsw
        | Form::CFsdsp
        | Form::CFswsp => {
            e.mem_write = true;
        }
        // Atomics
        Form::LrW | Form::LrD => {
            e.mem_read = true;
            e.atomic = true;
        }
        Form::ScW | Form::ScD => {
            e.mem_write = true;
            e.atomic = true;
        }
        Form::AmoswapW
        | Form::AmoaddW
        | Form::AmoxorW
        | Form::AmoandW
        | Form::AmoorW
        | Form::AmominW
        | Form::AmomaxW
        | Form::AmominuW
        | Form::AmomaxuW
        | Form::AmoswapD
        | Form::AmoaddD
        | Form::AmoxorD
        | Form::AmoandD
        | Form::AmoorD
        | Form::AmominD
        | Form::AmomaxD
        | Form::AmominuD
        | Form::AmomaxuD => {
            e.mem_read = true;
            e.mem_write = true;
            e.atomic = true;
        }
        // Fences and TLB/cache ordering
        Form::Fence
        | Form::FenceTso
        | Form::FenceI
        | Form::SfenceVma
        | Form::SinvalVma
        | Form::SfenceWInval
        | Form::SfenceInvalIr => {
            e.fence = true;
        }
        // CSR instructions
        Form::Csrrw | Form::Csrrwi => {
            if let Operand::Index(csr) = operands[1] {
                e.csr = Some(csr as u16);
            }
            e.csr_write = true;
            let rd_nonzero = !matches!(operands[0], Operand::Reg(0));
            e.csr_read = rd_nonzero;
        }
        Form::Csrrs | Form::Csrrc => {
            if let Operand::Index(csr) = operands[1] {
                e.csr = Some(csr as u16);
            }
            e.csr_read = true;
            e.csr_write = !matches!(operands[2], Operand::Reg(0));
        }
        Form::Csrrsi | Form::Csrrci => {
            if let Operand::Index(csr) = operands[1] {
                e.csr = Some(csr as u16);
            }
            e.csr_read = true;
            e.csr_write = !matches!(operands[2], Operand::Imm(0));
        }
        // Floating-point operations that read `frm` and may set `fflags`.
        Form::FmaddS
        | Form::FmaddD
        | Form::FmaddH
        | Form::FmaddQ
        | Form::FmsubS
        | Form::FmsubD
        | Form::FmsubH
        | Form::FmsubQ
        | Form::FnmsubS
        | Form::FnmsubD
        | Form::FnmsubH
        | Form::FnmsubQ
        | Form::FnmaddS
        | Form::FnmaddD
        | Form::FnmaddH
        | Form::FnmaddQ
        | Form::FaddS
        | Form::FaddD
        | Form::FaddH
        | Form::FaddQ
        | Form::FsubS
        | Form::FsubD
        | Form::FsubH
        | Form::FsubQ
        | Form::FmulS
        | Form::FmulD
        | Form::FmulH
        | Form::FmulQ
        | Form::FdivS
        | Form::FdivD
        | Form::FdivH
        | Form::FdivQ
        | Form::FsqrtS
        | Form::FsqrtD
        | Form::FsqrtH
        | Form::FsqrtQ
        | Form::FcvtSD
        | Form::FcvtSH
        | Form::FcvtSQ
        | Form::FcvtDS
        | Form::FcvtDH
        | Form::FcvtDQ
        | Form::FcvtHS
        | Form::FcvtHD
        | Form::FcvtHQ
        | Form::FcvtQS
        | Form::FcvtQD
        | Form::FcvtQH
        | Form::FroundS
        | Form::FroundD
        | Form::FroundH
        | Form::FroundQ
        | Form::FroundnxS
        | Form::FroundnxD
        | Form::FroundnxH
        | Form::FroundnxQ
        | Form::FcvtWS
        | Form::FcvtWuS
        | Form::FcvtLS
        | Form::FcvtLuS
        | Form::FcvtWD
        | Form::FcvtWuD
        | Form::FcvtLD
        | Form::FcvtLuD
        | Form::FcvtWH
        | Form::FcvtWuH
        | Form::FcvtLH
        | Form::FcvtLuH
        | Form::FcvtWQ
        | Form::FcvtWuQ
        | Form::FcvtLQ
        | Form::FcvtLuQ
        | Form::FcvtSW
        | Form::FcvtSWu
        | Form::FcvtSL
        | Form::FcvtSLu
        | Form::FcvtDW
        | Form::FcvtDWu
        | Form::FcvtDL
        | Form::FcvtDLu
        | Form::FcvtHW
        | Form::FcvtHWu
        | Form::FcvtHL
        | Form::FcvtHLu
        | Form::FcvtQW
        | Form::FcvtQWu
        | Form::FcvtQL
        | Form::FcvtQLu => {
            e.reads_fcsr = true;
            e.writes_fcsr = true;
        }
        // Floating-point ops that may raise exceptions without reading `frm`.
        Form::FminS
        | Form::FmaxS
        | Form::FminmS
        | Form::FmaxmS
        | Form::FminD
        | Form::FmaxD
        | Form::FminmD
        | Form::FmaxmD
        | Form::FminH
        | Form::FmaxH
        | Form::FminmH
        | Form::FmaxmH
        | Form::FminQ
        | Form::FmaxQ
        | Form::FminmQ
        | Form::FmaxmQ
        | Form::FeqS
        | Form::FltS
        | Form::FleS
        | Form::FleqS
        | Form::FltqS
        | Form::FeqD
        | Form::FltD
        | Form::FleD
        | Form::FleqD
        | Form::FltqD
        | Form::FeqH
        | Form::FltH
        | Form::FleH
        | Form::FleqH
        | Form::FltqH
        | Form::FeqQ
        | Form::FltQ
        | Form::FleQ
        | Form::FleqQ
        | Form::FltqQ
        | Form::FcvtmodWD => {
            e.writes_fcsr = true;
        }
        _ => {}
    }

    e
}
