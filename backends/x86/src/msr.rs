//! Explicit long-mode MSR operands. No system-register access takes place.
use super::*;
use forms::{Form, Slot};

/// `CPUID.7.1:EDX[15]`. The OS also controls access to the selected MSR.
pub const USER_MSR: u64 = 1 << 52;
/// `CPUID.7.1:ECX[5]`. Independent of the implicit RDMSR and WRMSRNS bits.
pub const MSR_IMM: u64 = 1 << 53;

// Keep register F8 separate from the ENQCMD(S) memory recipe, and
// map-7 F6 separate from MULX. The group is the mandatory pp field.
pub(super) const REG: u16 = 0x4fa;
pub(super) const USER: u16 = 0x5f8;
pub(super) const SYSTEM: u16 = 0x5fa;
pub(super) const WRITE: u8 = 2;
pub(super) const READ: u8 = 3;

pub(super) fn contains(op: u16) -> bool {
    matches!(op, REG | USER | SYSTEM)
}

/// The explicit two-operand forms. See [`SystemOp::Rdmsr`] and
/// [`Fixed01::Wrmsrns`] for the older implicit forms.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MsrOp {
    /// URDMSR: user-mode read of the MSR whose address is in a register or a 32-bit
    /// immediate. Needs [`USER_MSR`].
    Urdmsr,
    /// UWRMSR: user-mode write of the MSR whose address is in a register or a 32-bit
    /// immediate. Needs [`USER_MSR`].
    Uwrmsr,
    /// RDMSR with a 32-bit immediate MSR address and an explicit destination. Needs
    /// [`MSR_IMM`].
    Rdmsr,
    /// WRMSRNS with a 32-bit immediate MSR address and an explicit source. Needs [`MSR_IMM`].
    Wrmsrns,
}

impl MsrOp {
    /// Canonical mnemonic.
    pub const fn mnemonic(self) -> &'static str {
        match self {
            Self::Urdmsr => "urdmsr",
            Self::Uwrmsr => "uwrmsr",
            Self::Rdmsr => "rdmsr",
            Self::Wrmsrns => "wrmsrns",
        }
    }

    /// Whether the operation requires ring zero: true for RDMSR and WRMSRNS.
    pub const fn requires_ring0(self) -> bool {
        matches!(self, Self::Rdmsr | Self::Wrmsrns)
    }

    /// Required bit in `Profile::extensions_1`: [`MSR_IMM`] for the ring-zero forms and
    /// [`USER_MSR`] otherwise.
    pub const fn extensions_1(self) -> u64 {
        if self.requires_ring0() {
            MSR_IMM
        } else {
            USER_MSR
        }
    }

    /// Select legacy or VEX for low registers and APX for r16 through r31.
    /// Operands are in Intel order. An immediate is a 32-bit MSR address.
    #[cfg(feature = "encode")]
    pub fn build(self, p: Profile, args: &[Operand<'_>]) -> Result<Instruction<'static>> {
        self.make(p, args, apx::egpr(args))
    }

    /// Force the APX encoding even with low registers.
    #[cfg(feature = "encode")]
    pub fn build_evex(self, p: Profile, args: &[Operand<'_>]) -> Result<Instruction<'static>> {
        self.make(p, args, true)
    }

    #[cfg(feature = "encode")]
    fn make(self, p: Profile, args: &[Operand<'_>], evex: bool) -> Result<Instruction<'static>> {
        let [a, b] = args else {
            return Err(Error::Operand);
        };
        let (g, address) = match self {
            Self::Urdmsr | Self::Rdmsr => (READ, b),
            Self::Uwrmsr | Self::Wrmsrns => (WRITE, a),
        };
        let op = match address {
            Operand::Reg(_) if !self.requires_ring0() => REG,
            Operand::Imm(_) | Operand::Signed(_) => {
                if self.requires_ring0() {
                    SYSTEM
                } else {
                    USER
                }
            }
            _ => return Err(Error::Operand),
        };
        construct::make(p, op, g, 8, if evex { EVEX } else { 0 }, args)
    }
}

pub(super) fn kind(op: u16, g: u8) -> Option<MsrOp> {
    match (op, g) {
        (REG | USER, READ) => Some(MsrOp::Urdmsr),
        (REG | USER, WRITE) => Some(MsrOp::Uwrmsr),
        (SYSTEM, READ) => Some(MsrOp::Rdmsr),
        (SYSTEM, WRITE) => Some(MsrOp::Wrmsrns),
        _ => None,
    }
}

/// Identify only an explicit MSR operation, including APX encodings.
pub fn msr_op(i: &Instruction<'_>) -> Option<MsrOp> {
    if i.profile.target != Target::X86 {
        return None;
    }
    kind(forms::key(i.code), ((i.code >> 10) & 15) as u8)
}

pub(super) fn form(op: u16, g: u8, size: u8, subop: u8) -> Result<Form> {
    if size != 8 || subop != 0 {
        return Err(Error::Operand);
    }
    let name = kind(op, g).ok_or(Error::Operand)?.mnemonic();
    // Intel APX §§6.69–6.70 and XED both put the data register in
    // ModRM.r/m, including URDMSR. LLVM MC 21 swaps that one register pair.
    let address = if op == REG {
        Slot::Reg(8)
    } else {
        Slot::Unsigned(4)
    };
    let data = Slot::Rm(8);
    let slots = if g == READ {
        [data, address, Slot::Empty]
    } else {
        [address, data, Slot::Empty]
    };
    Ok(Form {
        op,
        g,
        size,
        name,
        slots,
        subop,
    })
}
