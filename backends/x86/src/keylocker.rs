//! Intel Key Locker, F3 0F 38. The ModRM class distinguishes LOADIWKEY
//! from AESENC128KL. ENCODEKEY has two *general* register operands.
use super::*;
use forms::{Form, Slot};

/// Intel Key Locker operation, on F3 0F 38. Each operation needs the
/// [`extensions`](KeyLockerOp::extensions) bits; see the Key Locker section of
/// the backend `README.md`. LOADIWKEY and the AES operations report failure in
/// ZF and clear the other status flags. ENCODEKEY* clears all status flags.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyLockerOp {
    /// LOADIWKEY (F3 0F 38 DC, register form): load the internal wrapping key from
    /// the two XMM operands and implicit XMM0, as EAX directs. Ring 0.
    Loadiwkey,
    /// ENCODEKEY128 (F3 0F 38 FA): wrap the 128-bit key in XMM0 into a 384-bit handle
    /// in XMM0–XMM2. The second general register gives the handle restrictions and
    /// the first receives the handle's type information. Zeroes XMM4–XMM6.
    Encodekey128,
    /// ENCODEKEY256 (F3 0F 38 FB): wrap the 256-bit key in XMM0 and XMM1 into a
    /// 512-bit handle in XMM0–XMM3, with the general registers as for ENCODEKEY128.
    /// Zeroes XMM4–XMM6.
    Encodekey256,
    /// AESENC128KL (F3 0F 38 DC, memory form): encrypt the XMM operand with AES-128,
    /// using the key from a 384-bit handle in memory.
    Aesenc128kl,
    /// AESDEC128KL (F3 0F 38 DD): decrypt the XMM operand with AES-128, using the key
    /// from a 384-bit handle in memory.
    Aesdec128kl,
    /// AESENC256KL (F3 0F 38 DE): encrypt the XMM operand with AES-256, using the key
    /// from a 512-bit handle in memory.
    Aesenc256kl,
    /// AESDEC256KL (F3 0F 38 DF): decrypt the XMM operand with AES-256, using the key
    /// from a 512-bit handle in memory.
    Aesdec256kl,
    /// AESENCWIDE128KL (F3 0F 38 D8 /0): AES-128 encryption of XMM0–XMM7 in place,
    /// with the key from a 384-bit handle in memory.
    Aesencwide128kl,
    /// AESDECWIDE128KL (F3 0F 38 D8 /1): AES-128 decryption of XMM0–XMM7 in place,
    /// with the key from a 384-bit handle in memory.
    Aesdecwide128kl,
    /// AESENCWIDE256KL (F3 0F 38 D8 /2): AES-256 encryption of XMM0–XMM7 in place,
    /// with the key from a 512-bit handle in memory.
    Aesencwide256kl,
    /// AESDECWIDE256KL (F3 0F 38 D8 /3): AES-256 decryption of XMM0–XMM7 in place,
    /// with the key from a 512-bit handle in memory.
    Aesdecwide256kl,
}
use KeyLockerOp::*;

impl KeyLockerOp {
    /// Every operation, in declaration order.
    pub const ALL: [Self; 11] = [
        Loadiwkey,
        Encodekey128,
        Encodekey256,
        Aesenc128kl,
        Aesdec128kl,
        Aesenc256kl,
        Aesdec256kl,
        Aesencwide128kl,
        Aesdecwide128kl,
        Aesencwide256kl,
        Aesdecwide256kl,
    ];
    /// Lowercase assembly mnemonic, such as `"aesenc128kl"`.
    pub fn mnemonic(self) -> &'static str {
        match self {
            Loadiwkey => "loadiwkey",
            Encodekey128 => "encodekey128",
            Encodekey256 => "encodekey256",
            Aesenc128kl => "aesenc128kl",
            Aesdec128kl => "aesdec128kl",
            Aesenc256kl => "aesenc256kl",
            Aesdec256kl => "aesdec256kl",
            Aesencwide128kl => "aesencwide128kl",
            Aesdecwide128kl => "aesdecwide128kl",
            Aesencwide256kl => "aesencwide256kl",
            Aesdecwide256kl => "aesdecwide256kl",
        }
    }
    fn size(self) -> u8 {
        if matches!(self, Encodekey128 | Encodekey256) {
            4
        } else {
            16
        }
    }
    fn handle(self) -> Option<u8> {
        match self {
            Loadiwkey | Encodekey128 | Encodekey256 => None,
            Aesenc128kl | Aesdec128kl | Aesencwide128kl | Aesdecwide128kl => Some(48),
            _ => Some(64),
        }
    }
    /// Required supplementary CPUID features. Execution state (e.g. CR4.KL)
    /// is deliberately separate from support for the instruction.
    pub fn extensions(self) -> u64 {
        match self {
            Loadiwkey => KL,
            Aesencwide128kl | Aesdecwide128kl | Aesencwide256kl | Aesdecwide256kl => {
                KL | AESKLE | WIDE_KL
            }
            _ => KL | AESKLE,
        }
    }
    /// Builds the operation from its explicit operands in Intel order: two XMM
    /// registers for LOADIWKEY, two 32-bit general registers for ENCODEKEY*, an
    /// XMM register and the handle memory for AESENC*KL and AESDEC*KL, and the
    /// handle memory alone for the wide forms. Returns an error for operands the form
    /// cannot take, and [`Error::Profile`] when the profile lacks the required
    /// [`extensions`](KeyLockerOp::extensions).
    #[cfg(feature = "encode")]
    pub fn build(self, p: Profile, ops: &[Operand<'_>]) -> Result<Instruction<'static>> {
        let (op, sub) = match self {
            Loadiwkey => (0x6dc, 1),
            Encodekey128 => (0x6fa, 0),
            Encodekey256 => (0x6fb, 0),
            Aesenc128kl => (0x6dc, 0),
            Aesdec128kl => (0x6dd, 0),
            Aesenc256kl => (0x6de, 0),
            Aesdec256kl => (0x6df, 0),
            Aesencwide128kl => (0x6d8, 0),
            Aesdecwide128kl => (0x6d8, 1),
            Aesencwide256kl => (0x6d8, 2),
            Aesdecwide256kl => (0x6d8, 3),
        };
        construct::make_with_subop(p, op, 2, self.size(), 0, ops, sub)
    }
}

pub(super) const fn opcode(op: u16) -> bool {
    matches!(op, 0x6d8 | 0x6dc..=0x6df | 0x6fa | 0x6fb)
}
pub(super) fn operation(op: u16, g: u8, sub: u8) -> Option<KeyLockerOp> {
    if g != 2 {
        return None;
    }
    Some(match (op, sub) {
        (0x6d8, 0..=3) => [
            Aesencwide128kl,
            Aesdecwide128kl,
            Aesencwide256kl,
            Aesdecwide256kl,
        ][usize::from(sub)],
        (0x6dc, 1) => Loadiwkey,
        (0x6dc..=0x6df, 0) => {
            [Aesenc128kl, Aesdec128kl, Aesenc256kl, Aesdec256kl][usize::from(op & 3)]
        }
        (0x6fa, 0) => Encodekey128,
        (0x6fb, 0) => Encodekey256,
        _ => return None,
    })
}
/// The Key Locker operation of a decoded or built x86 instruction, or `None`
/// for any other x86 instruction.
pub fn key_locker_op(i: &Instruction<'_>) -> Option<KeyLockerOp> {
    operation(
        forms::key(i.code),
        ((i.code >> 10) & 15) as u8,
        ((i.code >> 27) & 7) as u8,
    )
}
pub(super) fn form(op: u16, g: u8, size: u8, subop: u8) -> Result<Form> {
    use Slot::*;
    let kind = operation(op, g, subop).ok_or(Error::Invalid)?;
    if size != kind.size() {
        return Err(Error::Operand);
    }
    let slots = if op == 0x6d8 {
        [Rm(size), Empty, Empty]
    } else {
        [Reg(size), Rm(size), Empty]
    };
    Ok(Form {
        op,
        g,
        size,
        subop,
        name: kind.mnemonic(),
        slots,
    })
}
pub(super) fn memory_size(f: Form) -> Option<u8> {
    operation(f.op, f.g, f.subop)?.handle()
}
pub(super) fn effects(kind: KeyLockerOp) -> Effects {
    let (reads, writes, written) = match kind {
        Loadiwkey => (3, 0, ZF),
        Encodekey128 | Encodekey256 => (2, 1, 0),
        Aesencwide128kl | Aesdecwide128kl | Aesencwide256kl | Aesdecwide256kl => (1, 0, ZF),
        _ => (3, 1, ZF),
    };
    Effects {
        reads,
        writes,
        written,
        cleared: STATUS & !written,
        ..Effects::default()
    }
}

/// Unlisted register operands of legacy 0F38 instructions. XMM bit n
/// designates XMMn. Writes include conditional updates and clobbers.
#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub struct Legacy38Implicit {
    /// EAX is read implicitly, as by LOADIWKEY.
    pub reads_eax: bool,
    /// Implicitly read XMM registers: bit n set means XMMn.
    pub xmm_reads: u8,
    /// Implicitly written XMM registers: bit n set means XMMn. Includes the
    /// registers ENCODEKEY* zeroes.
    pub xmm_writes: u8,
}
/// Returns `None` for instructions without a modeled implicit operand here.
/// Explicit operands remain in `Instruction::operands` and `Effects`.
pub fn legacy38_implicit(i: &Instruction<'_>) -> Option<Legacy38Implicit> {
    let (reads_eax, xmm_reads, xmm_writes) = match key_locker_op(i) {
        Some(Loadiwkey) => (true, 1, 0),
        Some(Encodekey128) => (false, 1, 0x77),
        Some(Encodekey256) => (false, 3, 0x7f),
        Some(Aesencwide128kl | Aesdecwide128kl | Aesencwide256kl | Aesdecwide256kl) => {
            (false, 255, 255)
        }
        None if matches!(forms::key(i.code), 0x610 | 0x614 | 0x615 | 0x6cb) => (false, 1, 0),
        _ => return None,
    };
    Some(Legacy38Implicit {
        reads_eax,
        xmm_reads,
        xmm_writes,
    })
}
