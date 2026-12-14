//! Intel Key Locker, F3 0F 38. The ModRM class distinguishes LOADIWKEY
//! from AESENC128KL. ENCODEKEY has two *general* register operands.
use super::*;
use forms::{Form, Slot};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyLockerOp {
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
}
use KeyLockerOp::*;

impl KeyLockerOp {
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
    pub fn name(self) -> &'static str {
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
        name: kind.name(),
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
    pub reads_eax: bool,
    pub xmm_reads: u8,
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
