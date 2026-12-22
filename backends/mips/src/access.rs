//! GPR and memory footprints for decoded or constructed standard and microMIPS instructions.
use super::*;

/// A static potential footprint. Conditional stores can fail. The width is the
/// full object for a merge and zero for cache and prefetch operations. Masks
/// include implicit SP/RA accesses but omit the hardwired zero register.
/// `register_mask` names the data GPRs of lists, implicit pairs and paired
/// reservations (including $0). Other forms leave it zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Access {
    /// Bitmask of GPRs read (bit `n` for `$n`; `$0` is cleared).
    pub gpr_read: u32,
    /// Bitmask of GPRs written (bit `n` for `$n`; `$0` is cleared).
    pub gpr_written: u32,
    /// Data GPR mask for multi-register, paired, and paired-reservation forms.
    pub register_mask: u32,
    /// Total memory access width in bits, or `0` for cache and prefetch hints.
    pub memory_bits: u16,
    /// Per-element memory access width in bits (`memory_bits / count`).
    pub element_bits: u16,
    /// Number of memory transfers performed by the instruction.
    pub count: u8,
    /// Whether the instruction reads from memory.
    pub memory_read: bool,
    /// Whether the instruction writes to memory.
    pub memory_written: bool,
    /// Whether memory width is an upper bound for a partial merge transfer.
    pub partial: bool,
    /// Whether the encoding produces an architecturally unpredictable result.
    pub unpredictable: bool,
}

/// Shared explicit operand, paired-reservation and implicit link accesses.
/// Only target-specific code knows whether the link has an explicit rd.
pub(crate) fn explicit(i: &Instruction<'_>, explicit_link: bool) -> Access {
    let mut a = Access {
        partial: i.modifiers & PARTIAL != 0,
        unpredictable: i.modifiers & (UNPREDICTABLE | PAIR_UNPREDICTABLE) != 0,
        ..Access::default()
    };
    let bit = |r: u16| 1u32.checked_shl(r.into()).unwrap_or_default();
    for (n, &op) in i.operands().iter().enumerate() {
        let read = i.effects.reads & (1 << n) != 0;
        let written = i.effects.writes & (1 << n) != 0;
        match op {
            Reg(r) => {
                if read {
                    a.gpr_read |= bit(r);
                }
                if written {
                    a.gpr_written |= bit(r);
                }
            }
            Mem(m) => {
                a.gpr_read |= bit(m.base);
                if m.scale != 0 {
                    a.gpr_read |= bit(m.index);
                }
                a.memory_bits = m.width;
                if m.width != 0 {
                    a.memory_read = read;
                    a.memory_written = written;
                    a.count = 1;
                }
            }
            _ => {}
        }
    }
    if let [Reg(rt), Reg(rd), Mem(_)] = i.operands()
        && i.modifiers & RESERVATION != 0
    {
        a.register_mask = bit(*rt) | bit(*rd);
        a.count = 2;
    }
    if i.modifiers & LINK != 0 && !explicit_link {
        a.gpr_written |= 1 << 31;
    }
    a
}

/// Finalize aggregate widths and exclude constant GPR 0.
pub(crate) fn finish(mut a: Access) -> Access {
    a.element_bits = a
        .memory_bits
        .checked_div(a.count.into())
        .unwrap_or_default();
    a.gpr_read &= !1;
    a.gpr_written &= !1;
    a
}
