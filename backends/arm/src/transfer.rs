//! AArch32 register lists, return state, table branches, unprivileged accesses
//! and doubleword transfers. Describes the architectural register names even
//! when the runtime processor mode and bank aliases are unknown.
use super::*;

#[cfg(feature = "asm")]
mod assembly;
#[cfg(feature = "asm")]
pub use assembly::*;

/// Register-list address order. Registers always increase with memory address.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Address {
    /// Decrement after each transfer (`DA`).
    DecrementAfter,
    /// Increment after each transfer (`IA`).
    IncrementAfter,
    /// Decrement before each transfer (`DB`).
    DecrementBefore,
    /// Increment before each transfer (`IB`).
    IncrementBefore,
}
use Address::*;

impl Address {
    fn from_bits(w: u32) -> Self {
        [
            DecrementAfter,
            IncrementAfter,
            DecrementBefore,
            IncrementBefore,
        ][(w >> 23 & 3) as usize]
    }
}

/// Effects of LDM, STM, PUSH, POP, RFE and SRS. Bit n represents register n.
/// User-bank masks are logical names. A privileged mode can share some
/// registers with User mode. The execution mode is not inferred here.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Info {
    /// Multiple-transfer addressing mode.
    pub addressing: Address,
    /// Base register number.
    pub base: u8,
    /// Only SRS has a base from a named bank. Its SP is omitted from the
    /// current-mode masks below. The base is read and optionally updated.
    pub banked_sp: Option<u8>,
    /// Whether memory is loaded into registers.
    pub load: bool,
    /// Bitmask of general-purpose registers read.
    pub gpr_read: u16,
    /// Bitmask of general-purpose registers written.
    pub gpr_written: u16,
    /// Bitmask of User-bank registers read.
    pub user_read: u16,
    /// Bitmask of User-bank registers written.
    pub user_written: u16,
    /// Bit of the base register when STM stores an UNKNOWN word for it.
    pub unknown_store: u16,
    /// Whether `SPSR` is read.
    pub reads_spsr: bool,
    /// Whether `CPSR` is restored from `SPSR` or memory.
    pub restores_cpsr: bool,
    /// Number of bytes transferred.
    pub bytes: u8,
    /// Byte offset of the lowest-addressed word relative to the old base.
    pub first_offset: i8,
    /// Signed byte delta of a writeback, or zero without writeback.
    pub writeback: i8,
}

fn block_kind(i: &Instruction<'_>) -> Option<(Address, bool)> {
    let c = i.code;
    let load = c & (1 << 20) != 0;
    match i.profile.mode {
        32 if c & 0x0e00_0000 == 0x0800_0000 => Some((Address::from_bits(c), load)),
        16 if matches!(c & 0xffc0_0000, 0xe880_0000 | 0xe900_0000) => {
            Some((Address::from_bits(c), load))
        }
        16 if matches!(c & 0xffc0_0000, 0xe800_0000 | 0xe980_0000) => Some((
            if c & 1 << 24 != 0 {
                IncrementAfter
            } else {
                DecrementBefore
            },
            load,
        )),
        16 => match c {
            0xb400 => Some((DecrementBefore, false)),
            0xc000 => Some((IncrementAfter, false)),
            0xbc00 | 0xc800 => Some((IncrementAfter, true)),
            _ => None,
        },
        _ => None,
    }
}

/// Inspect one decoded multiple-register transfer. Register masks include
/// implicit stack updates and PC writes. For exception state transfers consult
/// reads_spsr and restores_cpsr in addition to the register masks.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    if i.profile.target != Target::Arm {
        return None;
    }
    let (addressing, load) = block_kind(i)?;
    let (base, list, banked_sp) = match i.operands() {
        [Imm(mask)] => (13, u16::try_from(*mask).ok()?, None),
        [Reg(13), Imm(bank)] if i.modifiers & BANKED_SP != 0 => {
            (13, 0, Some(u8::try_from(*bank).ok()?))
        }
        [Reg(b), Imm(mask)] if *b < 15 => (*b as u8, u16::try_from(*mask).ok()?, None),
        [Reg(b)] if *b < 15 && i.modifiers & EXCEPTION_RETURN != 0 => (*b as u8, 0, None),
        _ => return None,
    };
    let wb = i.modifiers & WRITEBACK != 0;
    let user = i.modifiers & USER_BANK != 0;
    let restore = i.modifiers & EXCEPTION_RETURN != 0;
    let base_mask = if banked_sp.is_some() { 0 } else { 1u16 << base };
    let size = if list == 0 {
        8
    } else {
        4 * list.count_ones() as i8
    };
    let current = if user { list & 0x8000 } else { list };
    let other = list ^ current;
    let unknown_store = if !load && wb && list.trailing_zeros() < u32::from(base) {
        list & base_mask
    } else {
        0
    };
    Some(Info {
        addressing,
        base,
        banked_sp,
        load,
        gpr_read: base_mask
            | if banked_sp.is_some() {
                1 << 14
            } else if load {
                0
            } else {
                current
            },
        gpr_written: if wb { base_mask } else { 0 }
            | if restore { 1 << 15 } else { 0 }
            | if load { current } else { 0 },
        user_read: if load { 0 } else { other },
        user_written: if load { other } else { 0 },
        unknown_store,
        reads_spsr: banked_sp.is_some() || restore && list != 0,
        restores_cpsr: restore,
        bytes: size as u8,
        first_offset: match addressing {
            DecrementAfter => 4 - size,
            IncrementAfter => 0,
            DecrementBefore => -size,
            IncrementBefore => 4,
        },
        writeback: if !wb {
            0
        } else if matches!(addressing, IncrementAfter | IncrementBefore) {
            size
        } else {
            -size
        },
    })
}

/// Resolve TBB/TBH given a table entry already read by the caller. The branch
/// uses the unaligned Thumb PC and a scaled unsigned offset in either form.
pub fn table_target(i: &Instruction<'_>, entry: u16) -> Result<u32> {
    if !table(i) {
        return Err(Error::Unsupported);
    }
    if i.code == 0xe8d0_f000 && entry > 255 {
        return Err(Error::Range);
    }
    Ok((i.ip as u32)
        .wrapping_add(4)
        .wrapping_add(u32::from(entry) * 2))
}
fn table(i: &Instruction<'_>) -> bool {
    i.profile.target == Target::Arm
        && i.profile.mode == 16
        && matches!(i.code, 0xe8d0_f000 | 0xe8d0_f010)
}

/// A table branch has a dynamic PC-relative target even when its table is
/// based on a GPR. Moving a store of PC would also change the stored value.
pub(crate) fn check_position(i: &Instruction<'_>) -> Result<()> {
    // Arithmetic with PC as a source and register-offset accesses through
    // PC depend on the original address. Literal transfers and ADR carry
    // a separate absolute target and can be re-encoded at a different IP.
    // A code edit can change the role of Rd without updating the cached
    // masks. ADD T2 reads Rdn. MOV T1 merely writes Rd.
    if matches!((i.profile.mode, i.code), (16, 0x4700) | (32, 0x012f_ff10))
        && i.operands[0] == Reg(15)
    {
        return Err(Error::Context);
    }
    if i.profile.mode == 16 && matches!(i.code, 0x4400 | 0x4600) {
        return if i.operands[1] == Reg(15) || i.code == 0x4400 && i.operands[0] == Reg(15) {
            Err(Error::Context)
        } else {
            Ok(())
        };
    }
    if matches!(i.profile.mode, 16 | 32)
        && i.operands().iter().enumerate().any(|(slot, op)| match *op {
            Reg(15) => i.effects.reads & (1 << slot) != 0,
            Mem(m) => m.base == 15 && m.target.is_none(),
            _ => false,
        })
    {
        return Err(Error::Context);
    }
    if coprocessor::fixed_pc(i)
        || table(i)
        || i.profile.mode == 32
            && (info(i).is_some_and(|b| !b.load && b.gpr_read & 0x8000 != 0)
                || (i.modifiers & UNPRIVILEGED != 0
                    || matches!(i.code, 0x0400_0000 | 0x0500_0000 | 0x0520_0000))
                    && i.operands[0] == Reg(15))
    {
        return Err(Error::Context);
    }
    Ok(())
}

pub(crate) fn return_state(w: u32) -> bool {
    w & 0xfe50_ffff == 0xf810_0a00
        || w & 0xfe5f_ffe0 == 0xf84d_0500
        || matches!(w & 0xffd0_ffff, 0xe810_c000 | 0xe990_c000)
        || matches!(w & 0xffdf_ffe0, 0xe80d_c000 | 0xe98d_c000)
}

pub(crate) fn decode_state(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let arm = i.profile.mode == 32;
    let addr = if arm {
        Address::from_bits(w)
    } else if w & (1 << 24) != 0 {
        IncrementAfter
    } else {
        DecrementBefore
    };
    let wb = w & 1 << 21 != 0;
    if wb {
        i.modifiers |= WRITEBACK
    }
    if w & 1 << 20 != 0 {
        let n = (w >> 16 & 15) as u16;
        if n == 15 {
            return Err(Error::Invalid);
        }
        let name = ["rfeda", "rfeia", "rfedb", "rfeib"][addr as usize];
        set(i, w & !0xf0000, name, &[Reg(n)], 1, u8::from(wb));
        i.modifiers |= EXCEPTION_RETURN;
        i.flow = Flow::Return;
        i.effects.written = NZCV;
    } else {
        let mode = w & 31;
        let name = ["srsda", "srsia", "srsdb", "srsib"][addr as usize];
        set(
            i,
            w & !31,
            name,
            &[Reg(13), Imm(mode.into())],
            1,
            u8::from(wb),
        );
        i.modifiers |= BANKED_SP;
        if !matches!(mode, 16..=19 | 22 | 23 | 27 | 31)
            || mode == 22 && i.profile.extensions_1 & R_PROFILE != 0
        {
            i.available = false;
        }
    }
    if i.profile.options & M_PROFILE != 0 {
        i.available = false
    }
    Ok(())
}
#[cfg(feature = "encode")]
pub(crate) fn encode_state(i: &Instruction<'_>) -> Result<u32> {
    let w = if i.code & 1 << 20 != 0 {
        i.code | r(i.operands[0])? << 16
    } else {
        let mode = imm(i.operands[1])?;
        if mode > 31 {
            return Err(Error::Range);
        }
        if !matches!(mode, 16..=19 | 22 | 23 | 27 | 31) {
            return Err(Error::Invalid);
        }
        if mode == 22 && i.profile.extensions_1 & R_PROFILE != 0 {
            return Err(Error::Profile);
        }
        i.code | mode
    };
    if i.profile.options & M_PROFILE != 0 {
        return Err(Error::Profile);
    }
    Ok(w)
}

pub(crate) fn unprivileged(name: &str) -> Result<&'static str> {
    Ok(match name {
        "ldr" | "ldr.w" => "ldrt",
        "ldrb" | "ldrb.w" => "ldrbt",
        "ldrh" | "ldrh.w" => "ldrht",
        "ldrsb" | "ldrsb.w" => "ldrsbt",
        "ldrsh" | "ldrsh.w" => "ldrsht",
        "str" | "str.w" => "strt",
        "strb" | "strb.w" => "strbt",
        "strh" | "strh.w" => "strht",
        _ => return Err(Error::Unsupported),
    })
}
