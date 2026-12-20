//! A32 and T32 PLD, PLDW and PLI hints. These compute an address but
//! transfer no architectural bytes. See [info] for address-register reads.
//! A register offset carries an optional pair of shift kind and amount
//! operands. ROR with amount zero represents RRX and reads APSR.C.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
/// Prefetch hint kind.
pub enum Hint {
    /// Preload data for read (`PLD`).
    Pld,
    /// Preload data for write (`PLDW`).
    Pldw,
    /// Preload instruction (`PLI`).
    Pli,
}
use Hint::*;
impl Hint {
    fn name(self) -> &'static str {
        match self {
            Pld => "pld",
            Pldw => "pldw",
            Pli => "pli",
        }
    }
    fn base(self, thumb: bool) -> u32 {
        match (thumb, self) {
            (false, Pld) => 0xf550_f000,
            (false, Pldw) => 0xf510_f000,
            (false, Pli) => 0xf450_f000,
            (true, Pld) => 0xf810_f000,
            (true, Pldw) => 0xf830_f000,
            (true, Pli) => 0xf910_f000,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Addressing mode for a prefetch hint.
pub enum Address {
    /// Base register plus signed immediate displacement.
    Immediate {
        /// Base register number.
        base: u8,
        /// Signed byte offset from `base`.
        displacement: i16,
    },
    /// The absolute address is relative to aligned PC+4 in Thumb, or
    /// PC+8 in A32. Both additions wrap in the 32-bit address space.
    Literal {
        /// Resolved 32-bit PC-relative target address.
        target: u32,
    },
    /// T32 supports LSL by 0 to 3 with addition. A32 supports all
    /// immediate shift types. ROR by zero is RRX.
    Register {
        /// Base register number.
        base: u8,
        /// Index register number.
        index: u8,
        /// Whether the index register is subtracted from `base`.
        subtract: bool,
        /// Shift operation applied to `index`.
        shift: Shift32,
        /// Immediate shift count.
        amount: u8,
    },
}
use Address::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Decoded or requested prefetch hint and address.
pub struct Op {
    /// Prefetch operation kind.
    pub hint: Hint,
    /// Target addressing mode.
    pub address: Address,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Metadata extracted from a prefetch instruction.
pub struct Info {
    /// Normalized prefetch operation and addressing mode.
    pub op: Op,
    /// Bit n denotes Rn, including PC at bit 15.
    pub gpr_read: u16,
    /// Original zero magnitude had the subtract encoding. A freshly
    /// assembled zero uses addition.
    pub negative_zero: bool,
}

fn pc(p: Profile, ip: u64) -> u32 {
    (ip as u32).wrapping_add(if p.mode == 16 { 4 } else { 8 }) & !3
}
fn classify(p: Profile, w: u32) -> Option<(Hint, bool)> {
    if p.target != Target::Arm {
        return None;
    }
    let bits = w & 0xff70_f000;
    match p.mode {
        32 => {
            let indexed = bits & 0x0200_0000 != 0;
            if indexed && w & 16 != 0 {
                return None;
            }
            let hint = match bits & !0x0200_0000 {
                0xf550_f000 => Pld,
                0xf510_f000 => Pldw,
                0xf450_f000 => Pli,
                _ => return None,
            };
            Some((hint, indexed))
        }
        16 => {
            let hint = match bits {
                0xf810_f000 => Pld,
                0xf830_f000 => Pldw,
                0xf910_f000 => Pli,
                _ => return None,
            };
            // Rn = PC selects the literal *before* testing the offset
            // fields. A negative literal may resemble any other form.
            // With writeback or unprivileged addressing, Rt=PC is a
            // constrained load, not a hint (DDI0553B.v C2.3.7).
            if w >> 16 & 15 != 15
                && w & 0x0080_0000 == 0
                && (w & 0x900 == 0x900 || w & 0xf00 == 0xe00)
            {
                return None;
            }
            let indexed = w >> 16 & 15 != 15 && w & 0x0080_0fc0 == 0;
            Some((hint, indexed))
        }
        _ => None,
    }
}
pub(crate) fn matches(p: Profile, w: u32) -> bool {
    classify(p, w).is_some()
}
pub(crate) fn fixed_pc(i: &Instruction<'_>) -> bool {
    i.profile.mode == 32
        && matches!(classify(i.profile, i.code), Some((_, true)))
        && matches!(i.operands[0], Mem(Memory { base: 15, .. }))
}

fn legal_registers(p: Profile, hint: Hint, base: u8, index: u8) -> bool {
    index < 15
        && (index != 13 || p.options & M_PROFILE == 0)
        && (base < 15 || base == 15 && p.mode == 32 && hint != Pldw)
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let (hint, indexed) = classify(i.profile, w).ok_or(Error::Unsupported)?;
    let thumb = i.profile.mode == 16;
    let base = (w >> 16 & 15) as u8;
    let add = w & 0x0080_0000 != 0;
    let mut m = memory(base.into(), 0, 0);
    let mut code = hint.base(thumb);
    let mut shift = 0;
    if indexed {
        let index = (w & 15) as u8;
        if !legal_registers(i.profile, hint, base, index) {
            return Err(Error::Invalid);
        }
        m.index = index.into();
        i.modifiers |= INDEXED;
        if thumb {
            shift = (w >> 4 & 3) << 7
        } else {
            code |= 0x0200_0000;
            shift = w;
            if !add {
                i.modifiers |= SUBTRACT_INDEX;
            }
        }
    } else if base == 15 {
        // PLD literal requires the read form in A32 and T32. The
        // alternative PLDW spelling has a noncanonical fixed bit.
        if hint == Pldw {
            return Err(Error::Invalid);
        }
        let off = i64::from(w & 4095) * if add { 1 } else { -1 };
        m.target = Some(addr(pc(i.profile, i.ip), off));
        code |= 0xf0000;
    } else {
        m.displacement = if thumb && !add {
            if w & 0xf00 != 0xc00 {
                return Err(Error::Invalid);
            }
            -i64::from(w & 255)
        } else {
            i64::from(w & 4095) * if add { 1 } else { -1 }
        };
        if thumb {
            code |= 0x0080_0000;
        }
    }
    // Like A64 PRFM, the memory operand represents a hint address.
    set(i, code, hint.name(), &[Mem(m)], 0, 0);
    if indexed {
        data::shift(i, shift, false)
    }
    Ok(())
}

impl Op {
    /// Form key for a legal addressing class in this execution state.
    /// The offset sign, shift amount, and specific registers are editable.
    pub fn code(self, p: Profile) -> Option<u32> {
        if p.target != Target::Arm || !matches!(p.mode, 16 | 32) {
            return None;
        }
        let thumb = p.mode == 16;
        let key = self.hint.base(thumb);
        Some(match self.address {
            Literal { .. } if self.hint == Pldw => return None,
            Literal { .. } => key | 0xf0000,
            Register { .. } if !thumb => key | 0x0200_0000,
            Immediate { .. } if thumb => key | 0x0080_0000,
            _ => key,
        })
    }

    /// Recover the logical operation independently of the sign of zero.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        Some(info(i)?.op)
    }

    fn displacement(self, p: Profile, ip: u64) -> Option<i64> {
        match self.address {
            Literal { target } => Some(i64::from(target.wrapping_sub(pc(p, ip)) as i32)),
            Immediate { displacement, .. } => Some(displacement.into()),
            Register { .. } => None,
        }
    }
    fn word(self, p: Profile, ip: u64, negative_zero: bool) -> Result<u32> {
        let code = self.code(p).ok_or(Error::Operand)?;
        let thumb = p.mode == 16;
        if let Register {
            base,
            index,
            subtract,
            shift,
            amount,
        } = self.address
        {
            if !legal_registers(p, self.hint, base, index) {
                return Err(Error::Operand);
            }
            let mut w = code | u32::from(base) << 16 | u32::from(index);
            if thumb {
                if subtract || shift != Shift32::Lsl {
                    return Err(Error::Operand);
                }
                if amount > 3 {
                    return Err(Error::Range);
                }
                w |= u32::from(amount) << 4;
            } else {
                if !match shift {
                    Shift32::Lsl | Shift32::Ror => amount <= 31,
                    Shift32::Lsr | Shift32::Asr => (1..=32).contains(&amount),
                } {
                    return Err(Error::Range);
                }
                w |= u32::from(!subtract) << 23 | (shift as u32) << 5 | u32::from(amount & 31) << 7;
            }
            return Ok(w);
        }
        let displacement = self.displacement(p, ip).ok_or(Error::Operand)?;
        let negative = displacement < 0 || displacement == 0 && negative_zero;
        let size = displacement.unsigned_abs();
        if size > 4095 {
            return Err(Error::Range);
        }
        if let Immediate { base, .. } = self.address {
            if base >= 15 {
                return Err(Error::Operand);
            }
            if thumb && negative {
                if size > 255 {
                    return Err(Error::Range);
                }
                return Ok((code & !0x0080_0000) | u32::from(base) << 16 | 0xc00 | size as u32);
            }
            return Ok(code | u32::from(base) << 16 | u32::from(!negative) << 23 | size as u32);
        }
        Ok(code | u32::from(!negative) << 23 | size as u32)
    }

    /// Build an unconditional A32 or unpredicated T32 prefetch.
    #[cfg(feature = "asm")]
    pub fn assemble(self, p: Profile, ip: u64) -> Result<Instruction<'static>> {
        self.build(p, ip, State::default())
    }
    /// Build a wide T32 prefetch with its incoming IT state.
    #[cfg(feature = "asm")]
    pub fn assemble_thumb(self, p: Profile, ip: u64, state: State) -> Result<Instruction<'static>> {
        if p.mode != 16 {
            return Err(Error::Profile);
        }
        self.build(p, ip, state)
    }
    #[cfg(feature = "asm")]
    fn build(self, p: Profile, ip: u64, state: State) -> Result<Instruction<'static>> {
        validate(p, ip)?;
        if !matches!(p.mode, 16 | 32) {
            return Err(Error::Profile);
        }
        let w = self.word(p, ip, false)?;
        let mut i = Instruction::new(p, ip, &[], 0, "");
        if p.mode == 16 {
            thumb(&mut i, w, state)?;
        } else {
            arm(&mut i, w)?;
        }
        if Self::of(&i) != Some(self) {
            return Err(Error::Operand);
        }
        i.advance = 4;
        Ok(i)
    }
}

fn original_negative_zero(i: &Instruction<'_>, op: Op) -> bool {
    let &[a, b, c, d] = i.bytes else { return false };
    let word = if i.profile.options & BIG_ENDIAN != 0 {
        u32::from_be_bytes([a, b, c, d])
    } else if i.profile.mode == 16 {
        u32::from_be_bytes([b, a, d, c])
    } else {
        u32::from_le_bytes([a, b, c, d])
    };
    let low = if i.profile.mode == 16 && matches!(op.address, Immediate { .. }) {
        0xc00
    } else {
        0
    };
    word & 0x0080_0fff == low && classify(i.profile, word) == Some((op.hint, false))
}

fn unpack(i: &Instruction<'_>) -> Result<Info> {
    let (hint, indexed) = classify(i.profile, i.code).ok_or(Error::Operand)?;
    let [Mem(m), kind, num, Operand::None, Operand::None] = i.operands else {
        return Err(Error::Operand);
    };
    if m.base >= 16
        || m.width != 0
        || m.scale != 0
        || i.modifiers & (WRITEBACK | POST_INDEX | IN_VPT) != 0
    {
        return Err(Error::Operand);
    }
    let base = m.base as u8;
    let mut gpr_read = 1 << base;
    let address = if indexed {
        if i.modifiers & INDEXED == 0 || m.target.is_some() || m.displacement != 0 || m.index >= 15
        {
            return Err(Error::Operand);
        }
        let index = m.index as u8;
        let (shift, amount) = match (kind, num) {
            (Operand::None, Operand::None) => (Shift32::Lsl, 0),
            (Imm(k @ 0..=3), Imm(n @ 0..=32)) if k != 0 || n != 0 => (
                [Shift32::Lsl, Shift32::Lsr, Shift32::Asr, Shift32::Ror][k as usize],
                n as u8,
            ),
            _ => return Err(Error::Operand),
        };
        gpr_read |= 1 << index;
        Register {
            base,
            index,
            subtract: i.modifiers & SUBTRACT_INDEX != 0,
            shift,
            amount,
        }
    } else {
        if m.index != 0
            || kind != Operand::None
            || num != Operand::None
            || i.modifiers & (INDEXED | SUBTRACT_INDEX) != 0
        {
            return Err(Error::Operand);
        }
        match (base, m.target) {
            (15, Some(target)) if m.displacement == 0 => Literal {
                target: u32::try_from(target).map_err(|_| Error::Range)?,
            },
            (0..=14, None) => Immediate {
                base,
                displacement: i16::try_from(m.displacement).map_err(|_| Error::Range)?,
            },
            _ => return Err(Error::Operand),
        }
    };
    let op = Op { hint, address };
    if op.code(i.profile) != Some(i.code) {
        return Err(Error::Operand);
    }
    let negative_zero =
        op.displacement(i.profile, i.ip) == Some(0) && original_negative_zero(i, op);
    Ok(Info {
        op,
        gpr_read,
        negative_zero,
    })
}

/// Return hint address and register metadata. A PC-based register offset
/// is position-dependent and cannot be moved without runtime information.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    let meta = unpack(i).ok()?;
    meta.op.word(i.profile, i.ip, meta.negative_zero).ok()?;
    Some(meta)
}
#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>, ip: u64) -> Result<u32> {
    let meta = unpack(i)?;
    meta.op.word(i.profile, ip, meta.negative_zero)
}

#[cfg(feature = "format")]
pub(crate) fn render(
    i: &Instruction<'_>,
    o: &mut varcha_core::printing::Printer<'_, '_>,
    conditions: [&str; 16],
) -> core::fmt::Result {
    use crate::print::reg;
    use core::fmt::{self, Write};
    use varcha_core::printing::{ReferenceKind, Role};
    let meta = info(i).ok_or(fmt::Error)?;
    let Mem(m) = i.operands[0] else {
        return Err(fmt::Error);
    };
    o.group(Role::Mnemonic, |o| {
        o.write_str(meta.op.hint.name())?;
        if let Some(cc) = condition(i) {
            o.write_str(conditions[cc as usize])?
        }
        Ok(())
    })?;
    o.separator(true)?;
    o.operand(0);
    if let Some(target) = m.target
        && let Some(s) = o.resolve(ReferenceKind::Memory, target, None)
    {
        return o.symbol(s);
    }
    o.write_char('[')?;
    reg(o, m.base, false)?;
    if let Register {
        index,
        subtract,
        shift,
        amount,
        ..
    } = meta.op.address
    {
        o.write_str(", ")?;
        if subtract {
            o.tag(Role::Operator, "-")?;
        }
        reg(o, index.into(), false)?;
        if shift != Shift32::Lsl || amount != 0 {
            o.write_str(", ")?;
            o.operand(1);
            if shift == Shift32::Ror && amount == 0 {
                o.tag(Role::Decorator, "rrx")?
            } else {
                o.tag(
                    Role::Decorator,
                    ["lsl", "lsr", "asr", "ror"][shift as usize],
                )?;
                o.write_str(" #")?;
                o.operand(2);
                o.unsigned(amount.into())?;
            }
        }
    } else {
        let d = meta.op.displacement(i.profile, i.ip).ok_or(fmt::Error)?;
        if d != 0 || meta.negative_zero {
            o.write_str(", #")?;
            if meta.negative_zero {
                o.tag(Role::Operator, "-")?;
            }
            o.signed(Role::Displacement, d, false)?;
        }
    }
    o.write_char(']')
}
