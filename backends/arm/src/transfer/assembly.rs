use super::*;

/// A32 has only wide forms. In Thumb mode Auto chooses a narrow list
/// instruction whenever it preserves all requested registers and writeback.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Width {
    /// Pick the narrowest legal encoding.
    Auto,
    /// Force a 16-bit Thumb encoding.
    Narrow,
    /// Force a 32-bit Thumb-2 encoding.
    Wide,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
/// Multiple-register transfer operation kind.
pub enum ListOp {
    /// Ordinary load-multiple (`LDM`/`POP`).
    Load,
    /// Ordinary store-multiple (`STM`/`PUSH`).
    Store,
    /// User-bank load-multiple (`LDM ^`).
    LoadUser,
    /// User-bank store-multiple (`STM ^`).
    StoreUser,
    /// Exception-return load-multiple (`LDM ..., {..., pc}^`).
    ExceptionReturn,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
/// Addressing writeback mode.
pub enum Index {
    /// Immediate or register offset without writeback.
    Offset,
    /// Pre-indexed addressing with writeback.
    Pre,
    /// Post-indexed addressing with writeback.
    Post,
}

/// Immediate offsets are expressed in bytes. Use LSL by zero for an
/// unshifted register and ROR by zero for RRX.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Offset {
    /// Signed immediate byte displacement.
    Immediate(i32),
    /// Shifted index register offset.
    Register {
        /// Index register or writeback mode.
        index: u8,
        /// Whether the index register is subtracted.
        subtract: bool,
        /// Shift operation applied to `index`.
        shift: Shift32,
        /// Immediate shift count.
        amount: u8,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
/// Unprivileged single-register transfer opcode.
pub enum Unprivileged {
    /// `LDRT` unprivileged transfer.
    Ldrt,
    /// `LDRBT` unprivileged transfer.
    Ldrbt,
    /// `LDRHT` unprivileged transfer.
    Ldrht,
    /// `LDRSBT` unprivileged transfer.
    Ldrsbt,
    /// `LDRSHT` unprivileged transfer.
    Ldrsht,
    /// `STRT` unprivileged transfer.
    Strt,
    /// `STRBT` unprivileged transfer.
    Strbt,
    /// `STRHT` unprivileged transfer.
    Strht,
}

/// Typed inputs for AArch32 transfers. Register numbers are 0 through 15.
/// List bits follow architectural register numbering, including PC at bit 15.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    /// Multiple-register transfer (`LDM`/`STM`/`PUSH`/`POP`).
    List {
        /// Transfer operation kind.
        op: ListOp,
        /// Multiple-transfer addressing mode.
        address: Address,
        /// Base register number.
        base: u8,
        /// 16-bit register list mask.
        registers: u16,
        /// Whether the base register is updated.
        writeback: bool,
        /// Requested Thumb encoding width.
        width: Width,
    },
    /// Return from exception (`RFE`).
    Rfe {
        /// Multiple-transfer addressing mode.
        address: Address,
        /// Base register number.
        base: u8,
        /// Whether the base register is updated.
        writeback: bool,
    },
    /// Store return state (`SRS`).
    Srs {
        /// Multiple-transfer addressing mode.
        address: Address,
        /// Target processor mode encoding for `SRS`.
        mode: u8,
        /// Whether the base register is updated.
        writeback: bool,
    },
    /// Table branch (`TBB`/`TBH`).
    Table {
        /// Base register number.
        base: u8,
        /// Index register or writeback mode.
        index: u8,
        /// True for `TBH`, false for `TBB`.
        halfword: bool,
    },
    /// Dual-register load or store (`LDRD`/`STRD`).
    Pair {
        /// True for `LDRD`, false for `STRD`.
        load: bool,
        /// First transfer register.
        first: u8,
        /// Second transfer register.
        second: u8,
        /// Base register number.
        base: u8,
        /// Index register or writeback mode.
        index: Index,
        /// Offset operand.
        offset: Offset,
    },
    /// PC-relative dual-register literal load (`LDRD` literal).
    PairLiteral {
        /// First transfer register.
        first: u8,
        /// Second transfer register.
        second: u8,
        /// Resolved 32-bit target address.
        target: u32,
    },
    /// Unprivileged single-register transfer opcode.
    Unprivileged {
        /// Transfer operation kind.
        op: Unprivileged,
        /// Transferred register number.
        reg: u8,
        /// Base register number.
        base: u8,
        /// Offset operand.
        offset: Offset,
    },
}

fn reg(n: u8) -> Result<u32> {
    if n > 15 {
        Err(Error::Operand)
    } else {
        Ok(n.into())
    }
}

fn narrow(op: ListOp, address: Address, base: u8, registers: u16, wb: bool) -> Option<u32> {
    let load = op == ListOp::Load;
    let list = u32::from(registers);
    if wb && base == 13 {
        if load && address == IncrementAfter && list & !0x80ff == 0 {
            return Some(0xbc00 | list & 255 | (list & 0x8000) >> 7);
        }
        if !load && address == DecrementBefore && list & !0x40ff == 0 {
            return Some(0xb400 | list & 255 | (list & 0x4000) >> 6);
        }
    }
    if address == IncrementAfter
        && base < 8
        && list <= 255
        && wb == (!load || list & (1 << base) == 0)
    {
        return Some(0xc000 | u32::from(load) << 11 | u32::from(base) << 8 | list);
    }
    None
}

fn state_mode(arm: bool, address: Address) -> Result<u32> {
    if arm {
        return Ok(0xf800_0000 | (address as u32) << 23);
    }
    match address {
        DecrementBefore => Ok(0xe800_0000),
        IncrementAfter => Ok(0xe980_0000),
        _ => Err(Error::Operand),
    }
}

fn arm_offset(offset: Offset, extra: bool) -> Result<u32> {
    Ok(match offset {
        Offset::Immediate(v) => {
            let n = v.unsigned_abs();
            if n > if extra { 255 } else { 4095 } {
                return Err(Error::Range);
            }
            u32::from(v >= 0) << 23
                | if extra {
                    1 << 22 | (n & 240) << 4 | n & 15
                } else {
                    n
                }
        }
        Offset::Register {
            index,
            subtract,
            shift,
            amount,
        } => {
            if extra && (shift != Shift32::Lsl || amount != 0) {
                return Err(Error::Operand);
            }
            match shift {
                Shift32::Lsl | Shift32::Ror if amount > 31 => return Err(Error::Range),
                Shift32::Lsr | Shift32::Asr if !(1..=32).contains(&amount) => {
                    return Err(Error::Range);
                }
                _ => {}
            }
            u32::from(!extra) << 25
                | u32::from(!subtract) << 23
                | (shift as u32) << 5
                | u32::from(amount & 31) << 7
                | reg(index)?
        }
    })
}

fn unprivileged_bits(arm: bool, op: Unprivileged, offset: Offset) -> Result<u32> {
    use Unprivileged::*;
    let (a, t) = match op {
        Ldrt => (0x0430_0000, 0xf850_0e00),
        Ldrbt => (0x0470_0000, 0xf810_0e00),
        Ldrht => (0x0030_00b0, 0xf830_0e00),
        Ldrsbt => (0x0030_00d0, 0xf910_0e00),
        Ldrsht => (0x0030_00f0, 0xf930_0e00),
        Strt => (0x0420_0000, 0xf840_0e00),
        Strbt => (0x0460_0000, 0xf800_0e00),
        Strht => (0x0020_00b0, 0xf820_0e00),
    };
    if arm {
        return Ok(a | arm_offset(offset, a & 1 << 26 == 0)?);
    }
    let Offset::Immediate(d) = offset else {
        return Err(Error::Operand);
    };
    Ok(t | u32::from(u8::try_from(d).map_err(|_| Error::Range)?))
}

fn pair_bits(
    arm: bool,
    load: bool,
    first: u8,
    second: u8,
    base: u8,
    index: Index,
    offset: Offset,
) -> Result<u32> {
    let regs = reg(first)? << 12 | reg(base)? << 16;
    let pre = u32::from(index != Index::Post) << 24;
    if arm {
        if first & 1 != 0 || second != first + 1 {
            return Err(Error::Operand);
        }
        return Ok(regs
            | pre
            | u32::from(index == Index::Pre) << 21
            | (if load { 0xd0 } else { 0xf0 })
            | arm_offset(offset, true)?);
    }
    let Offset::Immediate(d) = offset else {
        return Err(Error::Operand);
    };
    if d & 3 != 0 {
        return Err(Error::Alignment);
    }
    if d.unsigned_abs() > 1020 {
        return Err(Error::Range);
    }
    Ok(0xe840_0000
        | regs
        | pre
        | u32::from(index != Index::Offset) << 21
        | u32::from(load) << 20
        | u32::from(d >= 0) << 23
        | reg(second)? << 8
        | d.unsigned_abs() >> 2)
}

impl Op {
    /// Assemble in A32 state. RFE and SRS require Condition32::Al.
    pub fn assemble(self, p: Profile, ip: u64, cc: Condition32) -> Result<Instruction<'static>> {
        if p.mode != 32 {
            return Err(Error::Profile);
        }
        self.build(p, ip, cc, State::default()).map(|r| r.0)
    }

    /// Assemble in Thumb state, checking and advancing a pending IT slot.
    pub fn assemble_thumb(
        self,
        p: Profile,
        ip: u64,
        state: State,
    ) -> Result<(Instruction<'static>, State)> {
        if p.mode != 16 {
            return Err(Error::Profile);
        }
        self.build(p, ip, Condition32::Al, state)
    }

    fn build(
        self,
        p: Profile,
        ip: u64,
        cc: Condition32,
        state: State,
    ) -> Result<(Instruction<'static>, State)> {
        validate(p, ip)?;
        let arm = p.mode == 32;
        let mut w = match self {
            Self::List {
                op,
                address,
                base,
                registers,
                writeback,
                width,
            } => {
                use ListOp::*;
                let load = matches!(op, Load | LoadUser | ExceptionReturn);
                let special = !matches!(op, Load | Store);
                if special && (!arm || (op == ExceptionReturn) != (load && registers & 0x8000 != 0))
                {
                    return Err(Error::Operand);
                }
                let n = reg(base)?;
                let word = 0x0800_0000
                    | (address as u32) << 23
                    | u32::from(special) << 22
                    | u32::from(writeback) << 21
                    | u32::from(load) << 20
                    | n << 16
                    | u32::from(registers);
                if arm {
                    if width == Width::Narrow {
                        return Err(Error::Operand);
                    }
                    word
                } else if width != Width::Wide
                    && let Some(short) = narrow(op, address, base, registers, writeback)
                {
                    short
                } else {
                    if width == Width::Narrow
                        || !matches!(address, IncrementAfter | DecrementBefore)
                    {
                        return Err(Error::Operand);
                    }
                    0xe000_0000 | word
                }
            }
            Self::Rfe {
                address,
                base,
                writeback,
            } => {
                state_mode(arm, address)?
                    | u32::from(writeback) << 21
                    | reg(base)? << 16
                    | if arm { 0x0010_0a00 } else { 0x0010_c000 }
            }
            Self::Srs {
                address,
                mode,
                writeback,
            } => {
                if mode > 31 {
                    return Err(Error::Range);
                }
                state_mode(arm, address)?
                    | u32::from(writeback) << 21
                    | u32::from(mode)
                    | if arm { 0x004d_0500 } else { 0x000d_c000 }
            }
            Self::Table {
                base,
                index,
                halfword,
            } => {
                if arm {
                    return Err(Error::Profile);
                }
                0xe8d0_f000 | reg(base)? << 16 | u32::from(halfword) << 4 | reg(index)?
            }
            Self::Pair {
                load,
                first,
                second,
                base,
                index,
                offset,
            } => {
                if base == 15 {
                    return Err(Error::Operand);
                }
                pair_bits(arm, load, first, second, base, index, offset)?
            }
            Self::PairLiteral {
                first,
                second,
                target,
            } => {
                let pc = (ip as u32).wrapping_add(if arm { 8 } else { 4 }) & !3;
                pair_bits(
                    arm,
                    true,
                    first,
                    second,
                    15,
                    Index::Offset,
                    Offset::Immediate(target.wrapping_sub(pc) as i32),
                )?
            }
            Self::Unprivileged {
                op,
                reg: t,
                base,
                offset,
            } => {
                if base == 15 {
                    return Err(Error::Operand);
                }
                unprivileged_bits(arm, op, offset)? | reg(t)? << 12 | reg(base)? << 16
            }
        };
        let mut i = Instruction::new(p, ip, &[], 0, "");
        let next = if arm {
            if w >> 28 == 15 {
                if cc != Condition32::Al {
                    return Err(Error::Operand);
                }
            } else {
                w |= (cc as u32) << 28;
            }
            arm32::arm(&mut i, w)?;
            State::default()
        } else {
            arm32::thumb(&mut i, w, state)?
        };
        i.advance = if arm || w > 65535 { 4 } else { 2 };
        encode(&i, ip, &mut [0; 4])?;
        Ok((i, next))
    }
}
