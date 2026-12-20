//! Wide Thumb integer transfers of one register or a pair. This interface
//! distinguishes writeback, unprivileged accesses and PC-relative literals.
//! Operands use architectural register numbers and byte displacements.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
/// Wide Thumb scalar memory transfer kind.
pub enum Kind {
    /// Wide Thumb `STRB` transfer.
    Strb,
    /// Wide Thumb `LDRB` transfer.
    Ldrb,
    /// Wide Thumb `STRH` transfer.
    Strh,
    /// Wide Thumb `LDRH` transfer.
    Ldrh,
    /// Wide Thumb `STR` transfer.
    Str,
    /// Wide Thumb `LDR` transfer.
    Ldr,
    /// Wide Thumb `LDRSB` transfer.
    Ldrsb,
    /// Wide Thumb `LDRSH` transfer.
    Ldrsh,
    /// Wide Thumb `STRD` transfer.
    Strd,
    /// Wide Thumb `LDRD` transfer.
    Ldrd,
}
use Kind::*;

impl Kind {
    /// Every wide Thumb scalar transfer kind.
    pub const ALL: [Kind; 10] = [Strb, Ldrb, Strh, Ldrh, Str, Ldr, Ldrsb, Ldrsh, Strd, Ldrd];

    /// Whether this transfer loads from memory.
    pub const fn load(self) -> bool {
        matches!(self, Ldrb | Ldrh | Ldr | Ldrsb | Ldrsh | Ldrd)
    }
    /// Access size in bytes (1, 2, 4 or 8).
    pub const fn bytes(self) -> u8 {
        match self {
            Strb | Ldrb | Ldrsb => 1,
            Strh | Ldrh | Ldrsh => 2,
            Str | Ldr => 4,
            Strd | Ldrd => 8,
        }
    }
    /// Whether loads sign-extend to 32 bits.
    pub const fn signed(self) -> bool {
        matches!(self, Ldrsb | Ldrsh)
    }
    const fn pair(self) -> bool {
        matches!(self, Ldrd | Strd)
    }
    fn bits(self) -> u32 {
        match self {
            Strb => 0xf800_0000,
            Ldrb => 0xf810_0000,
            Strh => 0xf820_0000,
            Ldrh => 0xf830_0000,
            Str => 0xf840_0000,
            Ldr => 0xf850_0000,
            Ldrsb => 0xf910_0000,
            Ldrsh => 0xf930_0000,
            Strd => 0xe840_0000,
            Ldrd => 0xe850_0000,
        }
    }
    /// Recognize a wide transfer form key without reading the operands.
    /// Use [info] for checked operands, address mode and register masks.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Arm || i.profile.mode != 16 {
            return None;
        }
        let kind = Self::from_code(i.code)?;
        let key = i.code ^ kind.bits();
        let valid = if kind.pair() {
            matches!(key, 0x0020_0000 | 0x0100_0000 | 0x0120_0000)
                || matches!(key, 0x010f_0000 | 0x002f_0000 | 0x012f_0000) && kind.load()
        } else {
            matches!(
                key,
                0 | 0x0080_0000 | 0x900 | 0xb00 | 0xc00 | 0xd00 | 0xe00 | 0xf00
            ) || key == 0xf_0000 && kind.load()
        };
        valid.then_some(kind)
    }
    fn from_code(code: u32) -> Option<Self> {
        Some(match code & 0xff70_0000 {
            0xf800_0000 => Strb,
            0xf810_0000 => Ldrb,
            0xf820_0000 => Strh,
            0xf830_0000 => Ldrh,
            0xf840_0000 => Str,
            0xf850_0000 => Ldr,
            0xf910_0000 => Ldrsb,
            0xf930_0000 => Ldrsh,
            0xe860_0000 | 0xe940_0000 | 0xe960_0000 => Strd,
            0xe870_0000 | 0xe950_0000 | 0xe970_0000 => Ldrd,
            _ => return None,
        })
    }
}

/// Literal targets are absolute 32-bit addresses. The PC base is aligned
/// down to a word boundary. LDRD literal in M-profile also requires aligned IP.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Address {
    /// Immediate offset without writeback.
    Offset {
        /// Base register number.
        base: u8,
        /// Signed byte displacement.
        displacement: i32,
    },
    /// Pre-indexed immediate addressing with writeback.
    Pre {
        /// Base register number.
        base: u8,
        /// Signed byte displacement.
        displacement: i32,
    },
    /// Post-indexed immediate addressing with writeback.
    Post {
        /// Base register number.
        base: u8,
        /// Signed byte displacement.
        displacement: i32,
    },
    /// Base plus optionally left-shifted index register.
    Register {
        /// Base register number.
        base: u8,
        /// Index register number.
        index: u8,
        /// Left shift count (0..=3).
        lsl: u8,
    },
    /// Unprivileged immediate offset (`LDRT`/`STRT` family).
    Unprivileged {
        /// Base register number.
        base: u8,
        /// Unsigned byte offset (0..=255).
        offset: u8,
    },
    /// PC-relative literal pool address.
    Literal {
        /// Resolved 32-bit target address.
        target: u32,
    },
}
use Address::*;

impl Address {
    /// Base register number (`15` for literal addressing).
    pub const fn base(self) -> u8 {
        match self {
            Offset { base, .. }
            | Pre { base, .. }
            | Post { base, .. }
            | Register { base, .. }
            | Unprivileged { base, .. } => base,
            Literal { .. } => 15,
        }
    }
    /// Writeback displacement if the base register is updated.
    pub const fn writeback(self) -> Option<i32> {
        match self {
            Pre { displacement, .. } | Post { displacement, .. } => Some(displacement),
            _ => None,
        }
    }
    fn displacement(self, pc: u32) -> Option<i32> {
        match self {
            Literal { target } => Some(target.wrapping_sub(pc & !3) as i32),
            Offset { displacement, .. } | Pre { displacement, .. } | Post { displacement, .. } => {
                Some(displacement)
            }
            Unprivileged { offset, .. } => Some(i32::from(offset)),
            Register { .. } => None,
        }
    }
}

/// Normalized wide Thumb scalar memory operation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Op {
    /// Transfer width, direction and signedness.
    pub kind: Kind,
    /// Primary data register number.
    pub rt: u8,
    /// Present exactly for LDRD and STRD. The registers are independent.
    pub rt2: Option<u8>,
    /// Addressing mode and offset.
    pub address: Address,
}

/// Single-register `PUSH` or `POP` stack alias.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stack {
    /// Pre-indexed store to SP (`PUSH`).
    Push,
    /// Post-indexed load from SP (`POP`).
    Pop,
}

/// Decoded wide Thumb scalar transfer metadata.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Info {
    /// Normalized transfer description.
    pub op: Op,
    /// Bit n denotes Rn including SP, LR and PC at bits 13, 14 and 15.
    pub gpr_read: u16,
    /// Bitmask of general-purpose registers written.
    pub gpr_written: u16,
    /// Corresponding `PUSH`/`POP` stack alias, if any.
    pub stack: Option<Stack>,
    /// Original subtract encoding with magnitude zero. Fresh construction
    /// uses addition for zero. Encoding a decoded record preserves its sign.
    pub negative_zero: bool,
    /// The encoding identifies the operation but the register combination
    /// or statically known alignment is constrained. Masks are nominal.
    pub constrained: bool,
}

// Shared by the decoder and both checked construction paths. A repeat
// destination or a base overlap remains inspectable, as in A64 load::effects.
// Do not guess alignment for an address that depends on a runtime register.
pub(super) fn constraint(p: Profile, w: u32, pc: u32) -> Option<Error> {
    let main = p.options & M_PROFILE != 0;
    let n = w >> 16 & 15;
    let t = w >> 12 & 15;
    if w >> 28 == 14 {
        let t2 = w >> 8 & 15;
        let wb = w & 0x0020_0000 != 0;
        if t == 15
            || t2 == 15
            || main && (t == 13 || t2 == 13)
            || wb && (n == t || n == t2 || n == 15)
            || w & 0x0010_0000 != 0 && t == t2
        {
            return Some(Error::Operand);
        }
        // DDI0553B.v C2.4.86 requires a word-aligned PC on M-profile.
        return (main && n == 15 && pc & 3 != 0).then_some(Error::Alignment);
    }
    let word = w >> 21 & 3 == 2;
    let load = w & 0x0010_0000 != 0;
    let small = n != 15 && w & 0x0080_0000 == 0;
    let unprivileged = small && w & 0xf00 == 0xe00;
    let wb = small && w & 0x900 == 0x900;
    if t == 15 && (!word || !load || unprivileged)
        || main && t == 13 && (!word || unprivileged)
        || small && w & 0x800 == 0 && (w & 15 == 15 || main && w & 15 == 13)
        || wb && n == t
    {
        return Some(Error::Operand);
    }
    (t == 15 && n == 15 && w & 3 != 0).then_some(Error::Alignment)
}

impl Op {
    /// Recover a T32 wide memory operation, including constrained operands.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        Some(info(i)?.op)
    }

    fn word(self, pc: u32, negative_zero: bool) -> Result<u32> {
        let Self {
            kind,
            rt,
            rt2,
            address,
        } = self;
        let base = address.base();
        if rt > 15
            || base > 15
            || base == 15
                && !matches!(address, Literal { .. })
                && !(kind == Ldrd && address.writeback().is_some())
            || rt2.is_some() != kind.pair()
            || rt2.is_some_and(|r| r > 15)
        {
            return Err(Error::Operand);
        }
        let mut w = kind.bits() | u32::from(rt) << 12 | u32::from(base) << 16;
        if let Register { index, lsl, .. } = address {
            if index > 15 || kind.pair() {
                return Err(Error::Operand);
            }
            if lsl > 3 {
                return Err(Error::Range);
            }
            return Ok(w | u32::from(index) | u32::from(lsl) << 4);
        }
        if let Unprivileged { offset, .. } = address {
            if kind.pair() {
                return Err(Error::Operand);
            }
            return Ok(w | 0xe00 | u32::from(offset));
        }
        if matches!(address, Literal { .. }) && !kind.load() {
            return Err(Error::Operand);
        }
        let delta = address.displacement(pc).ok_or(Error::Operand)?;
        let magnitude = delta.unsigned_abs();
        let add = delta > 0 || delta == 0 && !negative_zero;
        if let Some(second) = rt2 {
            if magnitude & 3 != 0 {
                return Err(Error::Alignment);
            }
            if magnitude > 1020 {
                return Err(Error::Range);
            }
            w |= u32::from(second) << 8 | u32::from(add) << 23;
            w |= u32::from(!matches!(address, Post { .. })) << 24;
            w |= u32::from(address.writeback().is_some()) << 21;
            return Ok(w | magnitude >> 2);
        }
        if matches!(address, Literal { .. }) || matches!(address, Offset { .. }) && add {
            if magnitude > 4095 {
                return Err(Error::Range);
            }
            return Ok(w | u32::from(add) << 23 | magnitude);
        }
        if magnitude > 255 {
            return Err(Error::Range);
        }
        w |= 0x800 | u32::from(add) << 9;
        w |= u32::from(!matches!(address, Post { .. })) << 10;
        w |= u32::from(address.writeback().is_some()) << 8;
        Ok(w | magnitude)
    }
    fn checked(
        self,
        p: Profile,
        ip: u64,
        state: State,
        negative_zero: bool,
        structural: bool,
    ) -> Result<Instruction<'static>> {
        validate(p, ip)?;
        if p.mode != 16 {
            return Err(Error::Profile);
        }
        let pc = (ip as u32).wrapping_add(4);
        let word = self.word(pc, negative_zero)?;
        if !structural && let Some(err) = constraint(p, word, pc) {
            return Err(err);
        }
        let mut i = Instruction::new(p, ip, &[], 0, "");
        thumb(&mut i, word, state)?;
        if !structural && !i.available {
            return Err(Error::Unsupported);
        }
        if unpack(&i)? != self {
            return Err(Error::Operand);
        }
        i.advance = 4;
        Ok(i)
    }
    /// Build a wide instruction, checking architectural overlaps, PC and SP
    /// restrictions, the immediate range and the incoming IT state.
    #[cfg(feature = "asm")]
    pub fn assemble(self, p: Profile, ip: u64, state: State) -> Result<Instruction<'static>> {
        self.checked(p, ip, state, false, false)
    }
}

fn unpack(i: &Instruction<'_>) -> Result<Op> {
    if i.profile.target != Target::Arm || i.profile.mode != 16 {
        return Err(Error::Profile);
    }
    let kind = Kind::of(i).ok_or(Error::Unsupported)?;
    let none = Operand::None;
    let (rt, rt2, m, shift, amount) = match i.operands {
        [Reg(rt), Reg(second), Mem(m), Operand::None, Operand::None] if kind.pair() => (
            rt,
            Some(u8::try_from(second).map_err(|_| Error::Operand)?),
            m,
            none,
            none,
        ),
        [Reg(rt), Mem(m), shift, amount, Operand::None] if !kind.pair() => {
            (rt, None, m, shift, amount)
        }
        _ => return Err(Error::Operand),
    };
    if m.base > 15 || m.width != u16::from(kind.bytes()) * 8 || m.scale != 0 || rt > 15 {
        return Err(Error::Operand);
    }
    let base = m.base as u8;
    let d = i32::try_from(m.displacement).map_err(|_| Error::Range)?;
    let address = if i.modifiers & INDEXED != 0 {
        if m.index > 15 || d != 0 || m.target.is_some() {
            return Err(Error::Operand);
        }
        let lsl = match (shift, amount) {
            (Operand::None, Operand::None) => 0,
            (Imm(0), Imm(n @ 1..=3)) => n as u8,
            _ => return Err(Error::Operand),
        };
        Register {
            base,
            index: m.index as u8,
            lsl,
        }
    } else {
        if m.index != 0 || shift != none || amount != none {
            return Err(Error::Operand);
        }
        match m.target {
            Some(target) if base == 15 && d == 0 => Literal {
                target: u32::try_from(target).map_err(|_| Error::Range)?,
            },
            Some(_) => return Err(Error::Operand),
            None if i.modifiers & UNPRIVILEGED != 0 => Unprivileged {
                base,
                offset: u8::try_from(d).map_err(|_| Error::Range)?,
            },
            None if i.modifiers & POST_INDEX != 0 => Post {
                base,
                displacement: d,
            },
            None if i.modifiers & WRITEBACK != 0 => Pre {
                base,
                displacement: d,
            },
            None => Offset {
                base,
                displacement: d,
            },
        }
    };
    Ok(Op {
        kind,
        rt: rt as u8,
        rt2,
        address,
    })
}

pub(crate) fn stack(i: &Instruction<'_>) -> Option<Stack> {
    if i.profile.mode != 16 {
        return None;
    }
    let Mem(m) = i.operands[1] else { return None };
    match (i.code, m.base, m.displacement) {
        (0xf840_0d00, 13, -4) => Some(Stack::Push),
        (0xf850_0b00, 13, 4) => Some(Stack::Pop),
        _ => None,
    }
}

pub(crate) fn negative_zero(i: &Instruction<'_>) -> bool {
    if i.profile.mode != 16 {
        return false;
    }
    let Some(kind) = Kind::from_code(i.code) else {
        return false;
    };
    if !kind.pair() && i.code & 0xf0000 == 0 {
        return matches!(i.code & 0xf00, 0x900 | 0xc00 | 0xd00)
            && matches!(
                i.operands[1],
                Mem(Memory {
                    displacement: 0,
                    ..
                })
            );
    }
    let &[a, b, c, d] = i.bytes else { return false };
    let word = if i.profile.options & BIG_ENDIAN != 0 {
        u32::from_be_bytes([a, b, c, d])
    } else {
        u32::from_be_bytes([b, a, d, c])
    };
    let mask = if kind.pair() {
        0x0080_00ff
    } else {
        0x0080_0fff
    };
    word & mask == 0
        && match i.operands[if kind.pair() { 2 } else { 1 }] {
            Mem(m) if m.target.is_some() => {
                m.target == Some(u64::from((i.ip as u32).wrapping_add(4) & !3))
            }
            Mem(m) => m.displacement == 0,
            _ => false,
        }
}

/// Rebuild a record from its current operands and incoming predicate, discarding
/// stale effects. Pair and literal zero displacements use their canonical sign.
#[cfg(feature = "asm")]
pub fn rebuild(i: &Instruction<'_>) -> Result<Instruction<'static>> {
    let op = unpack(i)?;
    let neg = !op.kind.pair() && !matches!(op.address, Literal { .. }) && negative_zero(i);
    checked(i, op, neg, false)
}

fn checked(
    i: &Instruction<'_>,
    op: Op,
    negative: bool,
    structural: bool,
) -> Result<Instruction<'static>> {
    let rebuilt = op.checked(i.profile, i.ip, predicate_state(i), negative, structural)?;
    if (i.code, i.operands, i.modifiers) != (rebuilt.code, rebuilt.operands, rebuilt.modifiers) {
        return Err(Error::Operand);
    }
    Ok(rebuilt)
}

/// Return the register-level effects, stack alias and source-zero sign.
/// Width, direction, signedness and optional writeback are accessible on
/// `op.kind` and `op.address`. No memory or register values are read.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    let op = unpack(i).ok()?;
    let negative_zero = negative_zero(i);
    let constrained = !checked(i, op, negative_zero, true).ok()?.available;
    let base = 1u16 << op.address.base();
    let data = 1u16 << op.rt | op.rt2.map_or(0, |r| 1u16 << r);
    let mut read = base;
    if let Register { index, .. } = op.address {
        read |= 1u16 << index
    }
    if !op.kind.load() {
        read |= data
    }
    let mut written = if op.kind.load() { data } else { 0 };
    if op.address.writeback().is_some() {
        written |= base
    }
    Some(Info {
        op,
        gpr_read: read,
        gpr_written: written,
        stack: stack(i),
        constrained,
        negative_zero,
    })
}

#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>, pc: u32) -> Result<u32> {
    let op = unpack(i)?;
    if i.profile.options & M_PROFILE != 0
        && op.kind == Ldrd
        && matches!(op.address, Literal { .. })
        && i.ip & 3 != 0
    {
        return Err(Error::Alignment);
    }
    let word = op.word(pc, negative_zero(i))?;
    if let Some(err) = constraint(i.profile, word, pc) {
        return Err(err);
    }
    Ok(word)
}
