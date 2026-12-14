//! Implicit string operands are visible in their architectural order.
//! Only the DS source can take a segment override. ES always names the
//! destination side, including the second input to CMPS.
use super::*;
use forms::{Form, Slot};

/// The x86 string operations, each with byte and wider element forms.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StringOp {
    /// INS (6C/6D): input from the port in DX to ES:rDI.
    Ins,
    /// OUTS (6E/6F): output from DS:rSI to the port in DX.
    Outs,
    /// MOVS (A4/A5): copy from DS:rSI to ES:rDI.
    Movs,
    /// CMPS (A6/A7): compare DS:rSI with ES:rDI.
    Cmps,
    /// STOS (AA/AB): store the accumulator to ES:rDI.
    Stos,
    /// LODS (AC/AD): load the accumulator from DS:rSI.
    Lods,
    /// SCAS (AE/AF): compare the accumulator with ES:rDI.
    Scas,
}

/// The repeat prefix of a string operation.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Repeat {
    /// No repeat prefix: one iteration.
    Once,
    /// F3 on a non-comparison: repeat while the counter is nonzero.
    Rep,
    /// F3 on CMPS or SCAS: repeat while equal and the counter is nonzero.
    Repe,
    /// F2 on CMPS or SCAS: repeat while not equal and the counter is nonzero.
    Repne,
    /// F2 on a non-comparison. Keep the encoding without promising
    /// either single or repeated execution on a particular processor.
    UnspecifiedF2,
}

/// Implicit operands and repetition of a string instruction, from [`string_info`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StringInfo {
    /// The string operation.
    pub operation: StringOp,
    /// The repeat prefix.
    pub repeat: Repeat,
    /// Element width in bits: 8, 16, 32 or 64.
    pub element_bits: u8,
    /// Effective address width in bits, which selects the index and counter registers.
    pub address_bits: u8,
    /// SI, ESI or RSI. Updated after each successful iteration.
    pub source_index: Option<Register>,
    /// DI, EDI or RDI. Updated after each successful iteration.
    pub destination_index: Option<Register>,
    /// CX, ECX or RCX, selected by address size. None for a single
    /// operation or when the F2 prefix has no defined count rule.
    pub counter: Option<Register>,
    /// Segment prefix byte for the SI side, including the DS default.
    /// This describes the encoded selection, not the segment base.
    pub source_segment: Option<u8>,
}

impl StringInfo {
    /// Minimum and maximum completed iterations on normal completion.
    /// Mask the supplied count to the address width. Comparisons consume
    /// the newly computed ZF after the first iteration, never incoming ZF.
    pub fn iterations(self, count: u64) -> Option<(u64, u64)> {
        let n = match self.address_bits {
            16 => count & 0xffff,
            32 => count & 0xffff_ffff,
            64 => count,
            _ => return None,
        };
        match self.repeat {
            Repeat::Once => Some((1, 1)),
            Repeat::Rep => Some((n, n)),
            Repeat::Repe | Repeat::Repne => Some((n.min(1), n)),
            Repeat::UnspecifiedF2 => None,
        }
    }

    /// Byte adjustment per active index per completed iteration.
    /// Index arithmetic wraps at `address_bits`.
    pub fn step(self, rflags: u32) -> i8 {
        let stride = (self.element_bits / 8) as i8;
        if rflags & DF == 0 { stride } else { -stride }
    }
}

impl StringOp {
    #[cfg(feature = "asm")]
    pub(super) const ALL: [Self; 7] = [
        Self::Ins,
        Self::Outs,
        Self::Movs,
        Self::Cmps,
        Self::Stos,
        Self::Lods,
        Self::Scas,
    ];

    fn from_key(op: u16) -> Option<Self> {
        Some(match op {
            0x6c | 0x6d => Self::Ins,
            0x6e | 0x6f => Self::Outs,
            0xa4 | 0xa5 => Self::Movs,
            0xa6 | 0xa7 => Self::Cmps,
            0xaa | 0xab => Self::Stos,
            0xac | 0xad => Self::Lods,
            0xae | 0xaf => Self::Scas,
            _ => return None,
        })
    }

    #[cfg(feature = "encode")]
    fn key(self, bits: u8) -> u16 {
        let byte = match self {
            Self::Ins => 0x6c,
            Self::Outs => 0x6e,
            Self::Movs => 0xa4,
            Self::Cmps => 0xa6,
            Self::Stos => 0xaa,
            Self::Lods => 0xac,
            Self::Scas => 0xae,
        };
        byte + u16::from(bits != 8)
    }

    pub(super) fn name(self, bits: u8) -> Option<&'static str> {
        let column = match bits {
            8 => 0,
            16 => 1,
            32 => 2,
            64 if !matches!(self, Self::Ins | Self::Outs) => 3,
            _ => return None,
        };
        let row: &[&str] = match self {
            Self::Ins => &["insb", "insw", "insd"],
            Self::Outs => &["outsb", "outsw", "outsd"],
            Self::Movs => &["movsb", "movsw", "movsd", "movsq"],
            Self::Cmps => &["cmpsb", "cmpsw", "cmpsd", "cmpsq"],
            Self::Stos => &["stosb", "stosw", "stosd", "stosq"],
            Self::Lods => &["lodsb", "lodsw", "lodsd", "lodsq"],
            Self::Scas => &["scasb", "scasw", "scasd", "scasq"],
        };
        row.get(column).copied()
    }

    fn operands(self, size: u8) -> [Slot; 3] {
        let source = Slot::StringMem(6);
        let dest = Slot::StringMem(7);
        let acc = Slot::Fixed(Register::field(0, size, false));
        let dx = Slot::Fixed(Register::DX);
        let (a, b) = match self {
            Self::Ins => (dest, dx),
            Self::Outs => (dx, source),
            Self::Movs => (dest, source),
            Self::Cmps => (source, dest),
            Self::Stos => (dest, acc),
            Self::Lods => (acc, source),
            Self::Scas => (acc, dest),
        };
        [a, b, Slot::Empty]
    }
}

#[inline]
pub(super) fn opcode(op: u16) -> bool {
    matches!(op, 0x6c..=0x6f | 0xa4..=0xa7 | 0xaa..=0xaf)
}
pub(super) fn comparing(op: u16) -> bool {
    matches!(op, 0xa6 | 0xa7 | 0xae | 0xaf)
}
// XLATB uses zero-extended AL even with a 16-bit base register.
pub(super) fn xlat(addr: u8) -> Operand<'static> {
    let mut m = Register::field(3, addr / 8, true).memory(0, 8);
    m.index = Register::AL.id();
    Operand::Mem(m)
}

pub(super) fn memory(index: u8, addr: u8, size: u8) -> Operand<'static> {
    Operand::Mem(Register::field(index, addr / 8, true).memory(0, u16::from(size) * 8))
}

pub(super) fn form(op: u16, g: u8, size: u8, subop: u8) -> Result<Form> {
    let kind = StringOp::from_key(op).ok_or(Error::Unsupported)?;
    if g != forms::NONE || subop != 0 || (op & 1 == 0) != (size == 1) {
        return Err(Error::Operand);
    }
    let name = kind
        .name(size.checked_mul(8).ok_or(Error::Operand)?)
        .ok_or(Error::Operand)?;
    Ok(Form {
        op,
        g,
        subop,
        size,
        name,
        slots: kind.operands(size),
    })
}

pub(super) fn effects(op: u16) -> Effects {
    let writes = u8::from(!comparing(op) && !matches!(op, 0x6e | 0x6f));
    Effects {
        reads: 3 & !writes,
        writes,
        read: DF,
        written: if comparing(op) { STATUS } else { 0 },
        ..Effects::default()
    }
}

/// Describe nominal implicit accesses separately from the LOCK diagnostic
/// and any I/O permission checks. The regular operand masks describe one
/// active iteration. A zero repetition count skips those accesses.
pub fn string_info(i: &Instruction<'_>) -> Option<StringInfo> {
    if i.profile.target != Target::X86 {
        return None;
    }
    let op = forms::key(i.code);
    let operation = StringOp::from_key(op)?;
    let address_bits = address_bits(i.profile, i.modifiers);
    let register = |n| Register::gpr(n, address_bits.into()).ok();
    let repeat = match i.modifiers & (HINT_F2 | HINT_F3) {
        0 => Repeat::Once,
        HINT_F3 if comparing(op) => Repeat::Repe,
        HINT_F3 => Repeat::Rep,
        HINT_F2 if comparing(op) => Repeat::Repne,
        HINT_F2 => Repeat::UnspecifiedF2,
        _ => return None,
    };
    let source_index = match operation {
        StringOp::Movs | StringOp::Cmps | StringOp::Lods | StringOp::Outs => register(6),
        _ => None,
    };
    let destination_index = match operation {
        StringOp::Lods | StringOp::Outs => None,
        _ => register(7),
    };
    let counter = match repeat {
        Repeat::Once | Repeat::UnspecifiedF2 => None,
        _ => register(1),
    };
    let source_segment = source_index.map(|_| match ((i.modifiers & SEGMENT_MASK) >> 8) as u8 {
        0 => 0x3e,
        seg => seg,
    });
    let element_bits = u8::try_from(width(i)).ok()?;
    operation.name(element_bits)?;
    Some(StringInfo {
        operation,
        repeat,
        address_bits,
        element_bits,
        source_index,
        destination_index,
        counter,
        source_segment,
    })
}

/// Build a string instruction with its architectural operands. Use
/// `ADDR_OVERRIDE`, `HINT_F2`, `HINT_F3` and encoded segment modifiers.
/// For example `HINT_F3` gives REP MOVS or REPE CMPS.
#[cfg(feature = "encode")]
pub fn string(
    p: Profile,
    op: StringOp,
    element_bits: u8,
    modifiers: u64,
) -> Result<Instruction<'static>> {
    check(p)?;
    op.name(element_bits).ok_or(Error::Operand)?;
    let size = element_bits / 8;
    let addr = address_bits(p, modifiers);
    let mut args = [Operand::None; 2];
    for (out, slot) in args.iter_mut().zip(op.operands(size)) {
        *out = match slot {
            Slot::Fixed(r) => r.operand(),
            Slot::StringMem(n) => memory(n, addr, size),
            _ => return Err(Error::Operand),
        }
    }
    construct::make(p, op.key(element_bits), forms::NONE, size, modifiers, &args)
}
