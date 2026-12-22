//! Power ISA 3.1C Book II §4.5, figures 4.2 and 4.3.
use super::*;

/// Atomic memory operations. Each discriminant is a ten-bit XO selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum AtomicOp {
    /// Load word and atomic update (`lwat`).
    Lwat = 582,
    /// Load doubleword and atomic update (`ldat`).
    Ldat = 614,
    /// Store word atomic (`stwat`).
    Stwat = 710,
    /// Store doubleword atomic (`stdat`).
    Stdat = 742,
}

impl AtomicOp {
    /// LAT returns a result in RT, STAT takes an input from RS.
    pub const fn returns_value(self) -> bool {
        matches!(self, Self::Lwat | Self::Ldat)
    }

    /// Natural datum width at EA. Additional accesses depend on the function.
    pub const fn element_bits(self) -> u16 {
        match self {
            Self::Lwat | Self::Stwat => 32,
            Self::Ldat | Self::Stdat => 64,
        }
    }

    pub(super) const fn code(self) -> u32 {
        31 << 26 | (self as u32) << 1
    }
}

/// The operations selected by FC. Code 24 has two different meanings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AtomicFunction {
    /// Fetch-and-add or atomic add (`FC = 0`).
    Add,
    /// Atomic XOR (`FC = 1`).
    Xor,
    /// Atomic OR (`FC = 2`).
    Or,
    /// Atomic AND (`FC = 3`).
    And,
    /// Atomic unsigned maximum (`FC = 4`).
    MaximumUnsigned,
    /// Atomic signed maximum (`FC = 5`).
    MaximumSigned,
    /// Atomic unsigned minimum (`FC = 6`).
    MinimumUnsigned,
    /// Atomic signed minimum (`FC = 7`).
    MinimumSigned,
    /// Atomic swap (`FC = 8`, load forms only).
    Swap,
    /// Compare-and-swap not equal (`FC = 16`, load forms only).
    CompareAndSwapNotEqual,
    /// Increment bounded (`FC = 24`, load forms only).
    IncrementBounded,
    /// Increment if equal (`FC = 25`, load forms only).
    IncrementEqual,
    /// Decrement bounded (`FC = 28`, load forms only).
    DecrementBounded,
    /// Store twin (`FC = 24`, store forms only).
    StoreTwin,
}

impl AtomicFunction {
    /// Return the 5-bit `FC` function code.
    pub const fn code(self) -> u8 {
        use AtomicFunction::*;
        match self {
            Add => 0,
            Xor => 1,
            Or => 2,
            And => 3,
            MaximumUnsigned => 4,
            MaximumSigned => 5,
            MinimumUnsigned => 6,
            MinimumSigned => 7,
            Swap => 8,
            CompareAndSwapNotEqual => 16,
            IncrementBounded | StoreTwin => 24,
            IncrementEqual => 25,
            DecrementBounded => 28,
        }
    }

    /// Return None for a reserved function code of this operation.
    pub const fn from_code(op: AtomicOp, fc: u8) -> Option<Self> {
        use AtomicFunction::*;
        Some(match fc {
            0 => Add,
            1 => Xor,
            2 => Or,
            3 => And,
            4 => MaximumUnsigned,
            5 => MaximumSigned,
            6 => MinimumUnsigned,
            7 => MinimumSigned,
            8 if op.returns_value() => Swap,
            16 if op.returns_value() => CompareAndSwapNotEqual,
            24 if op.returns_value() => IncrementBounded,
            24 => StoreTwin,
            25 if op.returns_value() => IncrementEqual,
            28 if op.returns_value() => DecrementBounded,
            _ => return None,
        })
    }
}

/// Memory ranges are contiguous. Reads begin at EA plus `read_offset`
/// bytes, writes always begin at EA. Lengths describe the full operation
/// when its condition succeeds. No runtime condition or fault is predicted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AtomicInfo {
    /// Atomic instruction kind.
    pub op: AtomicOp,
    /// Selected atomic operation function.
    pub function: AtomicFunction,
    /// Signed offset from `EA` where memory reads start, in bytes.
    pub read_offset: i8,
    /// Total bytes read from memory.
    pub read_bytes: u8,
    /// Total bytes potentially written to memory.
    pub write_bytes: u8,
    /// Whether the memory write depends on a runtime condition.
    pub conditional_write: bool,
    /// Extra GPR inputs beyond the explicit register and address operands.
    pub implicit_read: u32,
}

/// Describe a defined LAT or STAT. Reserved function codes retain their
/// raw operand and mnemonic but have no defined update and return None.
pub fn atomic_info(i: &Instruction<'_>) -> Option<AtomicInfo> {
    if i.profile.target != Target::Power || i.profile.options & VLE != 0 {
        return None;
    }
    let f = form(i.code)?;
    let Atomic(op) = f.kind else { return None };
    let [Reg(rt @ 0..=31), Mem(_), Imm(fc)] = i.operands() else {
        return None;
    };
    if f.code != i.code {
        return None;
    }
    info(op, *rt as u32, (*fc).try_into().ok()?)
}

fn info(op: AtomicOp, rt: u32, fc: u8) -> Option<AtomicInfo> {
    use AtomicFunction::*;
    let function = AtomicFunction::from_code(op, fc)?;
    let bytes = (op.element_bits() / 8) as u8;
    let two = matches!(
        function,
        IncrementBounded | IncrementEqual | DecrementBounded | StoreTwin
    );
    // Book II p. 1009 explicitly allows wrapping RT+1 and RT+2, and RT=RA.
    let implicit_read = if !op.returns_value() || two {
        0
    } else if function == CompareAndSwapNotEqual {
        3u32.rotate_left(rt + 1)
    } else {
        1u32.rotate_left(rt + 1)
    };
    Some(AtomicInfo {
        op,
        function,
        read_offset: if function == DecrementBounded {
            -(bytes as i8)
        } else {
            0
        },
        read_bytes: if two { 2 * bytes } else { bytes },
        write_bytes: if function == StoreTwin {
            2 * bytes
        } else {
            bytes
        },
        conditional_write: !matches!(function, Add | Xor | Or | And | Swap),
        implicit_read,
    })
}

pub(super) fn apply(i: &mut Instruction<'_>, op: AtomicOp, w: u32) -> (u8, u8) {
    i.modifiers |= ATOMIC_MEMORY;
    if w >> 16 & 31 == 0 {
        i.modifiers |= ZERO_BASE;
    }
    if let Mem(ref mut m) = i.operands[1] {
        m.width = op.element_bits();
    }
    let Some(a) = info(op, w >> 21 & 31, (w >> 11 & 31) as u8) else {
        // Reserved FC invokes the data storage error handler. Keep the
        // physical form for replay without claiming normal data effects.
        i.available = false;
        return (0, 0);
    };
    if a.conditional_write {
        i.modifiers |= CONDITIONAL_STORE;
    }
    // Both LAT and STAT are read-modify-write accesses at the memory slot.
    if op.returns_value() { (2, 3) } else { (3, 2) }
}

/// Build a word or doubleword memory operation. The first GPR is RT for
/// loads and RS for stores. An RA field of zero denotes the zero address.
#[cfg(feature = "asm")]
pub fn atomic(
    p: Profile,
    ip: u64,
    op: AtomicOp,
    rt_rs: u8,
    ra: u8,
    function: AtomicFunction,
) -> Result<Instruction<'static>> {
    let fc = function.code();
    if AtomicFunction::from_code(op, fc) != Some(function) {
        return Err(Error::Operand);
    }
    let mem = Mem(Memory {
        base: ra.into(),
        width: op.element_bits(),
        ..Memory::default()
    });
    from_code(p, ip, op.code(), &[Reg(rt_rs.into()), mem, Imm(fc.into())])
}
