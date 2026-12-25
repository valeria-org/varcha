//! Public operator inventory. Match effective operands, never text fragments.
//! No module is needed to choose a form. Declaration bounds, types and label
//! nesting must still be checked in the enclosing module.
use super::*;

/// Roles in binary immediate order. Types and indices below refer to operands,
/// not the operand stack. See [Operator::arguments] for the representation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Argument {
    /// Block type immediate (signed type index/`-64`/value type, or explicit reference bytes).
    Block = 1,
    /// Single relative label depth.
    Depth,
    /// Encoded non-default label depths for `br_table` without the vector count.
    Depths,
    /// Encoded catch clauses for `try_table` without the vector count.
    Catches,
    /// Encoded value type sequence for typed `select` without the vector count.
    ValueType,
    /// Type index.
    Type,
    /// Function index.
    Function,
    /// Global index.
    Global,
    /// Local index.
    Local,
    /// Table index.
    Table,
    /// Memory index.
    Memory,
    /// Element segment index.
    Element,
    /// Data segment index.
    Data,
    /// Exception tag index.
    Tag,
    /// Struct field ordinal local to its declaring type.
    Field,
    /// Base-two logarithm of memory alignment in bytes.
    Alignment,
    /// Linear memory byte offset.
    Offset,
    /// Element count for `array.new_fixed`.
    Count,
    /// SIMD lane index.
    Lane,
    /// Raw 16-byte `v128.const` literal.
    Vector,
    /// Raw 16-byte `i8x16.shuffle` lane selectors.
    Shuffle,
    /// Signed integer constant.
    Integer,
    /// Raw IEEE-754 floating-point bit pattern.
    FloatBits,
    /// Abstract heap-type byte or concrete type index.
    Heap,
    /// Nullability bitmask for `br_on_cast` / `br_on_cast_fail`.
    CastFlags,
}

/// Static descriptor for one assigned WebAssembly operator identity.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Operator {
    /// Full instruction ID including any prefix byte.
    pub code: u32,
    /// Canonical instruction mnemonic.
    pub mnemonic: &'static str,
    /// Feature gate for the operator itself. Immediate values may require more.
    pub available: bool,
    /// Block is a signed blocktype or an explicit reference type in bytes.
    /// Depth is a Depth. Depths, Catches, ValueType, Vector and Shuffle use
    /// Bytes without a leading length. Type through Field use Index. Integer
    /// is Signed. Heap is Imm (abstract byte) or Index. The rest are Imm.
    pub arguments: &'static [Argument],
    /// In log2 bytes. Atomics require equality.
    pub max_align: Option<u8>,
    /// Exclusive upper bound of a lane index or of each shuffle element.
    pub lanes: Option<u8>,
}

fn describe(p: Profile, code: u32) -> Option<Operator> {
    use Argument::*;
    let mnemonic = name(code)?;
    let mut max_align = None;
    let mut lanes = None;
    let arguments: &[Argument] = if let Some(op) = simd::lookup(code) {
        use simd::Shape;
        match op.shape {
            Shape::None => &[],
            Shape::Vector => &[Vector],
            Shape::Shuffle => {
                lanes = Some(32);
                &[Shuffle]
            }
            Shape::Lane(n) => {
                lanes = Some(n);
                &[Lane]
            }
            Shape::Memory {
                max_align: a,
                lanes: l,
            } => {
                max_align = Some(a);
                lanes = l;
                if l.is_some() {
                    &[Alignment, Memory, Offset, Lane]
                } else {
                    &[Alignment, Memory, Offset]
                }
            }
        }
    } else if let Some(op) = atomic::lookup(code) {
        max_align = op.align;
        if max_align.is_some() {
            &[Alignment, Memory, Offset]
        } else {
            &[]
        }
    } else if let Some(op) = gc::lookup(code) {
        use gc::Shape;
        match op.shape {
            Shape::None => &[],
            Shape::Type => &[Type],
            Shape::Field => &[Type, Field],
            Shape::Fixed => &[Type, Count],
            Shape::Data => &[Type, Data],
            Shape::Element => &[Type, Element],
            Shape::Copy => &[Type, Type],
            Shape::Heap => &[Heap],
            Shape::Branch => &[CastFlags, Depth, Heap, Heap],
        }
    } else {
        match code {
            2..=4 => &[Block],
            8 => &[Tag],
            12 | 13 | 0xd5 | 0xd6 => &[Depth],
            14 => &[Depths, Depth],
            0x10 | 0x12 | 0xd2 => &[Function],
            0x11 | 0x13 => &[Type, Table],
            0x14 | 0x15 => &[Type],
            0x1c => &[ValueType],
            0x1f => &[Block, Catches],
            0x20..=0x22 => &[Local],
            0x23 | 0x24 => &[Global],
            0x25 | 0x26 | 0xfc0f..=0xfc11 => &[Table],
            0x28..=0x3e => {
                max_align = Some(module::validate::stack::memory_type(code).1);
                &[Alignment, Memory, Offset]
            }
            0x3f | 0x40 | 0xfc0b => &[Memory],
            0x41 | 0x42 => &[Integer],
            0x43 | 0x44 => &[FloatBits],
            0xd0 => &[Heap],
            0xfc08 => &[Data, Memory],
            0xfc09 => &[Data],
            0xfc0a => &[Memory, Memory],
            0xfc0c => &[Element, Table],
            0xfc0d => &[Element],
            0xfc0e => &[Table, Table],
            _ => &[],
        }
    };
    Some(Operator {
        code,
        mnemonic,
        available: supported(code, p),
        arguments,
        max_align,
        lanes,
    })
}

fn slots() -> impl Iterator<Item = u32> + Clone {
    (0..=0xff)
        .chain(0xfb00..=0xfb1e)
        .chain(0xfc00..=0xfc11)
        .chain(0xfd00..=0xfdff)
        .chain(0xfe00..=0xfe4e)
        .chain(0xfd0100..=0xfd0113)
}

/// All assigned operators, in ascending instruction ID order. Includes forms
/// disabled in this profile so tools can diagnose missing features.
pub fn operators(p: Profile) -> Result<impl Iterator<Item = Operator> + Clone> {
    check(p)?;
    Ok(slots().filter_map(move |code| describe(p, code)))
}

/// Look up the descriptor for a full instruction ID, including any prefix.
pub fn operator(p: Profile, code: u32) -> Result<Operator> {
    check(p)?;
    describe(p, code).ok_or(Error::Unsupported)
}

/// Select a fresh, checked instruction placed at `ip`.
#[cfg(feature = "asm")]
pub fn select<'a>(
    p: Profile,
    ip: u64,
    mnemonic: &str,
    operands: &[Operand<'a>],
) -> Result<Instruction<'a>> {
    select_code(p, ip, mnemonic, operands, None)
}

/// Select a fresh, checked instruction placed at `ip`. The optional code pins
/// the exact identity. Untyped/typed select are distinguished by arity.
/// ref.test and ref.cast require an explicit ID to distinguish nullability.
#[cfg(feature = "asm")]
pub fn select_code<'a>(
    p: Profile,
    ip: u64,
    mnemonic: &str,
    operands: &[Operand<'a>],
    code: Option<u32>,
) -> Result<Instruction<'a>> {
    let op = if let Some(c) = code {
        let op = operator(p, c)?;
        if op.mnemonic != mnemonic {
            return Err(Error::Operand);
        }
        op
    } else {
        check(p)?;
        let mut matched = None;
        let mut error = Error::Unsupported;
        for id in slots().filter(|&id| name(id) == Some(mnemonic)) {
            let op = operator(p, id)?;
            if op.arguments.len() != operands.len() {
                if error == Error::Unsupported {
                    error = Error::Operand;
                }
            } else if !op.available {
                error = Error::Profile;
            } else if matched.replace(op).is_some() {
                return Err(Error::Context);
            }
        }
        matched.ok_or(error)?
    };
    if !op.available {
        return Err(Error::Profile);
    }
    if op.arguments.len() != operands.len() || operands.contains(&Operand::None) {
        return Err(Error::Operand);
    }
    let mut raw = instruction(p, op.code, operands)?;
    raw.ip = ip;
    let i = checked(&raw)?;
    // The structural decoder also accepts these syntactically valid but
    // ill-typed encodings. Neither constraint needs an enclosing module.
    match (op.code, operands) {
        (0x28..=0x3e, [Operand::Imm(a), ..]) if op.max_align.is_some_and(|n| *a > u64::from(n)) => {
            return Err(Error::Alignment);
        }
        (0x1c, [Operand::Bytes(types)]) if reference::translate(p, types, Ok, None)?.0 != 1 => {
            return Err(Error::Operand);
        }
        _ => (),
    }
    Ok(i)
}
