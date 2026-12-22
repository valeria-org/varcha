//! WebAssembly threads proposal. Atomic memargs have an exact alignment.
//! The selected memory supplies the address type (i32 or i64). Waiting on
//! unshared memory is a runtime trap, not a validation error.
pub use super::simd::Value;
use super::{MEMORY64, MULTI_MEMORY, Read};
use Operand::{Imm, Index};
use Value::{Address, I32, I64};
use varcha_core::{Error, Instruction, Operand, Profile, Result};

/// Operation on the selected memory. All read-modify-write forms return
/// the value from before the update. A compare-exchange can skip its write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Kind {
    /// `memory.atomic.notify`.
    Notify,
    /// `memory.atomic.wait32`.
    Wait32,
    /// `memory.atomic.wait64`.
    Wait64,
    /// `atomic.fence`.
    Fence,
    /// Atomic load.
    Load,
    /// Atomic store.
    Store,
    /// Atomic read-modify-write add.
    Add,
    /// Atomic read-modify-write subtract.
    Sub,
    /// Atomic read-modify-write bitwise AND.
    And,
    /// Atomic read-modify-write bitwise OR.
    Or,
    /// Atomic read-modify-write bitwise XOR.
    Xor,
    /// Atomic read-modify-write exchange.
    Xchg,
    /// Atomic read-modify-write compare-exchange.
    Cmpxchg,
}

/// Integer stack type and access width in the order used by each opcode row.
/// Narrow accesses truncate integer stores and zero-extend returned values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Width {
    /// 32-bit integer value and 4-byte access.
    I32,
    /// 64-bit integer value and 8-byte access.
    I64,
    /// 32-bit integer value and 1-byte access.
    I32x8,
    /// 32-bit integer value and 2-byte access.
    I32x16,
    /// 64-bit integer value and 1-byte access.
    I64x8,
    /// 64-bit integer value and 2-byte access.
    I64x16,
    /// 64-bit integer value and 4-byte access.
    I64x32,
}

/// Inputs are ordered bottom to top. Alignment is a base-two exponent in
/// bytes. A fence takes a fixed zero byte and has no memory or address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Operator {
    /// Canonical instruction mnemonic.
    pub name: &'static str,
    /// Atomic operation class.
    pub kind: Kind,
    /// Required natural alignment exponent in log2 bytes, or `None` for `atomic.fence`.
    pub align: Option<u8>,
    /// Value-stack inputs ordered bottom to top.
    pub inputs: &'static [Value],
    /// Optional value-stack result type.
    pub result: Option<Value>,
}

const ROWS: [(Kind, [&str; 7]); 9] = [
    (
        Kind::Load,
        [
            "i32.atomic.load",
            "i64.atomic.load",
            "i32.atomic.load8_u",
            "i32.atomic.load16_u",
            "i64.atomic.load8_u",
            "i64.atomic.load16_u",
            "i64.atomic.load32_u",
        ],
    ),
    (
        Kind::Store,
        [
            "i32.atomic.store",
            "i64.atomic.store",
            "i32.atomic.store8",
            "i32.atomic.store16",
            "i64.atomic.store8",
            "i64.atomic.store16",
            "i64.atomic.store32",
        ],
    ),
    (
        Kind::Add,
        [
            "i32.atomic.rmw.add",
            "i64.atomic.rmw.add",
            "i32.atomic.rmw8.add_u",
            "i32.atomic.rmw16.add_u",
            "i64.atomic.rmw8.add_u",
            "i64.atomic.rmw16.add_u",
            "i64.atomic.rmw32.add_u",
        ],
    ),
    (
        Kind::Sub,
        [
            "i32.atomic.rmw.sub",
            "i64.atomic.rmw.sub",
            "i32.atomic.rmw8.sub_u",
            "i32.atomic.rmw16.sub_u",
            "i64.atomic.rmw8.sub_u",
            "i64.atomic.rmw16.sub_u",
            "i64.atomic.rmw32.sub_u",
        ],
    ),
    (
        Kind::And,
        [
            "i32.atomic.rmw.and",
            "i64.atomic.rmw.and",
            "i32.atomic.rmw8.and_u",
            "i32.atomic.rmw16.and_u",
            "i64.atomic.rmw8.and_u",
            "i64.atomic.rmw16.and_u",
            "i64.atomic.rmw32.and_u",
        ],
    ),
    (
        Kind::Or,
        [
            "i32.atomic.rmw.or",
            "i64.atomic.rmw.or",
            "i32.atomic.rmw8.or_u",
            "i32.atomic.rmw16.or_u",
            "i64.atomic.rmw8.or_u",
            "i64.atomic.rmw16.or_u",
            "i64.atomic.rmw32.or_u",
        ],
    ),
    (
        Kind::Xor,
        [
            "i32.atomic.rmw.xor",
            "i64.atomic.rmw.xor",
            "i32.atomic.rmw8.xor_u",
            "i32.atomic.rmw16.xor_u",
            "i64.atomic.rmw8.xor_u",
            "i64.atomic.rmw16.xor_u",
            "i64.atomic.rmw32.xor_u",
        ],
    ),
    (
        Kind::Xchg,
        [
            "i32.atomic.rmw.xchg",
            "i64.atomic.rmw.xchg",
            "i32.atomic.rmw8.xchg_u",
            "i32.atomic.rmw16.xchg_u",
            "i64.atomic.rmw8.xchg_u",
            "i64.atomic.rmw16.xchg_u",
            "i64.atomic.rmw32.xchg_u",
        ],
    ),
    (
        Kind::Cmpxchg,
        [
            "i32.atomic.rmw.cmpxchg",
            "i64.atomic.rmw.cmpxchg",
            "i32.atomic.rmw8.cmpxchg_u",
            "i32.atomic.rmw16.cmpxchg_u",
            "i64.atomic.rmw8.cmpxchg_u",
            "i64.atomic.rmw16.cmpxchg_u",
            "i64.atomic.rmw32.cmpxchg_u",
        ],
    ),
];

/// Resolve an unsigned LEB subopcode following 0xfe.
pub fn operator(sub: u32) -> Option<Operator> {
    let (name, kind, align, inputs, result): (_, _, _, &'static [Value], _) = match sub {
        0 => (
            "memory.atomic.notify",
            Kind::Notify,
            Some(2),
            &[Address, I32],
            Some(I32),
        ),
        1 => (
            "memory.atomic.wait32",
            Kind::Wait32,
            Some(2),
            &[Address, I32, I64],
            Some(I32),
        ),
        2 => (
            "memory.atomic.wait64",
            Kind::Wait64,
            Some(3),
            &[Address, I64, I64],
            Some(I32),
        ),
        3 => ("atomic.fence", Kind::Fence, None, &[], None),
        0x10..=0x4e => {
            let row = (sub as usize - 0x10) / 7;
            let col = (sub as usize - 0x10) % 7;
            let (kind, names) = &ROWS[row];
            let align = [2, 3, 0, 1, 0, 1, 2][col];
            let ty = if matches!(col, 0 | 2 | 3) { I32 } else { I64 };
            let inputs: &'static [Value] = match (*kind, ty) {
                (Kind::Load, _) => &[Address],
                (Kind::Cmpxchg, I32) => &[Address, I32, I32],
                (Kind::Cmpxchg, _) => &[Address, I64, I64],
                (_, I32) => &[Address, I32],
                _ => &[Address, I64],
            };
            (
                names[col],
                *kind,
                Some(align),
                inputs,
                (*kind != Kind::Store).then_some(ty),
            )
        }
        _ => return None,
    };
    Some(Operator {
        name,
        kind,
        align,
        inputs,
        result,
    })
}

/// Convert a `0xfe` wire subopcode to its public instruction ID (`0xfe00 | sub`).
pub fn code(sub: u32) -> Option<u32> {
    operator(sub)?;
    Some(0xfe00 | sub)
}

/// Extract the `0xfe` wire subopcode from a public atomic instruction ID.
pub fn subopcode(code: u32) -> Option<u32> {
    lookup(code)?;
    Some(code & 255)
}

pub(super) fn lookup(code: u32) -> Option<Operator> {
    if code & !255 != 0xfe00 {
        return None;
    }
    operator(code & 255)
}

/// Natural alignment is implied. The generic operand API also exposes it
/// explicitly and checks that the supplied exponent matches the operator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Immediate {
    /// Immediate for `atomic.fence` (fixed zero byte on the wire).
    Fence,
    /// Memory index and byte offset for an atomic memory operator.
    Memory {
        /// Linear memory index.
        memory: u32,
        /// Byte offset added to the stack address.
        offset: u64,
    },
}

impl Operator {
    /// Validate and decode the typed immediate from generic operands `ops`.
    pub fn immediate(self, profile: Profile, ops: &[Operand<'_>]) -> Result<Immediate> {
        super::check(profile)?;
        match (self.align, ops) {
            (None, []) => Ok(Immediate::Fence),
            (Some(expected), [Imm(align), Index(memory), Imm(offset)]) => {
                if *align != u64::from(expected)
                    || profile.options & MEMORY64 == 0 && *offset > u64::from(u32::MAX)
                {
                    return Err(Error::Range);
                }
                if *memory != 0 && profile.options & MULTI_MEMORY == 0 {
                    return Err(Error::Profile);
                }
                Ok(Immediate::Memory {
                    memory: *memory,
                    offset: *offset,
                })
            }
            _ => Err(Error::Operand),
        }
    }

    pub(super) fn build<'a>(
        self,
        profile: Profile,
        code: u32,
        ops: &[Operand<'a>],
    ) -> Result<Instruction<'a>> {
        self.immediate(profile, ops)?;
        let mut i = Instruction::new(profile, 0, &[], code, self.name);
        i.operands[..ops.len()].copy_from_slice(ops);
        i.available = super::supported(code, profile);
        #[cfg(feature = "info")]
        {
            i.effects.pop = Some(self.inputs.len() as u16);
            i.effects.push = Some(u16::from(self.result.is_some()));
            i.effects.reads = (1 << ops.len()) - 1;
        }
        Ok(i)
    }

    pub(super) fn read<'a>(
        self,
        profile: Profile,
        code: u32,
        r: &mut Read<'a>,
    ) -> Result<Instruction<'a>> {
        if let Some(align) = self.align {
            let mut ops = [Operand::None; 3];
            r.memarg(profile, align, &mut ops)?;
            if ops[0] != Imm(u64::from(align)) {
                return Err(Error::Invalid);
            }
            self.build(profile, code, &ops)
        } else {
            r.reserved(false)?;
            self.build(profile, code, &[])
        }
    }
}

/// Construct an available atomic operator by its wire subopcode.
#[cfg(feature = "asm")]
pub fn assemble(profile: Profile, sub: u32, arg: Immediate) -> Result<Instruction<'static>> {
    super::check(profile)?;
    let op = operator(sub).ok_or(Error::Unsupported)?;
    let id = 0xfe00 | sub;
    if !super::supported(id, profile) {
        return Err(Error::Profile);
    }
    match (op.align, arg) {
        (None, Immediate::Fence) => op.build(profile, id, &[]),
        (Some(align), Immediate::Memory { memory, offset }) => op.build(
            profile,
            id,
            &[Imm(align.into()), Index(memory), Imm(offset)],
        ),
        _ => Err(Error::Operand),
    }
}

/// Select a memory operator by kind and access width. Notify and wait32
/// require I32, wait64 requires I64. Use fence() for the memory-free form.
#[cfg(feature = "asm")]
pub fn memory(
    profile: Profile,
    kind: Kind,
    width: Width,
    memory: u32,
    offset: u64,
) -> Result<Instruction<'static>> {
    let sub = match (kind, width) {
        (Kind::Notify, Width::I32) => 0,
        (Kind::Wait32, Width::I32) => 1,
        (Kind::Wait64, Width::I64) => 2,
        (Kind::Notify | Kind::Wait32 | Kind::Wait64 | Kind::Fence, _) => {
            return Err(Error::Operand);
        }
        _ => 0x10 + 7 * (kind as u32 - Kind::Load as u32) + width as u32,
    };
    assemble(profile, sub, Immediate::Memory { memory, offset })
}

/// Assemble `atomic.fence` under `profile`.
#[cfg(feature = "asm")]
pub fn fence(profile: Profile) -> Result<Instruction<'static>> {
    assemble(profile, 3, Immediate::Fence)
}

#[cfg(feature = "format")]
pub(super) fn format(
    i: &Instruction<'_>,
    op: Operator,
    out: &mut varcha_core::printing::Printer<'_, '_>,
) -> core::fmt::Result {
    use varcha_core::printing::Role;
    let arg = op
        .immediate(i.profile, i.operands())
        .map_err(|_| core::fmt::Error)?;
    out.tag(Role::Mnemonic, op.name)?;
    if let Immediate::Memory { memory, offset } = arg {
        super::format_memarg(out, op.align.ok_or(core::fmt::Error)?, memory, offset)?;
    }
    Ok(())
}
