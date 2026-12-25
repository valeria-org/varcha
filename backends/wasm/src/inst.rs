//! Owned 32-byte WebAssembly instruction records.
//!
//! [`Inst`] packs every fixed-shape operator across Core 1.0, Core 2.0,
//! Core 3.0, SIMD, relaxed SIMD, threads/atomics, tail calls, exceptions
//! (`throw`, `throw_ref`), typed function references, and GC — including full
//! 16-byte `v128.const` and `i8x16.shuffle` payloads — without borrowing input
//! bytes. Variable-length `br_table`, `try_table`, and typed `select` forms
//! with other than one value type return [`Error::Unsupported`].
use crate::{
    EXCEPTIONS, FUNCTION_REFERENCES, MEMORY64, MULTI_MEMORY, RELAXED_SIMD, Read, SINGLE_FLOW,
    SINGLE_NAMES, atomic, block_type, check, decode, exception, gc, instruction, name,
    profile_from_tag, profile_tag, reference, simd, supported_single,
};
#[cfg(feature = "encode")]
use varcha_core::EncodeRecord;
#[cfg(feature = "format")]
use varcha_core::Syntax;
use varcha_core::{
    Effects, Error, Flow, Instruction, Operand, PackedRecord, Profile, Result, State, Target,
};

const KIND_NONE: u8 = 0;
const KIND_SIGNED: u8 = 1;
const KIND_IMM: u8 = 2;
const KIND_DEPTH: u8 = 3;
const KIND_INDEX: u8 = 4;
const KIND_INDEX2: u8 = 5;
const KIND_FIXED: u8 = 6;
const KIND_HEAP: u8 = 7;
const KIND_GC_BRANCH: u8 = 8;
const KIND_LANE: u8 = 9;
const KIND_MEMARG: u8 = 10;
const KIND_MEMARG_LANE: u8 = 11;
const KIND_BYTES16: u8 = 12;
const KIND_BLOCK_BYTES: u8 = 13;
const KIND_SELECT_TYPE: u8 = 14;

const MAX_WIRE_LEN: usize = 27;
const MAX_INLINE_TYPE_LEN: usize = 6;

const FLOWS: [Flow; 8] = [
    Flow::Next,
    Flow::Branch,
    Flow::Conditional,
    Flow::Call,
    Flow::Return,
    Flow::Indirect,
    Flow::Trap,
    Flow::Stop,
];

/// An owned 32-byte record for any fixed-shape WebAssembly instruction.
///
/// Inline 16-byte storage covers `v128.const`, `i8x16.shuffle`, all scalar,
/// memarg (with optional lane), block type, lane, reference, atomic, GC, and
/// fixed exception forms. Variable-length `br_table`, `try_table`, and
/// typed `select` with count other than 1 are rejected with
/// [`Error::Unsupported`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inst {
    ip: u64,
    payload: [u8; 16],
    code: u32,
    // Bit 0: mode (0 = MVP/1, 1 = DEFAULT/2).
    // Bits 1..=9: Profile::options (9 bits).
    // Bit 10: available.
    // Bits 11..=13: Flow discriminant (0..=7).
    // Bits 14..=15: zero.
    meta: u16,
    // Original wire length (1..=27) for decoded records, or 0 when detached.
    len: u8,
    // Bits 0..=3: KIND_* discriminant (0..=14).
    // Bits 4..=7: type-byte length (1..=6) or heap/branch flags.
    aux: u8,
}

const _: () = assert!(core::mem::size_of::<Inst>() == 32);

fn uleb_len(mut v: u64) -> usize {
    let mut n = 1;
    while v >= 128 {
        v >>= 7;
        n += 1;
    }
    n
}

fn sleb_len(mut v: i64) -> usize {
    let mut n = 1;
    loop {
        let byte = v as u8 & 127;
        v >>= 7;
        if (v == 0 && byte & 64 == 0) || (v == -1 && byte & 64 != 0) {
            return n;
        }
        n += 1;
    }
}

fn opcode_len(code: u32) -> usize {
    if code < 0x100 {
        1
    } else if matches!(code, 0xfd0100..=0xfd0113) {
        1 + uleb_len(u64::from(code & 0xffff))
    } else {
        1 + uleb_len(u64::from(code & 0xff))
    }
}

fn memarg_len(align: u8, memory: u32, offset: u64) -> usize {
    let flags = if memory > 0 {
        uleb_len(u64::from(align) | 64) + uleb_len(u64::from(memory))
    } else {
        uleb_len(u64::from(align))
    };
    flags + uleb_len(offset)
}

fn heap_op_len(op: Operand<'_>) -> usize {
    match op {
        Operand::Index(n) => sleb_len(i64::from(n)),
        _ => 1,
    }
}

fn pack_heap(heap: reference::HeapType) -> (u8, [u8; 4]) {
    match heap {
        reference::HeapType::Type(n) => (1, n.to_le_bytes()),
        _ => {
            let b = match heap {
                reference::HeapType::Any => 0x6e,
                reference::HeapType::Eq => 0x6d,
                reference::HeapType::I31 => 0x6c,
                reference::HeapType::Struct => 0x6b,
                reference::HeapType::Array => 0x6a,
                reference::HeapType::None => 0x71,
                reference::HeapType::Func => 0x70,
                reference::HeapType::NoFunc => 0x73,
                reference::HeapType::Extern => 0x6f,
                reference::HeapType::NoExtern => 0x72,
                reference::HeapType::Exn => 0x69,
                reference::HeapType::NoExn => 0x74,
                reference::HeapType::Type(_) => unreachable!(),
            };
            (0, [b, 0, 0, 0])
        }
    }
}

fn unpack_heap_slot(is_index: bool, bytes: [u8; 4]) -> Option<Operand<'static>> {
    if is_index {
        Some(Operand::Index(u32::from_le_bytes(bytes)))
    } else if bytes[1..] == [0; 3] {
        reference::HeapType::abstract_type(bytes[0]).ok()?;
        Some(Operand::Imm(u64::from(bytes[0])))
    } else {
        None
    }
}

fn select_type_info(p: Profile, bytes: &[u8]) -> Result<(u32, usize)> {
    let mut r = Read {
        b: bytes,
        pos: 0,
        last: true,
    };
    let mut count = 0u32;
    let mut canon_len = 0usize;
    while r.pos < bytes.len() {
        let start = r.pos;
        let len = if matches!(bytes[start], 0x63 | 0x64) {
            let ty = reference::RefType::read(&mut r, p)?;
            1 + match ty.heap {
                reference::HeapType::Type(n) => sleb_len(i64::from(n)),
                _ => 1,
            }
        } else {
            r.value(p)?;
            1
        };
        canon_len = canon_len.checked_add(len).ok_or(Error::Overflow)?;
        count = count.checked_add(1).ok_or(Error::Overflow)?;
    }
    Ok((count, canon_len))
}

fn canonical_len(p: Profile, code: u32, ops: &[Operand<'_>]) -> usize {
    let head = opcode_len(code);
    if let Some(op) = gc::lookup(code) {
        return head
            + match op.shape {
                gc::Shape::None => 0,
                gc::Shape::Type => match ops[0] {
                    Operand::Index(x) => uleb_len(u64::from(x)),
                    _ => 0,
                },
                gc::Shape::Field | gc::Shape::Data | gc::Shape::Element | gc::Shape::Copy => {
                    match (ops[0], ops[1]) {
                        (Operand::Index(x), Operand::Index(y)) => {
                            uleb_len(u64::from(x)) + uleb_len(u64::from(y))
                        }
                        _ => 0,
                    }
                }
                gc::Shape::Fixed => match (ops[0], ops[1]) {
                    (Operand::Index(x), Operand::Imm(n)) => uleb_len(u64::from(x)) + uleb_len(n),
                    _ => 0,
                },
                gc::Shape::Heap => heap_op_len(ops[0]),
                gc::Shape::Branch => match ops[1] {
                    Operand::Depth(d) => {
                        1 + uleb_len(u64::from(d)) + heap_op_len(ops[2]) + heap_op_len(ops[3])
                    }
                    _ => 0,
                },
            };
    }
    if let Some(op) = atomic::lookup(code) {
        return head
            + if let Some(align) = op.align {
                match (ops[1], ops[2]) {
                    (Operand::Index(m), Operand::Imm(off)) => memarg_len(align, m, off),
                    _ => 0,
                }
            } else {
                1
            };
    }
    if let Some(op) = simd::lookup(code) {
        return head
            + match op.shape {
                simd::Shape::None => 0,
                simd::Shape::Vector | simd::Shape::Shuffle => 16,
                simd::Shape::Lane(_) => 1,
                simd::Shape::Memory { lanes, .. } => match (ops[0], ops[1], ops[2]) {
                    (Operand::Imm(a), Operand::Index(m), Operand::Imm(off)) => {
                        memarg_len(a as u8, m, off) + usize::from(lanes.is_some())
                    }
                    _ => 0,
                },
            };
    }
    head + match (code, ops) {
        (2..=4, [Operand::Signed(v)]) => sleb_len(*v),
        (2..=4, [Operand::Bytes(b)]) => reference::RefType::parse(p, b).map_or(b.len(), |ty| {
            1 + match ty.heap {
                reference::HeapType::Type(n) => sleb_len(i64::from(n)),
                _ => 1,
            }
        }),
        (0x0c | 0x0d | 0xd5 | 0xd6, [Operand::Depth(d)]) => uleb_len(u64::from(*d)),
        (
            0x08
            | 0x10
            | 0x12
            | 0x14
            | 0x15
            | 0x20..=0x26
            | 0x3f
            | 0x40
            | 0xd2
            | 0xfc09
            | 0xfc0b
            | 0xfc0d
            | 0xfc0f..=0xfc11,
            [Operand::Index(x)],
        ) => uleb_len(u64::from(*x)),
        (
            0x11 | 0x13 | 0xfc08 | 0xfc0a | 0xfc0c | 0xfc0e,
            [Operand::Index(x), Operand::Index(y)],
        ) => uleb_len(u64::from(*x)) + uleb_len(u64::from(*y)),
        (0x1c, [Operand::Bytes(b)]) => select_type_info(p, b).map_or(1 + b.len(), |(_, n)| 1 + n),
        (0x28..=0x3e, [Operand::Imm(a), Operand::Index(m), Operand::Imm(off)]) => {
            memarg_len(*a as u8, *m, *off)
        }
        (0x41 | 0x42, [Operand::Signed(v)]) => sleb_len(*v),
        (0x43, [_]) => 4,
        (0x44, [_]) => 8,
        (0xd0, [op]) => heap_op_len(*op),
        _ => 0,
    }
}

fn pack_operands(p: Profile, code: u32, ops: &[Operand<'_>]) -> Result<(u8, u8, [u8; 16])> {
    if name(code).is_none() {
        return Err(Error::Invalid);
    }
    if matches!(code, 0x0e | 0x1f) {
        return Err(Error::Unsupported);
    }
    let mut payload = [0u8; 16];
    if let Some(op) = gc::lookup(code) {
        return Ok(match op.immediate(ops)? {
            gc::Immediate::None => (KIND_NONE, 0, payload),
            gc::Immediate::Type(t) => {
                payload[..4].copy_from_slice(&t.to_le_bytes());
                (KIND_INDEX, 0, payload)
            }
            gc::Immediate::Field { ty: a, field: b }
            | gc::Immediate::Data { ty: a, data: b }
            | gc::Immediate::Element { ty: a, element: b }
            | gc::Immediate::Copy {
                destination: a,
                source: b,
            } => {
                payload[..4].copy_from_slice(&a.to_le_bytes());
                payload[4..8].copy_from_slice(&b.to_le_bytes());
                (KIND_INDEX2, 0, payload)
            }
            gc::Immediate::Fixed { ty, count } => {
                payload[..4].copy_from_slice(&ty.to_le_bytes());
                payload[4..8].copy_from_slice(&count.to_le_bytes());
                (KIND_FIXED, 0, payload)
            }
            gc::Immediate::Heap(h) => {
                let (is_idx, bytes) = pack_heap(h);
                if is_idx != 0 {
                    payload[..4].copy_from_slice(&bytes);
                } else {
                    payload[0] = bytes[0];
                }
                (KIND_HEAP, is_idx, payload)
            }
            gc::Immediate::Branch { depth, from, to } => {
                let flags = u8::from(from.nullable) | (u8::from(to.nullable) << 1);
                let (f_idx, f_bytes) = pack_heap(from.heap);
                let (t_idx, t_bytes) = pack_heap(to.heap);
                let extra = flags | (f_idx << 2) | (t_idx << 3);
                payload[..4].copy_from_slice(&depth.to_le_bytes());
                payload[4..8].copy_from_slice(&f_bytes);
                payload[8..12].copy_from_slice(&t_bytes);
                (KIND_GC_BRANCH, extra, payload)
            }
        });
    }
    if let Some(op) = atomic::lookup(code) {
        return Ok(match op.immediate(p, ops)? {
            atomic::Immediate::Fence => (KIND_NONE, 0, payload),
            atomic::Immediate::Memory { memory, offset } => {
                let align = op.align.ok_or(Error::Operand)?;
                payload[0] = align;
                payload[1..5].copy_from_slice(&memory.to_le_bytes());
                payload[5..13].copy_from_slice(&offset.to_le_bytes());
                (KIND_MEMARG, 0, payload)
            }
        });
    }
    if let Some(op) = simd::lookup(code) {
        return Ok(match op.immediate(p, ops)? {
            simd::Immediate::None => (KIND_NONE, 0, payload),
            simd::Immediate::Vector(v) | simd::Immediate::Shuffle(v) => (KIND_BYTES16, 0, *v),
            simd::Immediate::Lane(lane) => {
                payload[0] = lane;
                (KIND_LANE, 0, payload)
            }
            simd::Immediate::Memory {
                align,
                memory,
                offset,
                lane,
            } => {
                payload[0] = align;
                payload[1..5].copy_from_slice(&memory.to_le_bytes());
                payload[5..13].copy_from_slice(&offset.to_le_bytes());
                if let Some(l) = lane {
                    payload[13] = l;
                    (KIND_MEMARG_LANE, 0, payload)
                } else {
                    (KIND_MEMARG, 0, payload)
                }
            }
        });
    }
    Ok(match (code, ops) {
        (2..=4, [Operand::Signed(v)]) => {
            exception::check_block(Operand::Signed(*v), p)?;
            payload[..8].copy_from_slice(&v.to_le_bytes());
            (KIND_SIGNED, 0, payload)
        }
        (2..=4, [Operand::Bytes(b)]) => {
            exception::check_block(Operand::Bytes(b), p)?;
            if b.len() > MAX_INLINE_TYPE_LEN {
                return Err(Error::Unsupported);
            }
            payload[..b.len()].copy_from_slice(b);
            (KIND_BLOCK_BYTES, b.len() as u8, payload)
        }
        (0x0c | 0x0d | 0xd5 | 0xd6, [Operand::Depth(d)]) => {
            payload[..4].copy_from_slice(&d.to_le_bytes());
            (KIND_DEPTH, 0, payload)
        }
        (
            0x08
            | 0x10
            | 0x12
            | 0x14
            | 0x15
            | 0x20..=0x26
            | 0xd2
            | 0xfc09
            | 0xfc0d
            | 0xfc0f..=0xfc11,
            [Operand::Index(x)],
        ) => {
            payload[..4].copy_from_slice(&x.to_le_bytes());
            (KIND_INDEX, 0, payload)
        }
        (0x11 | 0x13, [Operand::Index(x), Operand::Index(y)]) => {
            payload[..4].copy_from_slice(&x.to_le_bytes());
            payload[4..8].copy_from_slice(&y.to_le_bytes());
            (KIND_INDEX2, 0, payload)
        }
        (0x1c, [Operand::Bytes(b)]) => {
            let (count, _) = select_type_info(p, b).map_err(|_| Error::Operand)?;
            if count != 1 || b.len() > MAX_INLINE_TYPE_LEN {
                return Err(Error::Unsupported);
            }
            payload[..b.len()].copy_from_slice(b);
            (KIND_SELECT_TYPE, b.len() as u8, payload)
        }
        (0x28..=0x3e, [Operand::Imm(a), Operand::Index(m), Operand::Imm(off)]) => {
            if *a >= 64 || (p.options & MEMORY64 == 0 && *off > u64::from(u32::MAX)) {
                return Err(Error::Range);
            }
            payload[0] = *a as u8;
            payload[1..5].copy_from_slice(&m.to_le_bytes());
            payload[5..13].copy_from_slice(&off.to_le_bytes());
            (KIND_MEMARG, 0, payload)
        }
        (0x3f | 0x40 | 0xfc0b, [Operand::Index(m)]) => {
            payload[..4].copy_from_slice(&m.to_le_bytes());
            (KIND_INDEX, 0, payload)
        }
        (0x41 | 0x42, [Operand::Signed(v)]) => {
            if code == 0x41 && i32::try_from(*v).is_err() {
                return Err(Error::Range);
            }
            payload[..8].copy_from_slice(&v.to_le_bytes());
            (KIND_SIGNED, 0, payload)
        }
        (0x43 | 0x44, [Operand::Imm(v)]) => {
            if code == 0x43 && *v > u64::from(u32::MAX) {
                return Err(Error::Range);
            }
            payload[..8].copy_from_slice(&v.to_le_bytes());
            (KIND_IMM, 0, payload)
        }
        (0xd0, [Operand::Index(n)]) => {
            payload[..4].copy_from_slice(&n.to_le_bytes());
            (KIND_HEAP, 1, payload)
        }
        (0xd0, [Operand::Imm(v)]) => {
            let b = u8::try_from(*v).map_err(|_| Error::Range)?;
            reference::HeapType::abstract_type(b).map_err(|_| Error::Operand)?;
            payload[0] = b;
            (KIND_HEAP, 0, payload)
        }
        (0xfc08 | 0xfc0a | 0xfc0c | 0xfc0e, [Operand::Index(x), Operand::Index(y)]) => {
            payload[..4].copy_from_slice(&x.to_le_bytes());
            payload[4..8].copy_from_slice(&y.to_le_bytes());
            (KIND_INDEX2, 0, payload)
        }
        (
            0
            | 1
            | 5
            | 10
            | 11
            | 15
            | 0x1a
            | 0x1b
            | 0x45..=0xc4
            | 0xd1
            | 0xd3
            | 0xd4
            | 0xfc00..=0xfc07,
            [],
        ) => (KIND_NONE, 0, payload),
        _ => return Err(Error::Operand),
    })
}

fn read_u32(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

fn read_u64(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        bytes[off],
        bytes[off + 1],
        bytes[off + 2],
        bytes[off + 3],
        bytes[off + 4],
        bytes[off + 5],
        bytes[off + 6],
        bytes[off + 7],
    ])
}

impl Inst {
    /// Validate and pack a fixed-shape [`Instruction`] into an owned 32-byte record.
    ///
    /// Preserves `available` for recognized operators outside `i.profile`.
    /// Returns [`Error::Unsupported`] for another target, `br_table`,
    /// `try_table`, and typed `select` with other than one value type.
    /// Works without the `encode` feature.
    pub fn from_instruction(i: &Instruction<'_>) -> Result<Self> {
        check(i.profile)?;
        if i.modifiers != 0 {
            return Err(Error::Invalid);
        }
        let ops = i.operands();
        if i.operands[ops.len()..].iter().any(|o| *o != Operand::None) {
            return Err(Error::Operand);
        }
        let (kind, extra, payload) = pack_operands(i.profile, i.code, ops)?;
        let rebuilt = instruction(i.profile, i.code, ops)?;
        if !i.available && rebuilt.available {
            return Err(Error::Profile);
        }
        let canon = canonical_len(i.profile, i.code, ops);
        let len = if !i.bytes.is_empty()
            && i.bytes.len() == i.advance as usize
            && i.bytes.len() >= canon
            && i.bytes.len() <= MAX_WIRE_LEN
        {
            i.bytes.len() as u8
        } else {
            0
        };
        let meta = profile_tag(i.profile)
            | (u16::from(rebuilt.available) << 10)
            | ((rebuilt.flow as u16) << 11);
        Ok(Self {
            ip: i.ip,
            payload,
            code: i.code,
            meta,
            len,
            aux: kind | (extra << 4),
        })
    }

    /// Return the instruction address.
    #[inline]
    pub const fn ip(&self) -> u64 {
        self.ip
    }

    /// Return the original encoded byte length, or `0` for constructed or detached records.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Return whether [`Self::len`] is zero (constructed or detached record).
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Return the encoded byte length, or the canonical length when detached.
    pub fn advance(&self) -> u64 {
        if self.len != 0 {
            u64::from(self.len)
        } else {
            let expanded = self.expand();
            canonical_len(expanded.profile, expanded.code, expanded.operands()) as u64
        }
    }

    /// Return the address immediately following this instruction.
    pub fn next_ip(&self) -> u64 {
        self.ip.wrapping_add(self.advance())
    }

    /// Return the full instruction ID in reading order, including any prefix.
    #[inline]
    pub const fn code(&self) -> u32 {
        self.code
    }

    /// Return the opcode byte offset (always `0` for WebAssembly).
    #[inline]
    pub const fn opcode_offset(&self) -> usize {
        0
    }

    /// Return the structural control-flow class.
    #[inline]
    pub const fn flow(&self) -> Flow {
        FLOWS[((self.meta >> 11) & 7) as usize]
    }

    /// Return whether this instruction is available under its profile.
    #[inline]
    pub const fn is_available(&self) -> bool {
        (self.meta & (1 << 10)) != 0
    }

    /// Return the modifier mask (always `0` for WebAssembly).
    #[inline]
    pub const fn modifiers(&self) -> u64 {
        0
    }

    /// Return the instruction's profile.
    #[inline]
    pub const fn profile(&self) -> Profile {
        profile_from_tag(self.meta & 0x03ff)
    }

    /// Return the mnemonic for this instruction's opcode.
    #[inline]
    pub fn mnemonic(&self) -> &'static str {
        name(self.code).unwrap_or("")
    }

    /// Return the number of explicit operands (`0..=4`).
    #[inline]
    pub const fn operand_count(&self) -> usize {
        match self.aux & 0x0f {
            KIND_NONE => 0,
            KIND_INDEX2 | KIND_FIXED => 2,
            KIND_MEMARG => 3,
            KIND_GC_BRANCH | KIND_MEMARG_LANE => 4,
            _ => 1,
        }
    }

    /// Return operand slot `n`, borrowing inline byte payloads from `self`.
    pub fn operand<'a>(&'a self, n: usize) -> Operand<'a> {
        if n < 5 {
            self.operands()[n]
        } else {
            Operand::None
        }
    }

    /// Return the five-slot operand array, borrowing inline byte payloads from `self`.
    pub fn operands<'a>(&'a self) -> [Operand<'a>; 5] {
        let mut ops = [Operand::None; 5];
        let kind = self.aux & 0x0f;
        let extra = self.aux >> 4;
        match kind {
            KIND_NONE => {}
            KIND_SIGNED => ops[0] = Operand::Signed(read_u64(&self.payload, 0) as i64),
            KIND_IMM => ops[0] = Operand::Imm(read_u64(&self.payload, 0)),
            KIND_DEPTH => ops[0] = Operand::Depth(read_u32(&self.payload, 0)),
            KIND_INDEX => ops[0] = Operand::Index(read_u32(&self.payload, 0)),
            KIND_INDEX2 => {
                ops[0] = Operand::Index(read_u32(&self.payload, 0));
                ops[1] = Operand::Index(read_u32(&self.payload, 4));
            }
            KIND_FIXED => {
                ops[0] = Operand::Index(read_u32(&self.payload, 0));
                ops[1] = Operand::Imm(u64::from(read_u32(&self.payload, 4)));
            }
            KIND_HEAP => {
                ops[0] = if extra != 0 {
                    Operand::Index(read_u32(&self.payload, 0))
                } else {
                    Operand::Imm(u64::from(self.payload[0]))
                };
            }
            KIND_GC_BRANCH => {
                ops[0] = Operand::Imm(u64::from(extra & 3));
                ops[1] = Operand::Depth(read_u32(&self.payload, 0));
                ops[2] = if extra & 4 != 0 {
                    Operand::Index(read_u32(&self.payload, 4))
                } else {
                    Operand::Imm(u64::from(self.payload[4]))
                };
                ops[3] = if extra & 8 != 0 {
                    Operand::Index(read_u32(&self.payload, 8))
                } else {
                    Operand::Imm(u64::from(self.payload[8]))
                };
            }
            KIND_LANE => ops[0] = Operand::Imm(u64::from(self.payload[0])),
            KIND_MEMARG | KIND_MEMARG_LANE => {
                ops[0] = Operand::Imm(u64::from(self.payload[0]));
                ops[1] = Operand::Index(read_u32(&self.payload, 1));
                ops[2] = Operand::Imm(read_u64(&self.payload, 5));
                if kind == KIND_MEMARG_LANE {
                    ops[3] = Operand::Imm(u64::from(self.payload[13]));
                }
            }
            KIND_BYTES16 => ops[0] = Operand::Bytes(&self.payload),
            KIND_BLOCK_BYTES | KIND_SELECT_TYPE => {
                ops[0] = Operand::Bytes(&self.payload[..usize::from(extra)]);
            }
            _ => unreachable!("validated Inst kind"),
        }
        ops
    }

    /// Pack this record into four `u64` words for storage or FFI exchange.
    ///
    /// [`Self::from_bits`] validates every bit and field before restoring it.
    pub const fn to_bits(&self) -> [u64; 4] {
        let p = &self.payload;
        let lo = u64::from_le_bytes([p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]]);
        let hi = u64::from_le_bytes([p[8], p[9], p[10], p[11], p[12], p[13], p[14], p[15]]);
        let meta = self.code as u64
            | (self.meta as u64) << 32
            | (self.len as u64) << 48
            | (self.aux as u64) << 56;
        [self.ip, lo, hi, meta]
    }

    /// Validate and restore a record produced by [`Self::to_bits`].
    ///
    /// Returns `None` if any unused bit or trailing payload byte is nonzero or
    /// any field violates profile, opcode, flow, availability, length, or
    /// operand invariants. Works without the `encode` feature.
    pub fn from_bits(words: [u64; 4]) -> Option<Self> {
        let ip = words[0];
        let lo = words[1].to_le_bytes();
        let hi = words[2].to_le_bytes();
        let mut payload = [0u8; 16];
        payload[..8].copy_from_slice(&lo);
        payload[8..].copy_from_slice(&hi);
        let code = words[3] as u32;
        let meta = (words[3] >> 32) as u16;
        let len = (words[3] >> 48) as u8;
        let aux = (words[3] >> 56) as u8;
        if meta >> 14 != 0 {
            return None;
        }
        let p = profile_from_tag(meta & 0x03ff);
        check(p).ok()?;
        let kind = aux & 0x0f;
        let extra = aux >> 4;
        if kind > KIND_SELECT_TYPE {
            return None;
        }
        let zero_from = match kind {
            KIND_NONE if extra == 0 => 0,
            KIND_SIGNED | KIND_IMM | KIND_INDEX2 | KIND_FIXED if extra == 0 => 8,
            KIND_DEPTH | KIND_INDEX if extra == 0 => 4,
            KIND_HEAP if extra == 0 => 1,
            KIND_HEAP if extra == 1 => 4,
            KIND_GC_BRANCH => {
                let f_idx = extra & 4 != 0;
                let t_idx = extra & 8 != 0;
                unpack_heap_slot(f_idx, payload[4..8].try_into().ok()?)?;
                unpack_heap_slot(t_idx, payload[8..12].try_into().ok()?)?;
                12
            }
            KIND_LANE if extra == 0 => 1,
            KIND_MEMARG if extra == 0 => 13,
            KIND_MEMARG_LANE if extra == 0 => 14,
            KIND_BYTES16 if extra == 0 => 16,
            KIND_BLOCK_BYTES | KIND_SELECT_TYPE
                if (1..=MAX_INLINE_TYPE_LEN as u8).contains(&extra) =>
            {
                usize::from(extra)
            }
            _ => return None,
        };
        if payload[zero_from..].iter().any(|&b| b != 0) {
            return None;
        }
        let candidate = Self {
            ip,
            payload,
            code,
            meta,
            len,
            aux,
        };
        let all_ops = candidate.operands();
        let count = candidate.operand_count();
        let ops = &all_ops[..count];
        let (expected_kind, expected_extra, expected_payload) = pack_operands(p, code, ops).ok()?;
        if expected_kind != kind || expected_extra != extra || expected_payload != payload {
            return None;
        }
        let rebuilt = instruction(p, code, ops).ok()?;
        let flow_bits = (meta >> 11) & 7;
        let avail = (meta & (1 << 10)) != 0;
        if flow_bits != rebuilt.flow as u16 || avail != rebuilt.available {
            return None;
        }
        let canon = canonical_len(p, code, ops);
        if len != 0 && (usize::from(len) > MAX_WIRE_LEN || usize::from(len) < canon) {
            return None;
        }
        Some(candidate)
    }

    /// Expand this owned record into an [`Instruction`] borrowing inline byte
    /// payloads from `self`.
    ///
    /// Unlike [`Self::to_instruction`], this always preserves `v128.const`,
    /// `i8x16.shuffle`, single-type `select`, and explicit block reference
    /// operands without needing source bytes. `bytes` is empty and `advance`
    /// equals [`Self::advance`].
    pub fn expand<'a>(&'a self) -> Instruction<'a> {
        let p = self.profile();
        let ops = self.operands();
        let count = self.operand_count();
        let mut i = instruction(p, self.code, &ops[..count])
            .expect("validated owned WebAssembly instruction");
        i.ip = self.ip;
        i.bytes = &[];
        i.advance = if self.len != 0 {
            u64::from(self.len)
        } else {
            canonical_len(p, self.code, &ops[..count]) as u64
        };
        i
    }

    /// Compute the stack and operand effects of this owned record.
    #[cfg(feature = "info")]
    #[inline]
    pub fn effects(&self) -> Effects {
        effects_inst(self)
    }

    /// Expand this owned record into an [`Instruction`] borrowing `source`.
    ///
    /// When `self.len()` is nonzero and `source` starts with matching wire
    /// bytes, the full borrowed record (including `bytes` and any inline byte
    /// operand) is returned. Otherwise non-byte operands are populated with an
    /// empty `bytes` span; use [`Self::expand`] to preserve byte operands
    /// without a source slice.
    pub fn to_instruction<'a>(&self, profile: Profile, source: &'a [u8]) -> Instruction<'a> {
        let len = self.len as usize;
        let own_ops = self.operands();
        if len != 0
            && source.len() >= len
            && let Ok((decoded, _)) =
                decode(profile, &source[..len], self.ip, State::default(), true)
            && decoded.code == self.code
            && decoded.bytes.len() == len
            && decoded.operands == own_ops
        {
            return decoded;
        }
        let kind = self.aux & 0x0f;
        if !matches!(kind, KIND_BYTES16 | KIND_BLOCK_BYTES | KIND_SELECT_TYPE) {
            let mut static_ops = [Operand::<'static>::None; 5];
            let count = self.operand_count();
            for (dst, src) in static_ops[..count].iter_mut().zip(&own_ops[..count]) {
                *dst = match *src {
                    Operand::Reg(r) => Operand::Reg(r),
                    Operand::Imm(v) => Operand::Imm(v),
                    Operand::Signed(v) => Operand::Signed(v),
                    Operand::Target(t) => Operand::Target(t),
                    Operand::Mem(m) => Operand::Mem(m),
                    Operand::Index(x) => Operand::Index(x),
                    Operand::Depth(d) => Operand::Depth(d),
                    Operand::None | Operand::Bytes(_) => Operand::None,
                };
            }
            if let Ok(mut i) = instruction(profile, self.code, &static_ops[..count]) {
                i.ip = self.ip;
                i.bytes = &[];
                i.advance = if self.len != 0 {
                    u64::from(self.len)
                } else {
                    canonical_len(profile, self.code, &static_ops[..count]) as u64
                };
                return i;
            }
        }
        let expanded = self.expand();
        let mut i = Instruction::new(profile, self.ip, &[], self.code, expanded.mnemonic);
        i.advance = expanded.advance;
        i.flow = expanded.flow;
        i.available = expanded.available;
        #[cfg(feature = "info")]
        {
            i.effects = expanded.effects;
        }
        i
    }
}

/// Compute the stack and operand effects of an owned [`Inst`].
#[cfg(feature = "info")]
pub fn effects_inst(inst: &Inst) -> Effects {
    inst.expand().effects
}

pub(crate) fn decode_inst_checked(p: Profile, b: &[u8], ip: u64, f: bool) -> Result<Inst> {
    let mut r = Read { b, pos: 0, last: f };
    let op = r.byte()?;
    if matches!(op, 0x0e | 0x1c | 0x1f | 0xfb | 0xfe)
        || (matches!(op, 2..=4)
            && matches!(b.get(r.pos), Some(0x63 | 0x64))
            && p.options & (EXCEPTIONS | FUNCTION_REFERENCES) != 0)
    {
        let (i, _) = decode(p, b, ip, State::default(), f)?;
        return Inst::from_instruction(&i);
    }
    let multi = p.options & MULTI_MEMORY != 0;
    let mut payload = [0u8; 16];
    let (code, avail, flow, kind, extra) = match op {
        0xfc => {
            let sub = r.index()?;
            if sub > 17 {
                return Err(Error::Unsupported);
            }
            let code = 0xfc00 + sub;
            let (kind, extra) = match sub {
                0x00..=0x07 => (KIND_NONE, 0),
                0x09 | 0x0d | 0x0f..=0x11 => {
                    payload[..4].copy_from_slice(&r.index()?.to_le_bytes());
                    (KIND_INDEX, 0)
                }
                0x0b => {
                    payload[..4].copy_from_slice(&r.reserved(multi)?.to_le_bytes());
                    (KIND_INDEX, 0)
                }
                _ => {
                    let x = r.reserved(code != 0xfc0a || multi)?;
                    let y = r.reserved(code >= 0xfc0c || multi)?;
                    payload[..4].copy_from_slice(&x.to_le_bytes());
                    payload[4..8].copy_from_slice(&y.to_le_bytes());
                    (KIND_INDEX2, 0)
                }
            };
            (code, p.mode > 1, Flow::Next, kind, extra)
        }
        0xfd => {
            let sub = r.index()?;
            let code = simd::code(sub).ok_or(Error::Unsupported)?;
            let desc = simd::operator(sub).ok_or(Error::Unsupported)?;
            let (kind, extra) = match desc.shape {
                simd::Shape::None => (KIND_NONE, 0),
                simd::Shape::Lane(lanes) => {
                    let v = r.byte()?;
                    if v >= lanes {
                        return Err(Error::Invalid);
                    }
                    payload[0] = v;
                    (KIND_LANE, 0)
                }
                simd::Shape::Vector => {
                    payload.copy_from_slice(r.take(16)?);
                    (KIND_BYTES16, 0)
                }
                simd::Shape::Shuffle => {
                    let lanes = r.take(16)?;
                    if lanes.iter().any(|&v| v >= 32) {
                        return Err(Error::Invalid);
                    }
                    payload.copy_from_slice(lanes);
                    (KIND_BYTES16, 0)
                }
                simd::Shape::Memory { max_align, lanes } => {
                    let (align, memory, offset) = r.memarg_raw(p, max_align)?;
                    payload[0] = align;
                    payload[1..5].copy_from_slice(&memory.to_le_bytes());
                    payload[5..13].copy_from_slice(&offset.to_le_bytes());
                    if let Some(n) = lanes {
                        let v = r.byte()?;
                        if v >= n {
                            return Err(Error::Invalid);
                        }
                        payload[13] = v;
                        (KIND_MEMARG_LANE, 0)
                    } else {
                        (KIND_MEMARG, 0)
                    }
                }
            };
            let avail = p.mode > 1 && (sub < 0x100 || p.options & RELAXED_SIMD != 0);
            (code, avail, Flow::Next, kind, extra)
        }
        _ => {
            if SINGLE_NAMES[op as usize].is_empty() {
                return Err(Error::Unsupported);
            }
            let mut avail = supported_single(op, p);
            let flow = SINGLE_FLOW[op as usize];
            let (kind, extra) = match op {
                2..=4 => {
                    let t = r.leb(33, true)? as i64;
                    if !block_type(t, p) || t < 0 && r.pos != 2 {
                        return Err(Error::Invalid);
                    }
                    payload[..8].copy_from_slice(&t.to_le_bytes());
                    (KIND_SIGNED, 0)
                }
                0xc | 0xd | 0xd5 | 0xd6 => {
                    payload[..4].copy_from_slice(&r.index()?.to_le_bytes());
                    (KIND_DEPTH, 0)
                }
                8 | 0x10 | 0x12 | 0x14 | 0x15 | 0x20..=0x26 | 0xd2 => {
                    payload[..4].copy_from_slice(&r.index()?.to_le_bytes());
                    (KIND_INDEX, 0)
                }
                0x11 | 0x13 => {
                    let x = r.index()?;
                    let y = r.reserved(op == 0x13 || p.mode > 1)?;
                    payload[..4].copy_from_slice(&x.to_le_bytes());
                    payload[4..8].copy_from_slice(&y.to_le_bytes());
                    (KIND_INDEX2, 0)
                }
                0x28..=0x3e => {
                    let (align, memory, offset) = r.memarg_raw(p, 63)?;
                    payload[0] = align;
                    payload[1..5].copy_from_slice(&memory.to_le_bytes());
                    payload[5..13].copy_from_slice(&offset.to_le_bytes());
                    (KIND_MEMARG, 0)
                }
                0x3f | 0x40 => {
                    payload[..4].copy_from_slice(&r.reserved(multi)?.to_le_bytes());
                    (KIND_INDEX, 0)
                }
                0x41 => {
                    let v = r.leb(32, true)? as i64;
                    payload[..8].copy_from_slice(&v.to_le_bytes());
                    (KIND_SIGNED, 0)
                }
                0x42 => {
                    let v = r.leb(64, true)? as i64;
                    payload[..8].copy_from_slice(&v.to_le_bytes());
                    (KIND_SIGNED, 0)
                }
                0x43 => {
                    payload[..4].copy_from_slice(r.take(4)?);
                    (KIND_IMM, 0)
                }
                0x44 => {
                    payload[..8].copy_from_slice(r.take(8)?);
                    (KIND_IMM, 0)
                }
                0xd0 => {
                    let heap = reference::HeapType::read(&mut r)?;
                    avail &= heap.enabled(p);
                    let (is_idx, bytes) = pack_heap(heap);
                    if is_idx != 0 {
                        payload[..4].copy_from_slice(&bytes);
                    } else {
                        payload[0] = bytes[0];
                    }
                    (KIND_HEAP, is_idx)
                }
                _ => (KIND_NONE, 0),
            };
            (u32::from(op), avail, flow, kind, extra)
        }
    };
    let len = if r.pos <= MAX_WIRE_LEN {
        r.pos as u8
    } else {
        0
    };
    let meta = profile_tag(p) | (u16::from(avail) << 10) | ((flow as u16) << 11);
    Ok(Inst {
        ip,
        payload,
        code,
        meta,
        len,
        aux: kind | (extra << 4),
    })
}

/// Format an owned [`Inst`] directly from its packed fields without source bytes.
#[cfg(feature = "format")]
pub fn format_inst(inst: &Inst, out: &mut dyn core::fmt::Write) -> core::fmt::Result {
    let kind = inst.aux & 0x0f;
    let code = inst.code;
    let mnem = name(code).ok_or(core::fmt::Error)?;
    if kind == KIND_NONE {
        return out.write_str(mnem);
    }
    let mut buf = crate::StackBuf::<128>::new(out);
    match kind {
        KIND_DEPTH | KIND_INDEX => {
            buf.push_str(mnem)?;
            buf.push_byte(b' ')?;
            buf.push_u64_dec(u64::from(read_u32(&inst.payload, 0)))?;
        }
        KIND_INDEX2 | KIND_FIXED => {
            buf.push_str(mnem)?;
            buf.push_byte(b' ')?;
            buf.push_u64_dec(u64::from(read_u32(&inst.payload, 0)))?;
            buf.push_byte(b' ')?;
            buf.push_u64_dec(u64::from(read_u32(&inst.payload, 4)))?;
        }
        KIND_LANE => {
            buf.push_str(mnem)?;
            buf.push_byte(b' ')?;
            buf.push_u64_dec(u64::from(inst.payload[0]))?;
        }
        KIND_IMM => {
            buf.push_str(mnem)?;
            buf.push_byte(b' ')?;
            buf.push_u64_hex(read_u64(&inst.payload, 0))?;
        }
        KIND_SIGNED => {
            let v = read_u64(&inst.payload, 0) as i64;
            if matches!(code, 2..=4)
                && inst.profile().options & FUNCTION_REFERENCES != 0
                && matches!(v, -64..=-1)
                && matches!(128 + v, 0x69..=0x74)
            {
                crate::render(
                    &inst.expand(),
                    &mut varcha_core::printing::Printer::plain(&mut buf, Syntax::Default),
                )?;
            } else {
                buf.push_str(mnem)?;
                buf.push_byte(b' ')?;
                buf.push_i64_dec(v)?;
            }
        }
        KIND_MEMARG | KIND_MEMARG_LANE => {
            let align = inst.payload[0];
            let memory = read_u32(&inst.payload, 1);
            let offset = read_u64(&inst.payload, 5);
            buf.push_str(mnem)?;
            if code < 0x100 {
                buf.push_byte(b' ')?;
                buf.push_u64_hex(u64::from(align))?;
                buf.push_byte(b' ')?;
                buf.push_u64_dec(u64::from(memory))?;
                buf.push_byte(b' ')?;
                buf.push_u64_hex(offset)?;
            } else {
                crate::push_memarg(&mut buf, align, memory, offset)?;
                if kind == KIND_MEMARG_LANE {
                    buf.push_byte(b' ')?;
                    buf.push_u64_dec(u64::from(inst.payload[13]))?;
                }
            }
        }
        KIND_BYTES16 => {
            buf.push_str(mnem)?;
            if code == 0xfd0c {
                buf.push_str(" i8x16")?;
                for &b in &inst.payload {
                    buf.push_byte(b' ')?;
                    crate::push_u8_hex2(&mut buf, b)?;
                }
            } else {
                for &b in &inst.payload {
                    buf.push_byte(b' ')?;
                    buf.push_u64_dec(u64::from(b))?;
                }
            }
        }
        _ => {
            crate::render(
                &inst.expand(),
                &mut varcha_core::printing::Printer::plain(&mut buf, Syntax::Default),
            )?;
        }
    }
    buf.finish()
}

/// Encode an owned [`Inst`] directly from its packed fields without source bytes.
///
/// Returns [`Error::Capacity`] with the required byte count when `out` is too
/// small, and [`Error::Profile`] when the instruction is unavailable under its
/// profile.
#[cfg(feature = "encode")]
pub fn encode_inst(inst: &Inst, ip: u64, out: &mut [u8]) -> Result<usize> {
    crate::encode(&inst.expand(), ip, out)
}

impl PackedRecord for Inst {
    const TARGET: Target = Target::Wasm;

    #[inline]
    fn from_instruction(inst: &Instruction<'_>) -> Result<Self> {
        Self::from_instruction(inst)
    }

    #[inline]
    fn ip(&self) -> u64 {
        self.ip()
    }

    #[inline]
    fn len(&self) -> usize {
        self.len()
    }

    #[inline]
    fn advance(&self) -> u64 {
        self.advance()
    }

    #[inline]
    fn next_ip(&self) -> u64 {
        self.next_ip()
    }

    #[inline]
    fn code(&self) -> u32 {
        self.code()
    }

    #[inline]
    fn modifiers(&self) -> u64 {
        self.modifiers()
    }

    #[inline]
    fn flow(&self) -> Flow {
        self.flow()
    }

    #[inline]
    fn is_available(&self) -> bool {
        self.is_available()
    }

    #[inline]
    fn mnemonic(&self) -> &'static str {
        self.mnemonic()
    }

    #[inline]
    fn operand_count(&self) -> usize {
        self.operand_count()
    }

    #[inline]
    fn operand(&self, index: usize) -> Operand<'_> {
        self.operand(index)
    }

    #[inline]
    fn operands(&self) -> [Operand<'_>; 5] {
        self.operands()
    }

    #[inline]
    fn to_instruction<'a>(&self, profile: Profile, source: &'a [u8]) -> Instruction<'a> {
        self.to_instruction(profile, source)
    }

    #[inline]
    fn effects(&self, profile: Profile) -> Result<Effects> {
        if profile != self.profile() {
            return Err(Error::Profile);
        }
        Ok(self.expand().effects)
    }

    #[cfg(feature = "format")]
    #[inline]
    fn format_record(
        &self,
        profile: Profile,
        _source: &[u8],
        syntax: Syntax,
        out: &mut dyn core::fmt::Write,
    ) -> core::fmt::Result {
        if profile != self.profile() || syntax != Syntax::Default {
            return Err(core::fmt::Error);
        }
        format_inst(self, out)
    }
}

#[cfg(feature = "encode")]
impl EncodeRecord for Inst {
    #[inline]
    fn encode_record(&self, profile: Profile, ip: u64, out: &mut [u8]) -> Result<usize> {
        if profile != self.profile() || !self.is_available() {
            return Err(Error::Profile);
        }
        encode_inst(self, ip, out)
    }
}
