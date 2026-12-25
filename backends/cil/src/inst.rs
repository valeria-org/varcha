//! Owned 32-byte CIL instruction records.
//!
//! [`Inst`] packs every non-`switch` ECMA-335 and Mono instruction, including
//! grouped prefixes in exact wire order and any `constrained.` metadata token,
//! without borrowing source bytes.
#[cfg(feature = "info")]
use crate::read_mask;
use crate::{
    DEFAULT, RAW_PREFIXES, check, check_prefixes, construct, dialect, encode_scalar, flow_of,
    header, lookup, metadata, prefix, profile_from_tag, profile_tag, width,
};
#[cfg(feature = "encode")]
use varcha_core::EncodeRecord;
#[cfg(feature = "format")]
use varcha_core::Syntax;
use varcha_core::{
    Effects, Error, Flow, Instruction, Operand, PackedRecord, Profile, Result, Target,
};

const OP_NONE: u8 = 0;
const OP_SIGNED: u8 = 1;
const OP_IMM: u8 = 2;
const OP_INDEX: u8 = 3;
const OP_TARGET: u8 = 4;

const PRE_UNALIGNED: u32 = 1;
const PRE_VOLATILE: u32 = 2;
const PRE_TAIL: u32 = 3;
const PRE_CONSTRAINED: u32 = 4;
const PRE_NO: u32 = 5;
const PRE_READONLY: u32 = 6;

const ALIGN_SHIFT: u32 = 18;
const NO_SHIFT: u32 = 21;
const LEN_SHIFT: u32 = 24;
const LEN_MASK: u32 = 0x3f;

/// An owned 32-byte record for any non-`switch` CIL or Mono instruction.
///
/// Grouped prefixes are stored in exact wire order inside `prefixes` together
/// with any `unaligned.` value, `no.` mask, and `constrained.` type token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inst {
    ip: u64,
    operand: u64,
    constrained: u32,
    // Bits 0..18: up to six 3-bit prefix tags in wire order (1..=6).
    // Bits 18..21: unaligned. value (1, 2, or 4).
    // Bits 21..24: no. check-omission mask (1..=7).
    // Bits 24..30: exact encoded byte length (1..=28) for const advance().
    prefixes: u32,
    code: u16,
    len: u8,
    opcode_offset: u8,
    flow: Flow,
    tag: u8,
    op_kind: u8,
    available: bool,
}

const _: () = assert!(core::mem::size_of::<Inst>() == 32);

#[cold]
#[inline(never)]
fn pack_prefixes(mut pre: &[u8]) -> Result<(u32, u32)> {
    let mut bits = 0u32;
    let mut constrained = 0u32;
    let mut slot = 0u32;
    while !pre.is_empty() {
        if slot >= 6 {
            return Err(Error::Invalid);
        }
        let (op, n) = header(DEFAULT, pre, true)?;
        let kind = match op {
            0xfe12 => {
                bits |= u32::from(pre[2]) << ALIGN_SHIFT;
                PRE_UNALIGNED
            }
            0xfe13 => PRE_VOLATILE,
            0xfe14 => PRE_TAIL,
            0xfe16 => {
                let raw: [u8; 4] = pre[2..n].try_into().map_err(|_| Error::Invalid)?;
                constrained = u32::from_le_bytes(raw);
                PRE_CONSTRAINED
            }
            0xfe19 => {
                bits |= u32::from(pre[2]) << NO_SHIFT;
                PRE_NO
            }
            0xfe1e => PRE_READONLY,
            _ => return Err(Error::Invalid),
        };
        bits |= kind << (slot * 3);
        slot += 1;
        pre = &pre[n..];
    }
    Ok((bits, constrained))
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn pack_decoded(
    tag: u8,
    flow: Flow,
    ip: u64,
    pre: &[u8],
    len: usize,
    c: u32,
    w: usize,
    value: u64,
) -> Result<Inst> {
    let (mut prefixes, constrained) = if pre.is_empty() {
        (0, 0)
    } else {
        pack_prefixes(pre)?
    };
    let byte_len = u8::try_from(len).map_err(|_| Error::Overflow)?;
    prefixes |= u32::from(byte_len) << LEN_SHIFT;
    let (op_kind, operand) = match c {
        0x2b..=0x37 | 0xde => (
            OP_TARGET,
            ip.wrapping_add(len as u64)
                .wrapping_add_signed(value as i8 as i64),
        ),
        0x38..=0x44 | 0xdd => (
            OP_TARGET,
            ip.wrapping_add(len as u64)
                .wrapping_add_signed(value as i32 as i64),
        ),
        0x1f => (OP_SIGNED, (value as i8 as i64) as u64),
        0x20 => (OP_SIGNED, (value as i32 as i64) as u64),
        0x21 => (OP_SIGNED, value),
        0x22 | 0x23 | 0xfe12 | 0xfe19 => (OP_IMM, value),
        0xf000..=0xf0ff if w == 1 => (OP_IMM, value),
        _ if w != 0 => (OP_INDEX, value as u32 as u64),
        _ => (OP_NONE, 0),
    };
    Ok(Inst {
        ip,
        operand,
        constrained,
        prefixes,
        code: c as u16,
        len: byte_len,
        opcode_offset: pre.len() as u8,
        flow,
        tag,
        op_kind,
        available: true,
    })
}

impl Inst {
    /// Validate and pack a non-`switch` [`Instruction`] into an owned 32-byte record.
    ///
    /// Returns [`Error::Profile`] if `i.available` is `false` or the profile is
    /// invalid, and [`Error::Unsupported`] for `switch` (`0x45`). Works without
    /// the `encode` feature.
    pub fn from_instruction(i: &Instruction<'_>) -> Result<Self> {
        if !i.available {
            return Err(Error::Profile);
        }
        check(i.profile)?;
        let c = i.code;
        dialect(i.profile, c)?;
        if lookup(i.profile, c).is_none()
            || i.modifiers != 0
            || (prefix(c) && i.profile.options & RAW_PREFIXES == 0)
        {
            return Err(Error::Invalid);
        }
        if c == 0x45 {
            return Err(Error::Unsupported);
        }
        let w = width(i.profile, c);
        let prefix_slot = usize::from(w != 0);
        let pre = metadata::prefixes(i)?;
        if i.operands[prefix_slot + 1..]
            .iter()
            .any(|o| *o != Operand::None)
        {
            return Err(Error::Operand);
        }
        let op = if w == 0 { Operand::None } else { i.operands[0] };
        let (op_kind, operand) = match (c, op) {
            (0x2b..=0x44 | 0xdd | 0xde, Operand::Target(t)) => (OP_TARGET, t),
            _ => {
                encode_scalar(c, w, op)?;
                match op {
                    Operand::None => (OP_NONE, 0),
                    Operand::Signed(v) => (OP_SIGNED, v as u64),
                    Operand::Imm(v) => (OP_IMM, v),
                    Operand::Index(v) => (OP_INDEX, u64::from(v)),
                    Operand::Target(t) => (OP_TARGET, t),
                    _ => return Err(Error::Operand),
                }
            }
        };
        let (mut prefixes, constrained) = pack_prefixes(pre)?;
        let exact_len = pre.len() + 1 + usize::from(c > 255) + w;
        let encoded_len = u8::try_from(exact_len).map_err(|_| Error::Overflow)?;
        if u32::from(encoded_len) > LEN_MASK {
            return Err(Error::Overflow);
        }
        prefixes |= u32::from(encoded_len) << LEN_SHIFT;
        let len = if !i.bytes.is_empty()
            && i.bytes.len() == i.advance as usize
            && i.bytes.len() == exact_len
        {
            encoded_len
        } else {
            0
        };
        Ok(Inst {
            ip: i.ip,
            operand,
            constrained,
            prefixes,
            code: c as u16,
            len,
            opcode_offset: pre.len() as u8,
            flow: flow_of(i.profile, c),
            tag: profile_tag(i.profile),
            op_kind,
            available: true,
        })
    }

    /// Return the instruction address.
    #[inline]
    pub const fn ip(&self) -> u64 {
        self.ip
    }

    /// Return the original encoded byte length, or `0` for constructed or edited records.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Return whether [`Self::len`] is zero (constructed or detached record).
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Return the exact encoded byte length of this instruction.
    #[inline]
    pub const fn advance(&self) -> u64 {
        if self.len != 0 {
            self.len as u64
        } else {
            ((self.prefixes >> LEN_SHIFT) & LEN_MASK) as u64
        }
    }

    /// Return the address immediately following this instruction.
    #[inline]
    pub const fn next_ip(&self) -> u64 {
        self.ip.wrapping_add(self.advance())
    }

    /// Return the number of explicit non-prefix operands (`0` or `1`).
    #[inline]
    pub const fn operand_count(&self) -> usize {
        (self.op_kind != OP_NONE) as usize
    }

    /// Pack this record into four `u64` words for storage or FFI exchange.
    /// [`Self::from_bits`] validates every field and restores it.
    pub const fn to_bits(&self) -> [u64; 4] {
        [
            self.ip,
            self.operand,
            self.constrained as u64 | (self.prefixes as u64) << 32,
            self.code as u64
                | (self.len as u64) << 16
                | (self.opcode_offset as u64) << 24
                | (self.flow as u64) << 32
                | (self.tag as u64) << 40
                | (self.op_kind as u64) << 48
                | (self.available as u64) << 56,
        ]
    }

    /// Validate and restore a record produced by [`Self::to_bits`].
    ///
    /// Returns `None` if any unused bit is set or any field violates the CIL
    /// profile, opcode, prefix, length, flow, or operand invariants. Works
    /// without the `encode` feature.
    pub fn from_bits(words: [u64; 4]) -> Option<Self> {
        let ip = words[0];
        let operand = words[1];
        let constrained = words[2] as u32;
        let prefixes = (words[2] >> 32) as u32;
        let meta = words[3];
        if meta >> 56 != 1 || prefixes >> 30 != 0 {
            return None;
        }
        let code = meta as u16;
        let len = (meta >> 16) as u8;
        let opcode_offset = (meta >> 24) as u8;
        let flow_byte = (meta >> 32) as u8;
        let tag = (meta >> 40) as u8;
        let op_kind = (meta >> 48) as u8;
        if (tag & 0x0f) > 8 || (tag >> 6) != 0 || op_kind > OP_TARGET {
            return None;
        }
        let p = profile_from_tag(tag);
        check(p).ok()?;
        let c = u32::from(code);
        if c == 0x45 {
            return None;
        }
        dialect(p, c).ok()?;
        lookup(p, c)?;
        if prefix(c) && p.options & RAW_PREFIXES == 0 {
            return None;
        }
        let flow = flow_of(p, c);
        if flow as u8 != flow_byte {
            return None;
        }
        let align = ((prefixes >> ALIGN_SHIFT) & 7) as u8;
        let checks = ((prefixes >> NO_SHIFT) & 7) as u8;
        let mut seen_zero = false;
        let mut has_align = false;
        let mut has_no = false;
        let mut has_constrained = false;
        let mut pre = [0u8; 20];
        let mut pre_len = 0usize;
        for idx in 0..6 {
            let kind = (prefixes >> (idx * 3)) & 7;
            if kind == 0 {
                seen_zero = true;
                continue;
            }
            if seen_zero || kind > PRE_READONLY {
                return None;
            }
            match kind {
                PRE_UNALIGNED => {
                    if has_align || !matches!(align, 1 | 2 | 4) || pre_len + 3 > pre.len() {
                        return None;
                    }
                    has_align = true;
                    pre[pre_len..pre_len + 3].copy_from_slice(&[0xfe, 0x12, align]);
                    pre_len += 3;
                }
                PRE_VOLATILE => {
                    if pre_len + 2 > pre.len() {
                        return None;
                    }
                    pre[pre_len..pre_len + 2].copy_from_slice(&[0xfe, 0x13]);
                    pre_len += 2;
                }
                PRE_TAIL => {
                    if pre_len + 2 > pre.len() {
                        return None;
                    }
                    pre[pre_len..pre_len + 2].copy_from_slice(&[0xfe, 0x14]);
                    pre_len += 2;
                }
                PRE_CONSTRAINED => {
                    if has_constrained || pre_len + 6 > pre.len() {
                        return None;
                    }
                    has_constrained = true;
                    pre[pre_len..pre_len + 2].copy_from_slice(&[0xfe, 0x16]);
                    pre[pre_len + 2..pre_len + 6].copy_from_slice(&constrained.to_le_bytes());
                    pre_len += 6;
                }
                PRE_NO => {
                    if has_no || checks == 0 || pre_len + 3 > pre.len() {
                        return None;
                    }
                    has_no = true;
                    pre[pre_len..pre_len + 3].copy_from_slice(&[0xfe, 0x19, checks]);
                    pre_len += 3;
                }
                PRE_READONLY => {
                    if pre_len + 2 > pre.len() {
                        return None;
                    }
                    pre[pre_len..pre_len + 2].copy_from_slice(&[0xfe, 0x1e]);
                    pre_len += 2;
                }
                _ => return None,
            }
        }
        if (!has_align && align != 0)
            || (!has_no && checks != 0)
            || (!has_constrained && constrained != 0)
            || pre_len != usize::from(opcode_offset)
            || (pre_len != 0 && p.options & RAW_PREFIXES != 0)
        {
            return None;
        }
        check_prefixes(p, &pre[..pre_len], c).ok()?;
        let w = width(p, c);
        let encoded_len = pre_len + 1 + usize::from(c > 255) + w;
        let stored_len = ((prefixes >> LEN_SHIFT) & LEN_MASK) as usize;
        if encoded_len > LEN_MASK as usize
            || stored_len != encoded_len
            || (len != 0 && usize::from(len) != encoded_len)
        {
            return None;
        }
        match (c, op_kind) {
            (0x2b..=0x44 | 0xdd | 0xde, OP_TARGET) => {}
            (0x2b..=0x44 | 0xdd | 0xde, _) => return None,
            (_, OP_NONE) if w == 0 && operand == 0 => {}
            (_, OP_SIGNED) => {
                encode_scalar(c, w, Operand::Signed(operand as i64)).ok()?;
            }
            (_, OP_IMM) => {
                encode_scalar(c, w, Operand::Imm(operand)).ok()?;
            }
            (_, OP_INDEX) => {
                let v = u32::try_from(operand).ok()?;
                encode_scalar(c, w, Operand::Index(v)).ok()?;
            }
            _ => return None,
        }
        Some(Self {
            ip,
            operand,
            constrained,
            prefixes,
            code,
            len,
            opcode_offset,
            flow,
            tag,
            op_kind,
            available: true,
        })
    }

    /// Return the opcode ID in reading order.
    #[inline]
    pub const fn code(&self) -> u32 {
        self.code as u32
    }

    /// Return the modifier mask (always `0` for CIL).
    #[inline]
    pub const fn modifiers(&self) -> u64 {
        0
    }

    /// Return the structural control-flow class.
    #[inline]
    pub const fn flow(&self) -> Flow {
        self.flow
    }

    /// Return whether this instruction is available under its profile.
    #[inline]
    pub const fn is_available(&self) -> bool {
        self.available
    }

    /// Return the byte length of the grouped prefix sequence.
    #[inline]
    pub const fn opcode_offset(&self) -> usize {
        self.opcode_offset as usize
    }

    /// Return the instruction's profile.
    #[inline]
    pub const fn profile(&self) -> Profile {
        profile_from_tag(self.tag)
    }

    /// Return the mnemonic for this instruction's profile and opcode.
    #[inline]
    pub fn mnemonic(&self) -> &'static str {
        crate::name_for_tagged(self.tag, self.code()).unwrap_or("")
    }

    /// Return operand slot `n` without borrowing source bytes.
    ///
    /// Grouped prefix bytes require borrowing; use [`Self::prefix_bytes`] or
    /// [`Self::to_instruction`] to recover them.
    #[inline]
    pub const fn operand(&self, n: usize) -> Operand<'static> {
        if n != 0 {
            return Operand::None;
        }
        match self.op_kind {
            OP_SIGNED => Operand::Signed(self.operand as i64),
            OP_IMM => Operand::Imm(self.operand),
            OP_INDEX => Operand::Index(self.operand as u32),
            OP_TARGET => Operand::Target(self.operand),
            _ => Operand::None,
        }
    }

    /// Return the five-slot owned operand array (primary operand in slot `0`).
    #[inline]
    pub const fn operands(&self) -> [Operand<'static>; 5] {
        [
            self.operand(0),
            Operand::None,
            Operand::None,
            Operand::None,
            Operand::None,
        ]
    }

    /// Reconstruct the grouped prefix sequence in exact wire order into `out`.
    ///
    /// Returns the number of bytes written (`0..=18`).
    pub fn prefix_bytes(&self, out: &mut [u8; 20]) -> usize {
        let mut n = 0;
        let align = ((self.prefixes >> ALIGN_SHIFT) & 7) as u8;
        let checks = ((self.prefixes >> NO_SHIFT) & 7) as u8;
        for idx in 0..6 {
            match (self.prefixes >> (idx * 3)) & 7 {
                PRE_UNALIGNED => {
                    out[n..n + 3].copy_from_slice(&[0xfe, 0x12, align]);
                    n += 3;
                }
                PRE_VOLATILE => {
                    out[n..n + 2].copy_from_slice(&[0xfe, 0x13]);
                    n += 2;
                }
                PRE_TAIL => {
                    out[n..n + 2].copy_from_slice(&[0xfe, 0x14]);
                    n += 2;
                }
                PRE_CONSTRAINED => {
                    out[n..n + 2].copy_from_slice(&[0xfe, 0x16]);
                    out[n + 2..n + 6].copy_from_slice(&self.constrained.to_le_bytes());
                    n += 6;
                }
                PRE_NO => {
                    out[n..n + 3].copy_from_slice(&[0xfe, 0x19, checks]);
                    n += 3;
                }
                PRE_READONLY => {
                    out[n..n + 2].copy_from_slice(&[0xfe, 0x1e]);
                    n += 2;
                }
                _ => break,
            }
        }
        n
    }

    /// Expand this owned record into an [`Instruction`] borrowing `source`.
    ///
    /// When `source` covers the prefix length, the prefix [`Operand::Bytes`]
    /// slot is populated; when `source` covers [`Self::len`] and `len` is
    /// nonzero, `bytes` is attached.
    pub fn to_instruction<'a>(&self, profile: Profile, source: &'a [u8]) -> Instruction<'a> {
        let c = self.code();
        let op = self.operand(0);
        let mut i = construct(profile, c, op).unwrap_or_else(|_| {
            let mut fallback = Instruction::new(profile, self.ip, &[], c, self.mnemonic());
            fallback.operands[0] = op;
            fallback.flow = self.flow;
            fallback
        });
        i.ip = self.ip;
        i.profile = profile;
        i.available = self.available;
        i.flow = self.flow;
        i.opcode_offset = self.opcode_offset as usize;
        i.advance = self.advance();
        if self.len != 0 && source.len() >= self.len as usize {
            i.bytes = &source[..self.len as usize];
        }
        let off = self.opcode_offset as usize;
        if off != 0 && source.len() >= off {
            let w = width(profile, c);
            i.operands[usize::from(w != 0)] = Operand::Bytes(&source[..off]);
        }
        #[cfg(feature = "info")]
        {
            i.effects.reads = read_mask(&i);
        }
        i
    }

    /// Return ordinary instruction effects under this record's stored profile.
    #[inline]
    pub fn effects(&self) -> Effects {
        effects_inst(self)
    }

    /// Expand this owned record into an [`Instruction`] with empty replay bytes.
    ///
    /// Preserves [`Instruction::effects`] (including prefix reads) even though
    /// prefix bytes cannot be borrowed with `'static` lifetime.
    pub fn expand(&self) -> Instruction<'static> {
        let mut full = self.to_instruction(self.profile(), &[]);
        full.effects = self.effects();
        full.bytes = &[];
        full
    }
}

/// Return ordinary instruction effects for an owned [`Inst`] under its stored profile.
pub fn effects_inst(inst: &Inst) -> Effects {
    let mut pre = [0u8; 20];
    let n = inst.prefix_bytes(&mut pre);
    inst.to_instruction(inst.profile(), &pre[..n]).effects
}

#[cfg(feature = "format")]
#[cold]
#[inline(never)]
fn format_inst_prefixed(
    inst: &Inst,
    mnem: &str,
    out: &mut dyn core::fmt::Write,
) -> core::fmt::Result {
    let mut buf = crate::StackBuf::<128>::new(out);
    let align = ((inst.prefixes >> ALIGN_SHIFT) & 7) as u8;
    let checks = ((inst.prefixes >> NO_SHIFT) & 7) as u8;
    for idx in 0..6 {
        match (inst.prefixes >> (idx * 3)) & 7 {
            PRE_UNALIGNED => {
                buf.push_str("unaligned. ")?;
                buf.push_u64_hex(u64::from(align))?;
                buf.push_byte(b' ')?;
            }
            PRE_VOLATILE => buf.push_str("volatile. ")?,
            PRE_TAIL => buf.push_str("tail. ")?,
            PRE_CONSTRAINED => {
                buf.push_str("constrained. ")?;
                buf.push_u32_hex8(inst.constrained)?;
                buf.push_byte(b' ')?;
            }
            PRE_NO => {
                buf.push_str("no. ")?;
                buf.push_u64_hex(u64::from(checks))?;
                buf.push_byte(b' ')?;
            }
            PRE_READONLY => buf.push_str("readonly. ")?,
            _ => break,
        }
    }
    let c = inst.code();
    buf.push_str(mnem)?;
    let w = crate::width_tagged(inst.tag, c);
    if w != 0 && inst.op_kind != OP_NONE {
        buf.push_byte(b' ')?;
        match inst.op_kind {
            OP_INDEX if w == 4 => buf.push_u32_hex8(inst.operand as u32)?,
            OP_INDEX => buf.push_u64_dec(u64::from(inst.operand as u32))?,
            OP_IMM => buf.push_u64_hex(inst.operand)?,
            OP_SIGNED => buf.push_i64_dec(inst.operand as i64)?,
            OP_TARGET => crate::push_il_addr(&mut buf, inst.operand)?,
            _ => return Err(core::fmt::Error),
        }
    }
    buf.finish()
}

/// Format an owned [`Inst`] directly from its packed fields without source bytes.
#[cfg(feature = "format")]
#[inline]
pub fn format_inst(inst: &Inst, out: &mut dyn core::fmt::Write) -> core::fmt::Result {
    let c = inst.code();
    let mnem = crate::name_for_tagged(inst.tag, c).ok_or(core::fmt::Error)?;
    let has_pre = (inst.prefixes & 0x3_ffff) != 0;
    if has_pre {
        return format_inst_prefixed(inst, mnem, out);
    }
    if inst.op_kind == OP_NONE {
        return out.write_str(mnem);
    }
    let w = crate::width_tagged(inst.tag, c);
    if w == 0 {
        return out.write_str(mnem);
    }
    let mut buf = crate::StackBuf::<64>::new(out);
    buf.push_str(mnem)?;
    buf.push_byte(b' ')?;
    match inst.op_kind {
        OP_INDEX if w == 4 => buf.push_u32_hex8(inst.operand as u32)?,
        OP_INDEX => buf.push_u64_dec(u64::from(inst.operand as u32))?,
        OP_IMM => buf.push_u64_hex(inst.operand)?,
        OP_SIGNED => buf.push_i64_dec(inst.operand as i64)?,
        OP_TARGET => crate::push_il_addr(&mut buf, inst.operand)?,
        _ => return Err(core::fmt::Error),
    }
    buf.finish()
}

/// Encode an owned [`Inst`] at address `ip` directly from its packed fields.
///
/// Returns [`Error::Capacity`] with the required byte count when `out` is too
/// small, and [`Error::Range`] when a branch target is unreachable from `ip`.
#[cfg(feature = "encode")]
pub fn encode_inst(inst: &Inst, ip: u64, out: &mut [u8]) -> Result<usize> {
    let mut pre = [0u8; 20];
    let n = inst.prefix_bytes(&mut pre);
    let p = inst.profile();
    let c = inst.code();
    let op = inst.operand(0);
    let mut expanded = construct(p, c, op)?;
    expanded.ip = inst.ip;
    expanded.opcode_offset = n;
    expanded.advance = inst.advance();
    if n != 0 {
        expanded.operands[usize::from(width(p, c) != 0)] = Operand::Bytes(&pre[..n]);
    }
    crate::encode(&expanded, ip, out)
}

impl PackedRecord for Inst {
    const TARGET: Target = Target::Cil;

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
    fn opcode_offset(&self) -> usize {
        self.opcode_offset()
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
        Ok(self.effects())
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
