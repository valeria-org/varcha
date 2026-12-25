//! Owned 32-byte legacy EVM instruction records.
//!
//! [`Inst`] stores every non-PUSH opcode, `PUSH0`..`PUSH16`, and any
//! `PUSH17`..`PUSH32` whose high 128 bits are zero without borrowing source
//! bytes. Short final `PUSH` instructions retain both their physical byte
//! length ([`Inst::len`]) and their logical VM PC increment
//! ([`Inst::advance`]).

use crate::{
    AUTO_WIDTH, Fork, JUMP_TARGET, Opcode, address_width, compact, fork, opcode, push_width,
};
#[cfg(feature = "encode")]
use varcha_core::EncodeRecord;
#[cfg(feature = "format")]
use varcha_core::Syntax;
use varcha_core::{
    Effects, Error, Flow, Instruction, Operand, PackedRecord, Profile, Result, Target,
};

const OP_NONE: u8 = 0;
const OP_BYTES: u8 = 1;
const OP_IMM: u8 = 2;
const OP_TARGET: u8 = 3;

const MOD_MASK: u8 = (AUTO_WIDTH | JUMP_TARGET) as u8;
const OP_KIND_SHIFT: u8 = 2;
const OP_KIND_MASK: u8 = 0b111 << OP_KIND_SHIFT;
const AVAIL_BIT: u8 = 1 << 5;
const USED_FLAGS_MASK: u8 = MOD_MASK | OP_KIND_MASK | AVAIL_BIT;

/// An owned 32-byte record for a legacy EVM instruction.
///
/// Packs `PUSH0`..`PUSH16` and zero-high-limb `PUSH17`..`PUSH32` inline.
/// A `PUSH17`..`PUSH32` with any nonzero bit in its high 128 bits cannot fit
/// and returns [`Error::Unsupported`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Inst {
    ip: u64,
    imm_hi: u64,
    imm_lo: u64,
    byte: u8,
    len: u8,
    advance: u8,
    raw_len: u8,
    fork: u8,
    flow: Flow,
    flags: u8,
    pad: u8,
}

const _: () = assert!(core::mem::size_of::<Inst>() == 32);

#[inline]
const fn pack_flags(modifiers: u8, op_kind: u8, available: bool) -> u8 {
    (modifiers & MOD_MASK)
        | ((op_kind & 0b111) << OP_KIND_SHIFT)
        | (if available { AVAIL_BIT } else { 0 })
}

#[inline]
const fn fork_from_u8(id: u8) -> Option<Fork> {
    match id {
        0 => Some(Fork::Frontier),
        1 => Some(Fork::Homestead),
        2 => Some(Fork::Byzantium),
        3 => Some(Fork::Constantinople),
        4 => Some(Fork::Istanbul),
        5 => Some(Fork::London),
        6 => Some(Fork::Paris),
        7 => Some(Fork::Shanghai),
        8 => Some(Fork::Cancun),
        9 => Some(Fork::Prague),
        10 => Some(Fork::Osaka),
        _ => None,
    }
}

#[inline]
const fn canonical_padding_ok(width: usize, raw_len: usize, imm_hi: u64, imm_lo: u64) -> bool {
    if raw_len > width || width == 0 || width > 32 {
        return false;
    }
    let hi = imm_hi.to_be_bytes();
    let lo = imm_lo.to_be_bytes();
    let mut v16 = [0u8; 16];
    let mut idx = 0;
    while idx < 8 {
        v16[idx] = hi[idx];
        v16[idx + 8] = lo[idx];
        idx += 1;
    }
    if width < 16 {
        let zero_prefix = 16 - width;
        let mut i = 0;
        while i < zero_prefix {
            if v16[i] != 0 {
                return false;
            }
            i += 1;
        }
    }
    let pad_start_32 = 32 - width + raw_len;
    let start16 = pad_start_32.saturating_sub(16);
    let mut j = start16;
    while j < 16 {
        if v16[j] != 0 {
            return false;
        }
        j += 1;
    }
    true
}

#[inline]
fn pack_bytes(width: usize, raw: &[u8]) -> Result<(u64, u64)> {
    if raw.len() > width {
        return Err(Error::Operand);
    }
    let mut value = [0u8; 32];
    value[32 - width..][..raw.len()].copy_from_slice(raw);
    if value[..16].iter().any(|&b| b != 0) {
        return Err(Error::Unsupported);
    }
    let hi = u64::from_be_bytes(value[16..24].try_into().unwrap());
    let lo = u64::from_be_bytes(value[24..32].try_into().unwrap());
    Ok((hi, lo))
}

#[inline]
pub(crate) fn pack_decoded(version: Fork, ip: u64, bytes: &[u8]) -> Result<Inst> {
    let byte = bytes[0];
    let desc = opcode(byte, version);
    let available = desc.is_some_and(|op| version >= op.introduced);
    let flow = if available {
        desc.unwrap().flow
    } else {
        Flow::Trap
    };
    let width = push_width(u32::from(byte)).unwrap_or(0);
    let advance = 1 + width;
    let len = bytes.len();
    let (op_kind, raw_len, imm_hi, imm_lo) = if available && width > 0 {
        let raw = &bytes[1..];
        let (hi, lo) = pack_bytes(width, raw)?;
        (OP_BYTES, raw.len() as u8, hi, lo)
    } else {
        (OP_NONE, 0, 0, 0)
    };
    Ok(Inst {
        ip,
        imm_hi,
        imm_lo,
        byte,
        len: len as u8,
        advance: advance as u8,
        raw_len,
        fork: version as u8,
        flow,
        flags: pack_flags(0, op_kind, available),
        pad: 0,
    })
}

impl Inst {
    /// Validate and pack an [`Instruction`] into an owned 32-byte record.
    ///
    /// Preserves physical length separately from logical VM PC increment for
    /// short final `PUSH` instructions. Returns [`Error::Unsupported`] for
    /// `PUSH17`..`PUSH32` whose high 128 bits are nonzero, and
    /// [`Error::Profile`] for invalid profiles or inconsistent `available`
    /// flags.
    pub fn from_instruction(i: &Instruction<'_>) -> Result<Self> {
        let version = fork(i.profile)?;
        if i.opcode_offset != 0 {
            return Err(Error::Invalid);
        }
        let byte = u8::try_from(i.code).map_err(|_| Error::Invalid)?;
        let desc = opcode(byte, version);
        let expected_available = desc.is_some_and(|op| version >= op.introduced);
        if i.available != expected_available {
            return Err(Error::Profile);
        }
        if i.modifiers & !(AUTO_WIDTH | JUMP_TARGET) != 0 {
            return Err(Error::Operand);
        }
        if i.operands[1..].iter().any(|o| *o != Operand::None) {
            return Err(Error::Operand);
        }
        let modifiers = i.modifiers as u8;
        let flow = if expected_available {
            desc.unwrap().flow
        } else {
            Flow::Trap
        };
        let width_opt = push_width(u32::from(byte));

        if !expected_available {
            if modifiers != 0 || i.operands[0] != Operand::None {
                return Err(Error::Operand);
            }
            let advance = 1 + width_opt.unwrap_or(0);
            let len = if !i.bytes.is_empty() && i.bytes[0] == byte && i.bytes.len() <= advance {
                i.bytes.len() as u8
            } else {
                0
            };
            return Ok(Inst {
                ip: i.ip,
                imm_hi: 0,
                imm_lo: 0,
                byte,
                len,
                advance: advance as u8,
                raw_len: 0,
                fork: version as u8,
                flow,
                flags: pack_flags(0, OP_NONE, false),
                pad: 0,
            });
        }

        let Some(width) = width_opt else {
            if modifiers != 0 || i.operands[0] != Operand::None {
                return Err(Error::Operand);
            }
            let len = u8::from(i.bytes.len() == 1 && i.bytes[0] == byte);
            return Ok(Inst {
                ip: i.ip,
                imm_hi: 0,
                imm_lo: 0,
                byte,
                len,
                advance: 1,
                raw_len: 0,
                fork: version as u8,
                flow,
                flags: pack_flags(0, OP_NONE, true),
                pad: 0,
            });
        };

        if modifiers & (AUTO_WIDTH as u8) != 0 {
            let control = modifiers & (JUMP_TARGET as u8) != 0;
            let Operand::Target(target) = i.operands[0] else {
                return Err(Error::Operand);
            };
            if !control && !i.bytes.is_empty() {
                return Err(Error::Operand);
            }
            if control && !i.bytes.is_empty() {
                if i.bytes[0] != byte || i.bytes.len() != 1 + width {
                    return Err(Error::Context);
                }
                if width == 0 && version < Fork::Shanghai {
                    return Err(Error::Context);
                }
            }
            let resolved = address_width(version, target);
            let len = if control && !i.bytes.is_empty() {
                i.bytes.len() as u8
            } else {
                0
            };
            return Ok(Inst {
                ip: i.ip,
                imm_hi: 0,
                imm_lo: target,
                byte,
                len,
                advance: (1 + resolved) as u8,
                raw_len: 0,
                fork: version as u8,
                flow,
                flags: pack_flags(modifiers, OP_TARGET, true),
                pad: 0,
            });
        }

        if modifiers == JUMP_TARGET as u8 {
            let Operand::Target(target) = i.operands[0] else {
                return Err(Error::Operand);
            };
            if !i.bytes.is_empty() && (i.bytes[0] != byte || i.bytes.len() != 1 + width) {
                return Err(Error::Context);
            }
            if width == 0 {
                if target != 0 {
                    return Err(Error::Range);
                }
            } else if width < 8 && target >> (width * 8) != 0 {
                return Err(Error::Range);
            }
            let len = if !i.bytes.is_empty() {
                i.bytes.len() as u8
            } else {
                0
            };
            return Ok(Inst {
                ip: i.ip,
                imm_hi: 0,
                imm_lo: target,
                byte,
                len,
                advance: (1 + width) as u8,
                raw_len: 0,
                fork: version as u8,
                flow,
                flags: pack_flags(modifiers, OP_TARGET, true),
                pad: 0,
            });
        }

        match i.operands[0] {
            Operand::None if width == 0 => {
                let len = u8::from(i.bytes.len() == 1 && i.bytes[0] == byte);
                Ok(Inst {
                    ip: i.ip,
                    imm_hi: 0,
                    imm_lo: 0,
                    byte,
                    len,
                    advance: 1,
                    raw_len: 0,
                    fork: version as u8,
                    flow,
                    flags: pack_flags(0, OP_NONE, true),
                    pad: 0,
                })
            }
            Operand::Bytes(raw) if width > 0 => {
                let (imm_hi, imm_lo) = pack_bytes(width, raw)?;
                let len = if !i.bytes.is_empty()
                    && i.bytes[0] == byte
                    && i.bytes.len() == 1 + raw.len()
                {
                    i.bytes.len() as u8
                } else {
                    0
                };
                Ok(Inst {
                    ip: i.ip,
                    imm_hi,
                    imm_lo,
                    byte,
                    len,
                    advance: (1 + width) as u8,
                    raw_len: raw.len() as u8,
                    fork: version as u8,
                    flow,
                    flags: pack_flags(0, OP_BYTES, true),
                    pad: 0,
                })
            }
            Operand::Imm(v) if width > 0 => {
                if width < 8 && v >> (width * 8) != 0 {
                    return Err(Error::Range);
                }
                Ok(Inst {
                    ip: i.ip,
                    imm_hi: 0,
                    imm_lo: v,
                    byte,
                    len: 0,
                    advance: (1 + width) as u8,
                    raw_len: 0,
                    fork: version as u8,
                    flow,
                    flags: pack_flags(0, OP_IMM, true),
                    pad: 0,
                })
            }
            Operand::Target(t) if width > 0 => {
                if width < 8 && t >> (width * 8) != 0 {
                    return Err(Error::Range);
                }
                Ok(Inst {
                    ip: i.ip,
                    imm_hi: 0,
                    imm_lo: t,
                    byte,
                    len: 0,
                    advance: (1 + width) as u8,
                    raw_len: 0,
                    fork: version as u8,
                    flow,
                    flags: pack_flags(0, OP_TARGET, true),
                    pad: 0,
                })
            }
            _ => Err(Error::Operand),
        }
    }

    /// Return the instruction address.
    #[inline]
    pub const fn ip(&self) -> u64 {
        self.ip
    }

    /// Return the physical byte length, or `0` for constructed or detached records.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Return whether [`Self::len`] is zero (constructed or detached record).
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Return the logical VM PC increment (including implicit trailing zeros of a short `PUSH`).
    #[inline]
    pub const fn advance(&self) -> u64 {
        self.advance as u64
    }

    /// Return the logical instruction address following this instruction.
    #[inline]
    pub const fn next_ip(&self) -> u64 {
        self.ip.wrapping_add(self.advance as u64)
    }

    /// Return whether this record came from a short final `PUSH` whose physical
    /// span is shorter than its logical VM PC increment.
    #[inline]
    pub const fn is_short(&self) -> bool {
        self.len != 0 && self.len < self.advance && (self.flags & (AUTO_WIDTH as u8)) == 0
    }

    /// Return the unpadded payload byte count stored for an `Operand::Bytes` `PUSH`.
    #[inline]
    pub const fn raw_len(&self) -> usize {
        self.raw_len as usize
    }

    /// Return the opcode byte ID.
    #[inline]
    pub const fn code(&self) -> u32 {
        self.byte as u32
    }

    /// Return the opcode offset within the instruction bytes (always `0` for EVM).
    #[inline]
    pub const fn opcode_offset(&self) -> usize {
        0
    }

    /// Return the modifier bits (`AUTO_WIDTH` and/or `JUMP_TARGET`).
    #[inline]
    pub const fn modifiers(&self) -> u64 {
        (self.flags & MOD_MASK) as u64
    }

    /// Return the effective structural control-flow class.
    #[inline]
    pub const fn flow(&self) -> Flow {
        self.flow
    }

    /// Return whether the opcode is available on its fork profile.
    #[inline]
    pub const fn available(&self) -> bool {
        self.flags & AVAIL_BIT != 0
    }

    /// Alias for [`Self::available`], matching [`crate::CompactInstruction::is_available`].
    #[inline]
    pub const fn is_available(&self) -> bool {
        self.available()
    }

    /// Return the EVM fork this record was decoded or constructed under.
    #[inline]
    pub const fn fork(&self) -> Fork {
        match fork_from_u8(self.fork) {
            Some(f) => f,
            None => Fork::Osaka,
        }
    }

    /// Return the instruction's profile.
    #[inline]
    pub const fn profile(&self) -> Profile {
        self.fork().profile()
    }

    /// Return the opcode descriptor if assigned on this record's fork.
    #[inline]
    pub const fn descriptor(&self) -> Option<Opcode> {
        opcode(self.byte, self.fork())
    }

    /// Return the mnemonic for this record's fork and opcode.
    #[inline]
    pub fn mnemonic(&self) -> &'static str {
        self.descriptor().map_or("INVALID", |op| op.name)
    }

    /// Return the number of explicit operands (`0` or `1`).
    #[inline]
    pub const fn operand_count(&self) -> usize {
        (((self.flags & OP_KIND_MASK) >> OP_KIND_SHIFT) != OP_NONE) as usize
    }

    /// Return the packed unsigned 128-bit value for immediate/bytes/target `PUSH` operands.
    #[inline]
    pub const fn value_u128(&self) -> Option<u128> {
        match (self.flags & OP_KIND_MASK) >> OP_KIND_SHIFT {
            OP_BYTES | OP_IMM | OP_TARGET => {
                Some(((self.imm_hi as u128) << 64) | self.imm_lo as u128)
            }
            _ => None,
        }
    }

    /// Return operand slot `n` without borrowing source bytes.
    ///
    /// For `PUSH9`..`PUSH32` values whose high limb (`imm_hi`) is nonzero,
    /// [`Operand::Imm`] cannot hold all 128 bits and `Operand::None` is
    /// returned; call [`Self::value_u128`] or [`Self::push_value`] instead.
    #[inline]
    pub const fn operand(&self, n: usize) -> Operand<'static> {
        if n != 0 {
            return Operand::None;
        }
        match (self.flags & OP_KIND_MASK) >> OP_KIND_SHIFT {
            OP_BYTES if self.imm_hi == 0 => Operand::Imm(self.imm_lo),
            OP_IMM => Operand::Imm(self.imm_lo),
            OP_TARGET => Operand::Target(self.imm_lo),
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

    /// Return the semantic 32-byte big-endian value pushed by `PUSH0`..`PUSH32`.
    ///
    /// Returns [`Error::Operand`] for non-`PUSH` opcodes and
    /// [`Error::Unsupported`] for unavailable opcodes (such as `PUSH0` before
    /// Shanghai).
    pub fn push_value(&self) -> Result<[u8; 32]> {
        if push_width(u32::from(self.byte)).is_none() {
            return Err(Error::Operand);
        }
        if !self.available() {
            return Err(Error::Unsupported);
        }
        let mut out = [0u8; 32];
        out[16..24].copy_from_slice(&self.imm_hi.to_be_bytes());
        out[24..32].copy_from_slice(&self.imm_lo.to_be_bytes());
        Ok(out)
    }

    /// Pack this record into four `u64` words for storage or FFI exchange.
    ///
    /// [`Self::from_bits`] validates every field and invariant before restoring.
    pub const fn to_bits(&self) -> [u64; 4] {
        let meta = self.byte as u64
            | (self.len as u64) << 8
            | (self.advance as u64) << 16
            | (self.raw_len as u64) << 24
            | (self.fork as u64) << 32
            | (self.flow as u64) << 40
            | (self.flags as u64) << 48
            | (self.pad as u64) << 56;
        [self.ip, self.imm_hi, self.imm_lo, meta]
    }

    /// Validate and restore a record produced by [`Self::to_bits`].
    ///
    /// Returns `None` if any unused bit is set or any field violates the EVM
    /// fork, opcode, flow, length, modifier, or canonical-padding invariants.
    pub fn from_bits(words: [u64; 4]) -> Option<Self> {
        let ip = words[0];
        let imm_hi = words[1];
        let imm_lo = words[2];
        let meta = words[3];
        if meta >> 56 != 0 {
            return None;
        }
        let byte = meta as u8;
        let len = (meta >> 8) as u8;
        let advance = (meta >> 16) as u8;
        let raw_len = (meta >> 24) as u8;
        let fork_id = (meta >> 32) as u8;
        let flow_byte = (meta >> 40) as u8;
        let flags = (meta >> 48) as u8;
        if flags & !USED_FLAGS_MASK != 0 {
            return None;
        }
        let version = fork_from_u8(fork_id)?;
        let modifiers = flags & MOD_MASK;
        let op_kind = (flags & OP_KIND_MASK) >> OP_KIND_SHIFT;
        let available = flags & AVAIL_BIT != 0;
        if op_kind > OP_TARGET {
            return None;
        }
        let desc = opcode(byte, version);
        let expected_available = desc.is_some_and(|op| version >= op.introduced);
        if available != expected_available {
            return None;
        }
        let flow = if available {
            desc.unwrap().flow
        } else {
            Flow::Trap
        };
        if flow as u8 != flow_byte {
            return None;
        }
        let width_opt = push_width(u32::from(byte));
        if !available {
            let expected_adv = 1 + width_opt.unwrap_or(0) as u8;
            if modifiers != 0
                || op_kind != OP_NONE
                || imm_hi != 0
                || imm_lo != 0
                || raw_len != 0
                || advance != expected_adv
                || !(len == 0 || (len >= 1 && len <= advance))
            {
                return None;
            }
        } else if let Some(width) = width_opt {
            if modifiers & (AUTO_WIDTH as u8) != 0 {
                let control = modifiers & (JUMP_TARGET as u8) != 0;
                let expected_adv = 1 + address_width(version, imm_lo) as u8;
                if op_kind != OP_TARGET
                    || imm_hi != 0
                    || raw_len != 0
                    || advance != expected_adv
                    || if control {
                        !(len == 0 || len == 1 + width as u8)
                    } else {
                        len != 0
                    }
                {
                    return None;
                }
            } else {
                let expected_adv = 1 + width as u8;
                if advance != expected_adv {
                    return None;
                }
                match op_kind {
                    OP_NONE => {
                        if width != 0
                            || modifiers != 0
                            || imm_hi != 0
                            || imm_lo != 0
                            || raw_len != 0
                            || !(len == 0 || len == 1)
                        {
                            return None;
                        }
                    }
                    OP_IMM => {
                        if width == 0
                            || modifiers != 0
                            || imm_hi != 0
                            || raw_len != 0
                            || len != 0
                            || (width < 8 && imm_lo >> (width * 8) != 0)
                        {
                            return None;
                        }
                    }
                    OP_TARGET => {
                        if imm_hi != 0 || raw_len != 0 {
                            return None;
                        }
                        if width == 0 {
                            if modifiers != JUMP_TARGET as u8
                                || imm_lo != 0
                                || !(len == 0 || len == 1)
                            {
                                return None;
                            }
                        } else if (width < 8 && imm_lo >> (width * 8) != 0)
                            || !(len == 0 || len == 1 + width as u8)
                        {
                            return None;
                        }
                    }
                    OP_BYTES => {
                        if width == 0
                            || modifiers != 0
                            || !canonical_padding_ok(width, usize::from(raw_len), imm_hi, imm_lo)
                            || !(len == 0 || len == 1 + raw_len)
                        {
                            return None;
                        }
                    }
                    _ => return None,
                }
            }
        } else if modifiers != 0
            || op_kind != OP_NONE
            || imm_hi != 0
            || imm_lo != 0
            || raw_len != 0
            || advance != 1
            || !(len == 0 || len == 1)
        {
            return None;
        }

        Some(Self {
            ip,
            imm_hi,
            imm_lo,
            byte,
            len,
            advance,
            raw_len,
            fork: fork_id,
            flow,
            flags,
            pad: 0,
        })
    }

    /// Expand this owned record into an [`Instruction`] borrowing `source`.
    ///
    /// When `len` is nonzero and `source` covers `len` bytes, `bytes` (and
    /// the unpadded `Operand::Bytes` payload for `OP_BYTES`) borrow `source`.
    pub fn to_instruction<'a>(&self, profile: Profile, source: &'a [u8]) -> Instruction<'a> {
        let len = usize::from(self.len);
        let bytes = if len != 0 && source.len() >= len {
            &source[..len]
        } else {
            &[]
        };
        let mut i = Instruction::new(
            profile,
            self.ip,
            bytes,
            u32::from(self.byte),
            self.mnemonic(),
        );
        i.advance = u64::from(self.advance);
        i.available = self.available();
        i.flow = self.flow;
        i.modifiers = self.modifiers();
        i.effects = effects_inst(self);
        let op_kind = (self.flags & OP_KIND_MASK) >> OP_KIND_SHIFT;
        i.operands[0] = match op_kind {
            OP_BYTES if !bytes.is_empty() => Operand::Bytes(&bytes[1..]),
            OP_BYTES if self.imm_hi == 0 => Operand::Imm(self.imm_lo),
            OP_IMM => Operand::Imm(self.imm_lo),
            OP_TARGET => Operand::Target(self.imm_lo),
            _ => Operand::None,
        };
        i
    }

    /// Return the stack effects for this instruction on its active fork.
    #[inline]
    pub fn effects(&self) -> Effects {
        effects_inst(self)
    }

    /// Convenience alias for [`Self::to_instruction`] using [`Self::profile`].
    pub fn expand<'a>(&self, source: &'a [u8]) -> Instruction<'a> {
        self.to_instruction(self.profile(), source)
    }
}

impl PackedRecord for Inst {
    const TARGET: Target = Target::Evm;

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

/// Return the stack effects of an owned [`Inst`], matching [`crate::CompactInstruction::effects`].
#[inline]
pub fn effects_inst(inst: &Inst) -> Effects {
    compact::effects_of(inst.byte, inst.available())
}

/// Format an owned [`Inst`] directly from its packed fields without source bytes.
#[cfg(feature = "format")]
pub fn format_inst(inst: &Inst, out: &mut dyn core::fmt::Write) -> core::fmt::Result {
    let mut val = [0u8; 32];
    let op_kind = (inst.flags & OP_KIND_MASK) >> OP_KIND_SHIFT;
    let mut expanded = inst.to_instruction(inst.profile(), &[]);
    if op_kind == OP_BYTES {
        let width = push_width(u32::from(inst.byte)).ok_or(core::fmt::Error)?;
        val[16..24].copy_from_slice(&inst.imm_hi.to_be_bytes());
        val[24..32].copy_from_slice(&inst.imm_lo.to_be_bytes());
        expanded.operands[0] = Operand::Bytes(&val[32 - width..]);
    }
    crate::format(&expanded, Syntax::Default, out)
}

/// Encode an owned [`Inst`] at address `ip` directly from its packed fields.
///
/// Reconstructs the complete right-padded immediate for short final `PUSH`
/// records. Returns [`Error::Capacity`] with the required byte count when
/// `out` is too small.
#[cfg(feature = "encode")]
pub fn encode_inst(inst: &Inst, ip: u64, out: &mut [u8]) -> Result<usize> {
    if !inst.available() {
        return Err(Error::Profile);
    }
    let mut val = [0u8; 32];
    let op_kind = (inst.flags & OP_KIND_MASK) >> OP_KIND_SHIFT;
    let mut expanded = inst.to_instruction(inst.profile(), &[]);
    if op_kind == OP_BYTES {
        let width = push_width(u32::from(inst.byte)).ok_or(Error::Operand)?;
        val[16..24].copy_from_slice(&inst.imm_hi.to_be_bytes());
        val[24..32].copy_from_slice(&inst.imm_lo.to_be_bytes());
        expanded.operands[0] = Operand::Bytes(&val[32 - width..]);
    }
    crate::encode(&expanded, ip, out)
}
