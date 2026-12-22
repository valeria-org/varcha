//! Owned 32-byte Power instruction records.
//!
//! Every 2- or 4-byte VLE, 4-byte classic, and 8-byte POWER10 prefixed
//! instruction packs losslessly into 32 bytes together with its address,
//! profile configuration, form ID, length, flow, availability, and operand
//! count without borrowing input bytes.

use crate::{check, decode_words, fetch_words, opt};
#[cfg(feature = "format")]
use varcha_core::Syntax;
use varcha_core::{Effects, Error, Flow, Instruction, Operand, Profile, Result, State, Target};

const FLAG_MODE64: u32 = 1 << 0;
const OPT_SHIFT: u32 = 1;
const OPT_MASK: u32 = opt::MASK as u32;
const LEN_SHIFT: u32 = 8;
const LEN_MASK: u32 = 0b11;
const FLOW_SHIFT: u32 = 10;
const FLOW_MASK: u32 = 0b111;
const FLAG_AVAILABLE: u32 = 1 << 13;
const OPCOUNT_SHIFT: u32 = 14;
const OPCOUNT_MASK: u32 = 0b111;
const META_RESERVED_MASK: u32 = 0x7f << 17;
const TAG_SHIFT: u32 = 24;
const CANONICAL_TAG: u32 = 0x50; // 'P'

/// Owned 32-byte record for any decoded or assembled Power instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inst {
    ip: u64,
    w0: u32,
    w1: u32,
    code: u32,
    meta: u32,
    reserved: u64,
}

const _: () = assert!(core::mem::size_of::<Inst>() == 32);

#[inline]
const fn encode_len_code(len: usize) -> u32 {
    match len {
        2 => 0,
        4 => 1,
        _ => 2,
    }
}

#[inline]
const fn decode_len_code(code: u32) -> Option<usize> {
    match code {
        0 => Some(2),
        1 => Some(4),
        2 => Some(8),
        _ => None,
    }
}

#[inline]
const fn unpack_flow(bits: u32) -> Flow {
    match bits {
        0 => Flow::Next,
        1 => Flow::Branch,
        2 => Flow::Conditional,
        3 => Flow::Call,
        4 => Flow::Return,
        5 => Flow::Indirect,
        6 => Flow::Trap,
        _ => Flow::Stop,
    }
}

#[inline]
pub(crate) fn from_decoded(dec: &Instruction<'_>, w0: u32, w1: u32, len: usize) -> Inst {
    let mut meta = (dec.profile.options as u32 & OPT_MASK) << OPT_SHIFT;
    if dec.profile.mode == 64 {
        meta |= FLAG_MODE64;
    }
    meta |= encode_len_code(len) << LEN_SHIFT;
    meta |= (dec.flow as u32 & FLOW_MASK) << FLOW_SHIFT;
    if dec.available {
        meta |= FLAG_AVAILABLE;
    }
    meta |= (dec.operands().len() as u32 & OPCOUNT_MASK) << OPCOUNT_SHIFT;
    meta |= CANONICAL_TAG << TAG_SHIFT;
    Inst {
        ip: dec.ip,
        w0,
        w1: if len <= 4 { 0 } else { w1 },
        code: dec.code,
        meta,
        reserved: 0,
    }
}

impl Inst {
    /// Validate and pack an [`Instruction`] into an owned 32-byte record.
    ///
    /// When `i.bytes` holds encoded bytes, validates by decoding them. When
    /// `i.bytes` is empty (assembled or synthetic record), requires the
    /// `encode` feature to materialize the canonical words.
    pub fn from_instruction(i: &Instruction<'_>) -> Result<Self> {
        check(i.profile, i.ip)?;
        if i.opcode_offset != 0 {
            return Err(Error::Operand);
        }
        if !i.bytes.is_empty() {
            let (w0, w1, len) = fetch_words(i.profile, i.bytes, i.ip, State::default(), true)?;
            if len != i.bytes.len() {
                return Err(Error::Invalid);
            }
            let dec = decode_words(i.profile, i.ip, w0, w1, len, i.bytes)?;
            if dec.code != i.code
                || dec.mnemonic != i.mnemonic
                || dec.operands != i.operands
                || dec.modifiers != i.modifiers
                || dec.available != i.available
                || dec.flow != i.flow
            {
                return Err(Error::Operand);
            }
            return Ok(from_decoded(&dec, w0, w1, len));
        }

        #[cfg(feature = "encode")]
        {
            let mut raw = [0u8; 8];
            let len = crate::encode(i, i.ip, &mut raw)?;
            let (w0, w1, flen) = fetch_words(i.profile, &raw[..len], i.ip, State::default(), true)?;
            debug_assert_eq!(len, flen);
            let dec = decode_words(i.profile, i.ip, w0, w1, len, &raw[..len])?;
            if dec.code != i.code
                || dec.mnemonic != i.mnemonic
                || dec.operands != i.operands
                || dec.modifiers != i.modifiers
                || dec.available != i.available
                || dec.flow != i.flow
            {
                return Err(Error::Operand);
            }
            Ok(from_decoded(&dec, w0, w1, len))
        }

        #[cfg(not(feature = "encode"))]
        {
            Err(Error::Unsupported)
        }
    }

    /// Expand this owned record into an [`Instruction<'static>`] with empty `bytes`.
    pub fn to_instruction(self) -> Instruction<'static> {
        decode_words(self.profile(), self.ip, self.w0, self.w1, self.len(), &[])
            .expect("validated Power Inst")
    }

    /// Alias for [`Self::to_instruction`].
    #[inline]
    pub fn expand(self) -> Instruction<'static> {
        self.to_instruction()
    }

    /// Pack this record into four `u64` words for storage or FFI exchange.
    #[inline]
    pub const fn to_bits(self) -> [u64; 4] {
        [
            self.ip,
            (self.w0 as u64) | ((self.w1 as u64) << 32),
            (self.code as u64) | ((self.meta as u64) << 32),
            self.reserved,
        ]
    }

    /// Validate and restore a record produced by [`Self::to_bits`].
    ///
    /// Returns [`Error::Invalid`] if the tag, reserved bits, length, profile
    /// combination, instruction words, form ID, flow, availability, or operand
    /// count fail canonical validation.
    pub fn from_bits(words: [u64; 4]) -> Result<Self> {
        if words[3] != 0 {
            return Err(Error::Invalid);
        }
        let ip = words[0];
        let w0 = words[1] as u32;
        let w1 = (words[1] >> 32) as u32;
        let code = words[2] as u32;
        let meta = (words[2] >> 32) as u32;
        if meta >> TAG_SHIFT != CANONICAL_TAG || meta & META_RESERVED_MASK != 0 {
            return Err(Error::Invalid);
        }
        let len = decode_len_code((meta >> LEN_SHIFT) & LEN_MASK).ok_or(Error::Invalid)?;
        let op_count = ((meta >> OPCOUNT_SHIFT) & OPCOUNT_MASK) as usize;
        if op_count > 5 {
            return Err(Error::Invalid);
        }
        let mode = if meta & FLAG_MODE64 != 0 { 64 } else { 32 };
        let options = ((meta >> OPT_SHIFT) & OPT_MASK) as u64;
        let profile = Profile::new(Target::Power, mode).with_options(options);
        check(profile, ip).map_err(|_| Error::Invalid)?;
        let vle = profile.options & opt::VLE != 0;
        if len <= 4 && w1 != 0 {
            return Err(Error::Invalid);
        }
        match len {
            2 if !vle || w0 > 0xffff || (w0 as u16) & 0x9000 == 0x1000 => {
                return Err(Error::Invalid);
            }
            4 if vle && ((w0 >> 16) as u16) & 0x9000 != 0x1000 => {
                return Err(Error::Invalid);
            }
            4 if !vle && w0 >> 26 == 1 => {
                return Err(Error::Invalid);
            }
            8 if vle || profile.options & opt::POWER10 == 0 || w0 >> 26 != 1 || ip & 63 == 60 => {
                return Err(Error::Invalid);
            }
            _ => {}
        }
        let dec = decode_words(profile, ip, w0, w1, len, &[]).map_err(|_| Error::Invalid)?;
        let flow_bits = (meta >> FLOW_SHIFT) & FLOW_MASK;
        let available = meta & FLAG_AVAILABLE != 0;
        if dec.code != code
            || dec.flow as u32 != flow_bits
            || dec.available != available
            || dec.operands().len() != op_count
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            ip,
            w0,
            w1,
            code,
            meta,
            reserved: 0,
        })
    }

    /// Return the profile stored in this record.
    #[inline]
    pub const fn profile(self) -> Profile {
        let mode = if self.meta & FLAG_MODE64 != 0 { 64 } else { 32 };
        let options = ((self.meta >> OPT_SHIFT) & OPT_MASK) as u64;
        Profile::new(Target::Power, mode).with_options(options)
    }

    /// Return the instruction address.
    #[inline]
    pub const fn ip(self) -> u64 {
        self.ip
    }

    /// Return the encoded byte length (`2`, `4`, or `8`).
    #[inline]
    pub const fn len(self) -> usize {
        match (self.meta >> LEN_SHIFT) & LEN_MASK {
            0 => 2,
            1 => 4,
            _ => 8,
        }
    }

    /// Return whether [`Self::len`] is zero (always `false` for validated records).
    #[inline]
    pub const fn is_empty(self) -> bool {
        false
    }

    /// Return the address advance in bytes (`2`, `4`, or `8`).
    #[inline]
    pub const fn advance(self) -> u64 {
        self.len() as u64
    }

    /// Return the address of the following instruction, masked to 32 bits in 32-bit mode.
    #[inline]
    pub fn next_ip(self) -> u64 {
        self.profile().next_ip(self.ip, self.advance())
    }

    /// Return the form ID matching [`Instruction::code`].
    #[inline]
    pub const fn code(self) -> u32 {
        self.code
    }

    /// Return the canonical mnemonic.
    pub fn mnemonic(self) -> &'static str {
        self.to_instruction().mnemonic
    }

    /// Return the structural control-flow class.
    #[inline]
    pub const fn flow(self) -> Flow {
        unpack_flow((self.meta >> FLOW_SHIFT) & FLOW_MASK)
    }

    /// Return the modifier bitmask matching [`Instruction::modifiers`].
    pub fn modifiers(self) -> u64 {
        self.to_instruction().modifiers
    }

    /// Return whether this instruction is available under its profile.
    #[inline]
    pub const fn available(self) -> bool {
        self.meta & FLAG_AVAILABLE != 0
    }

    /// Alias for [`Self::available`].
    #[inline]
    pub const fn is_available(self) -> bool {
        self.available()
    }

    /// Return the number of explicit operands (`0..=5`).
    #[inline]
    pub const fn operand_count(self) -> usize {
        ((self.meta >> OPCOUNT_SHIFT) & OPCOUNT_MASK) as usize
    }

    /// Return the five-slot owned operand array.
    pub fn operands(self) -> [Operand<'static>; 5] {
        self.to_instruction().operands
    }

    /// Return the encoded wire bytes in a zero-padded buffer alongside their length (`2`, `4`, or `8`).
    pub const fn wire_bytes(self) -> ([u8; 8], usize) {
        let len = self.len();
        let le = (self.profile().options & opt::LITTLE_ENDIAN) != 0;
        let mut out = [0u8; 8];
        if len == 2 {
            let b = (self.w0 as u16).to_be_bytes();
            out[0] = b[0];
            out[1] = b[1];
        } else {
            let b0 = if le {
                self.w0.to_le_bytes()
            } else {
                self.w0.to_be_bytes()
            };
            out[0] = b0[0];
            out[1] = b0[1];
            out[2] = b0[2];
            out[3] = b0[3];
            if len == 8 {
                let b1 = if le {
                    self.w1.to_le_bytes()
                } else {
                    self.w1.to_be_bytes()
                };
                out[4] = b1[0];
                out[5] = b1[1];
                out[6] = b1[2];
                out[7] = b1[3];
            }
        }
        (out, len)
    }
}

/// Return the structural [`Effects`] record matching [`Instruction::effects`].
pub fn effects_inst(inst: &Inst) -> Effects {
    inst.expand().effects
}

/// Format an [`Inst`] into `out` using `syntax`.
#[cfg(feature = "format")]
pub fn format_inst(
    inst: &Inst,
    syntax: Syntax,
    out: &mut dyn core::fmt::Write,
) -> core::fmt::Result {
    crate::format(&inst.expand(), syntax, out)
}

/// Encode an [`Inst`] at its stored address into `out`, returning the byte count written.
#[cfg(feature = "encode")]
pub fn encode_inst(inst: &Inst, out: &mut [u8]) -> Result<usize> {
    crate::encode(&inst.expand(), inst.ip(), out)
}
