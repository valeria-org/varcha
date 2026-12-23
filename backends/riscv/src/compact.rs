//! Compact borrowed RISC-V instruction views and streaming scanner.
//!
//! [`CompactDecoder`] validates and reads 16-bit and 32-bit RISC-V
//! instructions into a 32-byte [`CompactInstruction`] view without building
//! a full [`Instruction`] record.

use crate::codec::{
    decode_word, populate, recognize_word, recognize_word_packed, unpack_err, unpack_flow,
};
use crate::forms::Form;
use crate::{check_profile, ext, opt};
use varcha_core::{Flow, Instruction, Operand, Profile, Result, State, Summary, Target};

const FLAG_RV64: u32 = 1 << 28;
const FLAG_STRICT: u32 = 1 << 29;
const FLAG_NO_ALIASES: u32 = 1 << 30;
const FLAG_AVAILABLE: u32 = 1 << 31;

#[inline(always)]
pub(crate) const fn pack_flags(profile: &Profile, available: bool) -> u32 {
    let mut f = (profile.extensions & ext::MASK) as u32;
    if profile.mode == 64 {
        f |= FLAG_RV64;
    }
    if profile.options & opt::STRICT != 0 {
        f |= FLAG_STRICT;
    }
    if profile.options & opt::NO_ALIASES != 0 {
        f |= FLAG_NO_ALIASES;
    }
    if available {
        f |= FLAG_AVAILABLE;
    }
    f
}

#[inline]
pub(crate) const fn unpack_profile(flags: u32) -> Profile {
    let mode = if flags & FLAG_RV64 != 0 { 64 } else { 32 };
    let mut options = 0u64;
    if flags & FLAG_STRICT != 0 {
        options |= opt::STRICT;
    }
    if flags & FLAG_NO_ALIASES != 0 {
        options |= opt::NO_ALIASES;
    }
    Profile::new(Target::Riscv, mode)
        .with_extensions((flags & ext::MASK as u32) as u64)
        .with_options(options)
}

/// Reusable compact decoder for a validated RISC-V [`Profile`].
#[derive(Clone, Debug)]
pub struct CompactDecoder {
    profile: Profile,
}

/// Borrowed 32-byte view of one decoded 16-bit or 32-bit RISC-V instruction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactInstruction<'a> {
    bytes: &'a [u8],
    ip: u64,
    word: u32,
    flags: u32,
}

const _: () = assert!(core::mem::size_of::<CompactInstruction<'_>>() == 32);

impl CompactDecoder {
    /// Construct a compact decoder for `profile`.
    #[inline]
    pub fn new(profile: Profile) -> Result<Self> {
        check_profile(profile)?;
        Ok(Self { profile })
    }

    /// Return the profile configured on this decoder.
    #[inline]
    pub const fn profile(&self) -> Profile {
        self.profile
    }

    /// Scan one instruction without building a full [`Instruction`] record.
    #[inline(always)]
    pub fn scan(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        position: usize,
        final_input: bool,
    ) -> Result<(Summary, State)> {
        let (word, len) = crate::fetch_word_checked(&self.profile, bytes, ip, final_input)?;
        let packed = recognize_word_packed(&self.profile, word, len);
        if packed & 0x8000_0000 != 0 {
            return Err(unpack_err(packed));
        }
        Ok((
            Summary {
                position,
                ip,
                len,
                advance: len as u64,
                code: packed & 0xffff,
                flow: unpack_flow(packed),
                available: packed & (1 << 24) != 0,
            },
            state,
        ))
    }

    /// Decode one instruction into a borrowed 32-byte [`CompactInstruction`].
    #[inline(always)]
    pub fn read<'a>(
        &self,
        bytes: &'a [u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(CompactInstruction<'a>, State)> {
        let (word, len) = crate::fetch_word_checked(&self.profile, bytes, ip, final_input)?;
        let packed = recognize_word_packed(&self.profile, word, len);
        if packed & 0x8000_0000 != 0 {
            return Err(unpack_err(packed));
        }
        Ok((
            CompactInstruction {
                bytes: &bytes[..len],
                ip,
                word,
                flags: pack_flags(&self.profile, packed & (1 << 24) != 0),
            },
            state,
        ))
    }

    /// Decode one instruction directly into an owned 32-byte [`crate::Inst`].
    #[inline(always)]
    pub fn decode_inst(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<crate::Inst> {
        let (word, len) = crate::fetch_word_checked(&self.profile, bytes, ip, final_input)?;
        let packed = recognize_word_packed(&self.profile, word, len);
        if packed & 0x8000_0000 != 0 {
            return Err(unpack_err(packed));
        }
        Ok(crate::inst::from_head_code(
            &self.profile,
            ip,
            word,
            len,
            packed & 0xffff,
            unpack_flow(packed),
            packed & (1 << 24) != 0,
        ))
    }
}

impl<'a> CompactInstruction<'a> {
    /// Return the profile used to decode this instruction.
    #[inline]
    pub const fn profile(&self) -> Profile {
        unpack_profile(self.flags)
    }

    /// Return the borrowed wire bytes (`2` or `4` bytes).
    #[inline]
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Return the instruction address.
    #[inline]
    pub const fn ip(&self) -> u64 {
        self.ip
    }

    /// Return the encoded length in bytes (`2` or `4`).
    #[inline]
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Return whether the encoded slice is empty (always `false` for decoded views).
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Return the raw 16-bit (zero-extended) or 32-bit instruction word.
    #[inline]
    pub const fn word(&self) -> u32 {
        self.word
    }

    /// Return the form ID matching [`Instruction::code`].
    pub fn code(&self) -> u32 {
        self.form().map_or(0, |f| f as u32)
    }

    /// Return the canonical [`Form`].
    fn form(&self) -> Option<Form> {
        recognize_word(&self.profile(), self.word, self.bytes.len())
            .ok()
            .map(|(f, _, _)| f)
    }

    /// Return the structural control-flow class.
    pub fn flow(&self) -> Flow {
        recognize_word(&self.profile(), self.word, self.bytes.len())
            .map_or(Flow::Next, |(_, f, _)| f)
    }

    /// Return whether this instruction is available under its profile.
    #[inline]
    pub const fn is_available(&self) -> bool {
        self.flags & FLAG_AVAILABLE != 0
    }

    /// Return the modifier bitmask matching [`Instruction::modifiers`].
    pub fn modifiers(&self) -> u64 {
        decode_word(&self.profile(), self.ip, self.word, self.bytes.len())
            .map_or(0, |d| d.modifiers)
    }

    /// Return the opcode byte offset (always `0` for RISC-V).
    #[inline]
    pub const fn opcode_offset(&self) -> usize {
        0
    }

    /// Return the canonical mnemonic.
    pub fn mnemonic(&self) -> &'static str {
        self.form().map_or("", Form::mnemonic)
    }

    /// Rebuild the five-slot operand array matching [`crate::decode`].
    pub fn operands(&self) -> [Operand<'a>; 5] {
        decode_word(&self.profile(), self.ip, self.word, self.bytes.len())
            .map_or([Operand::None; 5], |d| d.operands)
    }

    /// Return the [`Summary`] matching [`CompactDecoder::scan`] at `position`.
    pub fn summary(&self, position: usize) -> Summary {
        let head = recognize_word(&self.profile(), self.word, self.bytes.len()).ok();
        Summary {
            position,
            ip: self.ip,
            len: self.bytes.len(),
            advance: self.bytes.len() as u64,
            code: head.map_or(0, |(f, _, _)| f as u32),
            flow: head.map_or(Flow::Next, |(_, fl, _)| fl),
            available: self.is_available(),
        }
    }

    /// Expand this compact view into a full [`Instruction`] matching [`crate::decode`].
    pub fn expand(&self) -> Instruction<'a> {
        let p = self.profile();
        let dec = decode_word(&p, self.ip, self.word, self.bytes.len())
            .expect("validated compact RISC-V instruction");
        populate(p, self.ip, self.bytes, dec)
    }

    /// Convert this view into an owned 32-byte [`crate::Inst`].
    pub fn to_inst(&self) -> crate::Inst {
        let p = self.profile();
        let len = self.bytes.len();
        let packed = recognize_word_packed(&p, self.word, len);
        debug_assert!(packed & 0x8000_0000 == 0);
        crate::inst::from_head_code(
            &p,
            self.ip,
            self.word,
            len,
            packed & 0xffff,
            unpack_flow(packed),
            packed & (1 << 24) != 0,
        )
    }
}
