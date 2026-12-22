//! Compact borrowed WebAssembly instruction views and streaming scanner.
//!
//! [`CompactDecoder`] validates opcodes, profiles, LEB128 bounds, alignments,
//! and payloads via [`crate::decode`] without allocating or copying variable
//! operands.
use crate::{check, decode, name, profile_from_tag, profile_tag};
#[cfg(feature = "info")]
use varcha_core::Effects;
#[cfg(feature = "format")]
use varcha_core::Syntax;
use varcha_core::{Flow, Instruction, Operand, Profile, Result, State, Summary};

/// A reusable compact reader for one validated WebAssembly [`Profile`].
#[derive(Clone, Debug)]
pub struct CompactDecoder {
    profile: Profile,
}

/// A borrowed 32-byte view of one decoded WebAssembly instruction.
///
/// Supports all 566 assigned operators, including `br_table`, `try_table`,
/// multi-type `select`, SIMD, atomics, GC, and recognized operators that are
/// unavailable under the selected profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactInstruction<'a> {
    bytes: &'a [u8],
    ip: u64,
    code: u32,
    // Bit 0: mode (0 = MVP/1, 1 = DEFAULT/2).
    // Bits 1..=9: Profile::options (9 bits).
    // Bits 10..=15: zero.
    tag: u16,
    flow: Flow,
    available: bool,
}

const _: () = assert!(core::mem::size_of::<CompactInstruction<'_>>() == 32);

impl CompactDecoder {
    /// Create a compact decoder for `profile`.
    ///
    /// Returns [`varcha_core::Error::Unsupported`] for another target and
    /// [`varcha_core::Error::Profile`] if [`crate::check_profile`] rejects
    /// `profile`.
    #[inline]
    pub fn new(profile: Profile) -> Result<Self> {
        check(profile)?;
        Ok(Self { profile })
    }

    /// Return the profile configured on this decoder.
    #[inline]
    pub const fn profile(&self) -> Profile {
        self.profile
    }

    /// Scan one instruction without allocating or returning an [`Instruction`].
    ///
    /// Boundary, LEB128, payload, and availability checks match [`crate::decode`].
    #[inline]
    pub fn scan(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        position: usize,
        final_input: bool,
    ) -> Result<(Summary, State)> {
        let (i, next) = decode(self.profile, bytes, ip, state, final_input)?;
        Ok((
            Summary {
                position,
                ip: i.ip,
                len: i.bytes.len(),
                advance: i.advance,
                code: i.code,
                flow: i.flow,
                available: i.available,
            },
            next,
        ))
    }

    /// Decode one instruction into a borrowed 32-byte [`CompactInstruction`].
    #[inline]
    pub fn read<'a>(
        &self,
        bytes: &'a [u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(CompactInstruction<'a>, State)> {
        let (i, next) = decode(self.profile, bytes, ip, state, final_input)?;
        Ok((
            CompactInstruction {
                bytes: i.bytes,
                ip: i.ip,
                code: i.code,
                tag: profile_tag(self.profile),
                flow: i.flow,
                available: i.available,
            },
            next,
        ))
    }

    /// Decode one fixed-shape instruction directly into an owned 32-byte [`crate::Inst`].
    ///
    /// Returns [`varcha_core::Error::Unsupported`] for `br_table`, `try_table`,
    /// and `select` with other than one value type.
    #[inline]
    pub fn decode_inst(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<crate::Inst> {
        let (i, _) = decode(self.profile, bytes, ip, State::default(), final_input)?;
        crate::Inst::from_instruction(&i)
    }
}

impl<'a> CompactInstruction<'a> {
    /// Return the profile used to decode this instruction.
    #[inline]
    pub const fn profile(&self) -> Profile {
        profile_from_tag(self.tag)
    }

    /// Return the borrowed wire bytes of this instruction.
    #[inline]
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Return the instruction address.
    #[inline]
    pub const fn ip(&self) -> u64 {
        self.ip
    }

    /// Return the encoded length in bytes.
    #[inline]
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Return whether the encoded slice is empty (always `false` for decoded records).
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Return the byte advance to the next instruction.
    #[inline]
    pub const fn advance(&self) -> u64 {
        self.bytes.len() as u64
    }

    /// Return the full instruction ID in reading order, including any prefix.
    #[inline]
    pub const fn code(&self) -> u32 {
        self.code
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

    /// Return the modifier mask (always `0` for WebAssembly).
    #[inline]
    pub const fn modifiers(&self) -> u64 {
        0
    }

    /// Return the opcode byte offset (always `0` for WebAssembly).
    #[inline]
    pub const fn opcode_offset(&self) -> usize {
        0
    }

    /// Return the mnemonic for this instruction's opcode.
    #[inline]
    pub fn mnemonic(&self) -> &'static str {
        name(self.code).unwrap_or("")
    }

    /// Return the [`Summary`] matching [`CompactDecoder::scan`] at `position`.
    #[inline]
    pub const fn summary(&self, position: usize) -> Summary {
        Summary {
            position,
            ip: self.ip,
            len: self.bytes.len(),
            advance: self.bytes.len() as u64,
            code: self.code,
            flow: self.flow,
            available: self.available,
        }
    }

    /// Return the number of explicit operands matching [`crate::decode`].
    pub fn operand_count(&self) -> usize {
        self.expand().operands().len()
    }

    /// Return operand slot `n`, or [`Operand::None`] when absent.
    pub fn operand(&self, n: usize) -> Operand<'a> {
        self.operands().get(n).copied().unwrap_or(Operand::None)
    }

    /// Rebuild the five-slot operand array matching [`crate::decode`].
    pub fn operands(&self) -> [Operand<'a>; 5] {
        self.expand().operands
    }

    /// Expand this compact view into a full [`Instruction`] matching [`crate::decode`].
    pub fn expand(&self) -> Instruction<'a> {
        decode(self.profile(), self.bytes, self.ip, State::default(), true)
            .expect("validated compact WebAssembly instruction")
            .0
    }

    /// Compute the stack and operand effects matching [`crate::decode`].
    #[cfg(feature = "info")]
    pub fn effects(&self) -> Effects {
        self.expand().effects
    }

    /// Format this compact view as text matching [`crate::format`].
    #[cfg(feature = "format")]
    pub fn format(&self, syntax: Syntax, out: &mut dyn core::fmt::Write) -> core::fmt::Result {
        crate::format(&self.expand(), syntax, out)
    }

    /// Pack this view into an owned 32-byte [`crate::Inst`].
    ///
    /// Returns [`varcha_core::Error::Unsupported`] for `br_table`, `try_table`,
    /// and `select` with other than one value type.
    pub fn try_inst(&self) -> Result<crate::Inst> {
        crate::Inst::from_instruction(&self.expand())
    }
}
