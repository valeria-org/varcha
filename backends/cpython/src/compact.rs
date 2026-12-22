//! Compact borrowed CPython wordcode views and streaming scanner.
//!
//! [`CompactDecoder`] validates prefix runs, physical opcodes, operand bounds,
//! inline cache lengths, and jump target arithmetic via the same core parser as
//! [`crate::decode`] without constructing a full [`Instruction`] record.
use crate::{Parsed, baseline_opcode, check, flow, parse, profile_from_tag, profile_tag, record};
use varcha_core::{Flow, Instruction, Operand, Profile, Result, State, Summary};

/// A reusable compact reader for one validated CPython [`Profile`].
#[derive(Clone, Debug)]
pub struct CompactDecoder {
    profile: Profile,
}

/// A borrowed 32-byte view of one decoded CPython 3.11 or 3.12 instruction.
///
/// Handles `EXTENDED_ARG` / `EXTENDED_ARG_QUICK` prefix runs, inline `CACHE`
/// words, adaptive specializations, and resolved 3.12 monitoring opcodes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactInstruction<'a> {
    bytes: &'a [u8],
    ip: u64,
    arg: u32,
    code: u8,
    opcode_offset: u8,
    flow: Flow,
    tag: u8,
}

const _: () = assert!(core::mem::size_of::<CompactInstruction<'_>>() == 32);

impl CompactDecoder {
    /// Create a compact decoder for `profile`.
    ///
    /// Returns [`varcha_core::Error::Profile`] if `profile` is not one of the
    /// five supported CPython profiles.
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

    /// Scan one logical instruction without constructing an [`Instruction`].
    ///
    /// Prefix, cache, dialect, alignment, and target checks match [`crate::decode`].
    #[inline]
    pub fn scan(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        position: usize,
        final_input: bool,
    ) -> Result<(Summary, State)> {
        let parsed = parse(self.profile, bytes, ip, final_input)?;
        let raw_code = bytes[parsed.offset];
        Ok((
            Summary {
                position,
                ip,
                len: parsed.end,
                advance: parsed.end as u64,
                code: u32::from(raw_code),
                flow: flow(self.profile.with_options(0), parsed.code),
                available: true,
            },
            state,
        ))
    }

    /// Decode one logical instruction into a borrowed 32-byte [`CompactInstruction`].
    #[inline]
    pub fn read<'a>(
        &self,
        bytes: &'a [u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(CompactInstruction<'a>, State)> {
        let parsed = parse(self.profile, bytes, ip, final_input)?;
        let raw_code = bytes[parsed.offset];
        Ok((
            CompactInstruction {
                bytes: &bytes[..parsed.end],
                ip,
                arg: parsed.arg,
                code: raw_code,
                opcode_offset: parsed.offset as u8,
                flow: flow(self.profile.with_options(0), parsed.code),
                tag: profile_tag(self.profile),
            },
            state,
        ))
    }

    /// Decode one logical instruction directly into an owned 32-byte [`crate::Inst`].
    ///
    /// Returns [`varcha_core::Error::Unsupported`] for adaptive or monitored
    /// instructions whose inline cache exceeds six words (12 bytes).
    #[inline]
    pub fn decode_inst(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<crate::Inst> {
        let parsed = parse(self.profile, bytes, ip, final_input)?;
        crate::inst::pack_parsed(self.profile, ip, bytes, &parsed)
    }
}

impl<'a> CompactInstruction<'a> {
    /// Return the profile used to decode this instruction.
    #[inline]
    pub const fn profile(&self) -> Profile {
        profile_from_tag(self.tag)
    }

    /// Return the borrowed wire bytes, including prefixes and inline caches.
    #[inline]
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Return the instruction address in bytes.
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

    /// Return the physical opcode ID at [`Self::opcode_offset`].
    #[inline]
    pub const fn code(&self) -> u32 {
        self.code as u32
    }

    /// Return the decoded logical argument (or unused argument byte for opcodes `< 90`).
    #[inline]
    pub const fn arg(&self) -> u32 {
        self.arg
    }

    /// Return the structural control-flow class.
    #[inline]
    pub const fn flow(&self) -> Flow {
        self.flow
    }

    /// Return whether this instruction is available under its profile (always `true`).
    #[inline]
    pub const fn is_available(&self) -> bool {
        true
    }

    /// Return the modifier mask matching [`crate::decode`].
    #[inline]
    pub const fn modifiers(&self) -> u64 {
        let p = self.profile();
        let Some(base) = baseline_opcode(p, self.code) else {
            return 0;
        };
        if base < 90 {
            (self.arg as u64) << 8
        } else {
            (self.opcode_offset / 2) as u64
        }
    }

    /// Return the byte offset of the physical opcode past any `EXTENDED_ARG` prefixes.
    #[inline]
    pub const fn opcode_offset(&self) -> usize {
        self.opcode_offset as usize
    }

    /// Return the physical mnemonic for this instruction's profile and opcode.
    #[inline]
    pub fn mnemonic(&self) -> &'static str {
        crate::name_for(self.profile(), self.code).unwrap_or("")
    }

    fn parsed(&self) -> Parsed {
        let p = self.profile();
        let base = baseline_opcode(p, self.code).expect("validated compact CPython opcode");
        let target = if crate::jump(p.with_options(0), base) {
            let next = self.ip.wrapping_add(self.bytes.len() as u64);
            let delta = 2 * u64::from(self.arg);
            Some(if crate::back(base) {
                next.wrapping_sub(delta)
            } else {
                next.wrapping_add(delta)
            })
        } else {
            None
        };
        Parsed {
            code: base,
            mnemonic: self.mnemonic(),
            arg: self.arg,
            target,
            offset: self.opcode_offset as usize,
            end: self.bytes.len(),
        }
    }

    /// Rebuild the five-slot operand array matching [`crate::decode`].
    pub fn operands(&self) -> [Operand<'a>; 5] {
        self.expand().operands
    }

    /// Return the [`Summary`] matching [`CompactDecoder::scan`] at `position`.
    #[inline]
    pub const fn summary(&self, position: usize) -> Summary {
        Summary {
            position,
            ip: self.ip,
            len: self.bytes.len(),
            advance: self.bytes.len() as u64,
            code: self.code as u32,
            flow: self.flow,
            available: true,
        }
    }

    /// Expand this compact view into a full [`Instruction`] matching [`crate::decode`].
    pub fn expand(&self) -> Instruction<'a> {
        let p = self.profile();
        let parsed = self.parsed();
        let mut i = record(
            p.with_options(0),
            self.ip,
            self.bytes,
            parsed.code,
            parsed.mnemonic,
            parsed.arg,
            parsed.target,
        )
        .expect("validated compact CPython instruction");
        i.profile = p;
        i.code = u32::from(self.code);
        i.opcode_offset = parsed.offset;
        i.modifiers |= (parsed.offset / 2) as u64;
        i
    }

    /// Pack this view into an owned 32-byte [`crate::Inst`].
    ///
    /// Returns [`varcha_core::Error::Unsupported`] for adaptive or monitored
    /// instructions whose inline cache exceeds six words (12 bytes).
    pub fn try_inst(&self) -> Result<crate::Inst> {
        let parsed = self.parsed();
        crate::inst::pack_parsed(self.profile(), self.ip, self.bytes, &parsed)
    }
}
