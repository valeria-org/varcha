//! Compact borrowed MIPS instruction views and streaming scanner.
//!
//! [`CompactDecoder`] validates and reads 16-bit and 32-bit MIPS, microMIPS,
//! and MIPS16e/MIPS16e2 instructions into a 32-byte [`CompactInstruction`]
//! view while preserving exact delay-slot [`State`] transitions.

use crate::{
    MICROMIPS, MIPS16, check_profile, decode_checked, decode_inst_subisa, pack_profile_slot,
    read_subisa, recognize_standard_checked, scan_subisa, slot_desc_from_mods, unpack_profile,
    unpack_state,
};
use varcha_core::{Flow, Instruction, Operand, Profile, Result, State, Summary};

/// Reusable compact decoder for a validated MIPS [`Profile`].
#[derive(Clone, Debug)]
pub struct CompactDecoder {
    profile: Profile,
}

/// Borrowed 32-byte view of one decoded 2-byte or 4-byte MIPS instruction.
///
/// Stores the borrowed wire slice, address, packed profile/slot/flow/availability
/// metadata, and form ID without building a full [`Instruction`] record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactInstruction<'a> {
    bytes: &'a [u8],
    ip: u64,
    // Bits 0..18: packed options; bit 18: mode == 64; bits 19..24: incoming
    // delay-slot descriptor; bits 24..27: Flow; bit 27: available; 28..32: 0.
    meta: u32,
    code: u32,
}

const _: () = assert!(core::mem::size_of::<CompactInstruction<'_>>() == 32);

const FLOW_SHIFT: u32 = 24;
const AVAIL_BIT: u32 = 1 << 27;

#[inline(always)]
pub(crate) fn pack_meta(profile: &Profile, slot_desc: u8, flow: Flow, available: bool) -> u32 {
    pack_profile_slot(profile, slot_desc)
        | (u32::from(flow as u8) << FLOW_SHIFT)
        | if available { AVAIL_BIT } else { 0 }
}

impl CompactInstruction<'_> {
    #[inline(always)]
    pub(crate) fn from_parts<'a>(
        bytes: &'a [u8],
        ip: u64,
        profile: &Profile,
        slot_desc: u8,
        flow: Flow,
        available: bool,
        code: u32,
    ) -> CompactInstruction<'a> {
        CompactInstruction {
            bytes,
            ip,
            meta: pack_meta(profile, slot_desc, flow, available),
            code,
        }
    }
}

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

    /// Scan one instruction without returning a full [`Instruction`] record.
    ///
    /// Matches [`crate::decode`] identically on all boundary checks, errors,
    /// and delay-slot [`State`] transitions.
    #[inline(always)]
    pub fn scan(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        position: usize,
        final_input: bool,
    ) -> Result<(Summary, State)> {
        if self.profile.options & (MICROMIPS | MIPS16) != 0 {
            return scan_subisa(&self.profile, bytes, ip, state, position, final_input);
        }
        let (head, next) =
            recognize_standard_checked(&self.profile, bytes, ip, state, final_input)?;
        Ok((
            Summary {
                position,
                ip,
                len: usize::from(head.len),
                advance: u64::from(head.len),
                code: head.code,
                flow: head.flow,
                available: head.available,
            },
            next,
        ))
    }

    /// Decode one instruction into a borrowed 32-byte [`CompactInstruction`].
    ///
    /// Matches [`crate::decode`] identically on all boundary checks, errors,
    /// and delay-slot [`State`] transitions.
    #[inline(always)]
    pub fn read<'a>(
        &'a self,
        bytes: &'a [u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(CompactInstruction<'a>, State)> {
        if self.profile.options & (MICROMIPS | MIPS16) != 0 {
            return read_subisa(&self.profile, bytes, ip, state, final_input);
        }
        let (head, next) =
            recognize_standard_checked(&self.profile, bytes, ip, state, final_input)?;
        let slot_desc = slot_desc_from_mods(head.modifiers);
        let view = CompactInstruction {
            bytes: &bytes[..usize::from(head.len)],
            ip,
            meta: pack_meta(&self.profile, slot_desc, head.flow, head.available),
            code: head.code,
        };
        Ok((view, next))
    }

    /// Decode one instruction with explicit incoming delay-slot `state` into
    /// an owned 32-byte [`crate::Inst`] and next [`State`].
    #[inline(always)]
    pub fn decode_inst_state(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(crate::Inst, State)> {
        if self.profile.options & (MICROMIPS | MIPS16) != 0 {
            return decode_inst_subisa(&self.profile, bytes, ip, state, final_input);
        }
        let (head, next) =
            recognize_standard_checked(&self.profile, bytes, ip, state, final_input)?;
        let slot_desc = slot_desc_from_mods(head.modifiers);
        Ok((
            crate::inst::from_head(&self.profile, ip, slot_desc, &head),
            next,
        ))
    }

    /// Decode one instruction from default state into an owned 32-byte [`crate::Inst`].
    #[inline(always)]
    pub fn decode_inst(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<crate::Inst> {
        self.decode_inst_state(bytes, ip, State::default(), final_input)
            .map(|(inst, _)| inst)
    }
}

impl<'a> CompactInstruction<'a> {
    /// Return the profile used to decode this instruction.
    #[inline]
    pub const fn profile(&self) -> Profile {
        unpack_profile(self.meta & 0x0007_ffff)
    }

    #[inline]
    const fn slot_desc(&self) -> u8 {
        ((self.meta >> 19) & 0x1f) as u8
    }

    /// Return the exact incoming delay-slot [`State`] active before this instruction.
    #[inline]
    pub fn state(&self) -> State {
        unpack_state(self.profile(), self.ip, self.slot_desc())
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

    /// Return whether the borrowed slice is empty (always `false` for decoded views).
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Return the distance in bytes to the next sequential instruction (`2` or `4`).
    #[inline]
    pub const fn advance(&self) -> u64 {
        self.bytes.len() as u64
    }

    /// Return the opcode byte offset (always `0` for MIPS).
    #[inline]
    pub const fn opcode_offset(&self) -> usize {
        0
    }

    /// Return the form ID matching [`Instruction::code`].
    #[inline]
    pub const fn code(&self) -> u32 {
        self.code
    }

    /// Return the structural control-flow class.
    #[inline]
    pub const fn flow(&self) -> Flow {
        match (self.meta >> FLOW_SHIFT) & 7 {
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

    /// Return whether this instruction is available under its profile.
    #[inline]
    pub const fn is_available(&self) -> bool {
        self.meta & AVAIL_BIT != 0
    }

    /// Return the modifier bitmask matching [`Instruction::modifiers`].
    pub fn modifiers(&self) -> u64 {
        self.expand().modifiers
    }

    /// Return the canonical mnemonic.
    pub fn mnemonic(&self) -> &'static str {
        self.expand().mnemonic
    }

    /// Return the five-slot operand array matching [`crate::decode`].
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
            code: self.code,
            flow: self.flow(),
            available: self.is_available(),
        }
    }

    /// Convert this view into an owned 32-byte [`crate::Inst`].
    pub fn inst(&self) -> crate::Inst {
        let full = self.expand();
        crate::inst::from_decoded(&self.profile(), self.ip, self.slot_desc(), &full)
    }

    /// Expand this compact view into a full [`Instruction`] matching [`crate::decode`].
    pub fn expand(&self) -> Instruction<'a> {
        decode_checked(self.profile(), self.bytes, self.ip, self.state(), true)
            .expect("validated compact MIPS instruction")
            .0
    }
}
