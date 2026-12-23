//! Compact borrowed Power instruction views and streaming scanner.
//!
//! [`CompactDecoder`] validates and reads 2- and 4-byte VLE, 4-byte classic,
//! and 8-byte POWER10 prefixed instructions into a 32-byte
//! [`CompactInstruction`] view without allocating or building a full
//! [`Instruction`] upfront.

use crate::{check_profile, decode_words, fetch_words_checked, opt, read_word, recognize_words};
use varcha_core::{Flow, Instruction, Operand, Profile, Result, State, Summary, Target};

const FLAG_MODE64: u32 = 1 << 0;
const OPT_SHIFT: u32 = 1;
const OPT_MASK: u32 = opt::MASK as u32;
const FLOW_SHIFT: u32 = 8;
const FLOW_MASK: u32 = 0b111;
const FLAG_AVAILABLE: u32 = 1 << 11;

#[inline(always)]
const fn pack_meta(profile: &Profile, flow: Flow, available: bool) -> u32 {
    let mut meta = (profile.options as u32 & OPT_MASK) << OPT_SHIFT;
    if profile.mode == 64 {
        meta |= FLAG_MODE64;
    }
    meta |= (flow as u32 & FLOW_MASK) << FLOW_SHIFT;
    if available {
        meta |= FLAG_AVAILABLE;
    }
    meta
}

#[inline]
const fn unpack_profile(meta: u32) -> Profile {
    let mode = if meta & FLAG_MODE64 != 0 { 64 } else { 32 };
    let options = ((meta >> OPT_SHIFT) & OPT_MASK) as u64;
    Profile::new(Target::Power, mode).with_options(options)
}

#[inline]
const fn unpack_flow(meta: u32) -> Flow {
    match (meta >> FLOW_SHIFT) & FLOW_MASK {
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

/// Reusable compact decoder for a validated Power [`Profile`].
#[derive(Clone, Debug)]
pub struct CompactDecoder {
    profile: Profile,
}

/// Borrowed 32-byte view of one decoded Power instruction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactInstruction<'a> {
    bytes: &'a [u8],
    ip: u64,
    w0: u32,
    meta: u32,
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

    /// Scan one instruction without returning a full [`Instruction`] record.
    #[inline(always)]
    pub fn scan(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        position: usize,
        final_input: bool,
    ) -> Result<(Summary, State)> {
        let (w0, w1, len) = fetch_words_checked(&self.profile, bytes, ip, state, final_input)?;
        let head = recognize_words(&self.profile, ip, w0, w1, len)?;
        Ok((
            Summary {
                position,
                ip,
                len,
                advance: len as u64,
                code: head.code,
                flow: head.flow,
                available: head.available,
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
        let (w0, w1, len) = fetch_words_checked(&self.profile, bytes, ip, state, final_input)?;
        let head = recognize_words(&self.profile, ip, w0, w1, len)?;
        Ok((
            CompactInstruction {
                bytes: &bytes[..len],
                ip,
                w0,
                meta: pack_meta(&self.profile, head.flow, head.available),
            },
            state,
        ))
    }

    /// Decode one instruction directly into an owned 32-byte [`crate::Inst`].
    #[inline(always)]
    pub fn decode_inst(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<crate::Inst> {
        let (w0, w1, len) =
            fetch_words_checked(&self.profile, bytes, ip, State::default(), final_input)?;
        let head = recognize_words(&self.profile, ip, w0, w1, len)?;
        Ok(crate::inst::from_head(&self.profile, ip, w0, w1, len, head))
    }
}

impl<'a> CompactInstruction<'a> {
    #[inline]
    fn w1(&self) -> u32 {
        if self.bytes.len() == 8 {
            read_word(&self.profile(), &self.bytes[4..])
        } else {
            0
        }
    }

    /// Return the profile used to decode this instruction.
    #[inline]
    pub const fn profile(&self) -> Profile {
        unpack_profile(self.meta)
    }

    /// Return the borrowed encoded bytes (`2`, `4`, or `8` bytes).
    #[inline]
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Return the instruction address.
    #[inline]
    pub const fn ip(&self) -> u64 {
        self.ip
    }

    /// Return the encoded byte length (`2`, `4`, or `8`).
    #[inline]
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Return whether the encoded slice is empty (always `false` for decoded views).
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Return the address advance in bytes (`2`, `4`, or `8`).
    #[inline]
    pub const fn advance(&self) -> u64 {
        self.bytes.len() as u64
    }

    /// Return the opcode byte offset (always `0` for Power).
    #[inline]
    pub const fn opcode_offset(&self) -> usize {
        0
    }

    /// Return the form ID matching [`Instruction::code`].
    pub fn code(&self) -> u32 {
        recognize_words(
            &self.profile(),
            self.ip,
            self.w0,
            self.w1(),
            self.bytes.len(),
        )
        .expect("validated compact Power instruction")
        .code
    }

    /// Return the structural control-flow class.
    #[inline]
    pub const fn flow(&self) -> Flow {
        unpack_flow(self.meta)
    }

    /// Return whether this instruction is available under its profile.
    #[inline]
    pub const fn is_available(&self) -> bool {
        self.meta & FLAG_AVAILABLE != 0
    }

    /// Return the modifier bitmask matching [`Instruction::modifiers`].
    pub fn modifiers(&self) -> u64 {
        self.expand().modifiers
    }

    /// Return the canonical mnemonic.
    pub fn mnemonic(&self) -> &'static str {
        self.expand().mnemonic
    }

    /// Rebuild the five-slot operand array matching [`crate::decode`].
    pub fn operands(&self) -> [Operand<'a>; 5] {
        self.expand().operands
    }

    /// Return the [`Summary`] matching [`CompactDecoder::scan`] at `position`.
    pub fn summary(&self, position: usize) -> Summary {
        Summary {
            position,
            ip: self.ip,
            len: self.bytes.len(),
            advance: self.bytes.len() as u64,
            code: self.code(),
            flow: self.flow(),
            available: self.is_available(),
        }
    }

    /// Convert this view into an owned 32-byte [`crate::Inst`].
    pub fn inst(&self) -> crate::Inst {
        let w1 = self.w1();
        let len = self.bytes.len();
        let p = self.profile();
        let head = recognize_words(&p, self.ip, self.w0, w1, len)
            .expect("validated compact Power instruction");
        crate::inst::from_head(&p, self.ip, self.w0, w1, len, head)
    }

    /// Expand this compact view into a full [`Instruction`] matching [`crate::decode`].
    pub fn expand(&self) -> Instruction<'a> {
        decode_words(
            self.profile(),
            self.ip,
            self.w0,
            self.w1(),
            self.bytes.len(),
            self.bytes,
        )
        .expect("validated compact Power instruction")
    }
}
