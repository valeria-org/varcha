//! Compact borrowed CIL instruction views and streaming scanner.
//!
//! [`CompactDecoder`] validates prefix groups, opcodes, operand bounds, and
//! `switch` table lengths via the same core header reader as [`crate::decode`]
//! without constructing a full [`Instruction`] record.
#[cfg(feature = "info")]
use crate::read_mask;
use crate::{
    check, construct, decode_raw, flow_of, lookup, operand_of, profile_from_tag, profile_tag, width,
};
use varcha_core::{
    CompactBackend, CompactRecordView, Error, Flow, Instruction, Operand, Profile, Result, State,
    Summary, Target,
};

/// A reusable compact reader for one validated CIL [`Profile`].
#[derive(Clone, Debug)]
pub struct CompactDecoder {
    profile: Profile,
}

/// A borrowed 32-byte view of one decoded CIL or Mono instruction.
///
/// Supports every standard ECMA-335 and pinned Mono opcode, including
/// grouped prefix sequences and multi-arm `switch` tables.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactInstruction<'a> {
    bytes: &'a [u8],
    ip: u64,
    code: u16,
    opcode_offset: u8,
    flow: Flow,
    tag: u8,
}

const _: () = assert!(core::mem::size_of::<CompactInstruction<'_>>() == 32);

impl CompactDecoder {
    /// Create a compact decoder for `profile`.
    ///
    /// Returns [`Error::Profile`] if [`crate::check_profile`] rejects `profile`.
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

    /// Scan one instruction without allocating or constructing an [`Instruction`].
    ///
    /// Boundary, prefix, dialect, and `switch`-length checks match [`crate::decode`].
    #[inline]
    pub fn scan(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        position: usize,
        final_input: bool,
    ) -> Result<(Summary, State)> {
        let (len, _off, code, _w, _value) = decode_raw(self.profile, bytes, final_input)?;
        Ok((
            Summary {
                position,
                ip,
                len,
                advance: len as u64,
                code,
                flow: flow_of(self.profile, code),
                available: true,
            },
            state,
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
        let (len, off, code, _w, _value) = decode_raw(self.profile, bytes, final_input)?;
        Ok((
            CompactInstruction {
                bytes: &bytes[..len],
                ip,
                code: code as u16,
                opcode_offset: off as u8,
                flow: flow_of(self.profile, code),
                tag: profile_tag(self.profile),
            },
            state,
        ))
    }

    /// Decode one non-`switch` instruction directly into an owned 32-byte [`crate::Inst`].
    ///
    /// Returns [`Error::Unsupported`] for `switch` (`0x45`).
    #[inline]
    pub fn decode_inst(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<crate::Inst> {
        let (len, off, code, w, value) = decode_raw(self.profile, bytes, final_input)?;
        if code == 0x45 {
            return Err(Error::Unsupported);
        }
        crate::inst::pack_decoded(self.profile, ip, &bytes[..off], len, code, w, value)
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

    /// Return the opcode ID in reading order.
    #[inline]
    pub const fn code(&self) -> u32 {
        self.code as u32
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

    /// Return the modifier mask (always `0` for CIL).
    #[inline]
    pub const fn modifiers(&self) -> u64 {
        0
    }

    /// Return the byte offset of the opcode past any grouped prefixes.
    #[inline]
    pub const fn opcode_offset(&self) -> usize {
        self.opcode_offset as usize
    }

    /// Return the mnemonic for this instruction's profile and opcode.
    #[inline]
    pub fn mnemonic(&self) -> &'static str {
        lookup(self.profile(), self.code()).unwrap_or("")
    }

    /// Rebuild the five-slot operand array matching [`crate::decode`].
    pub fn operands(&self) -> [Operand<'a>; 5] {
        let p = self.profile();
        let c = self.code();
        let off = self.opcode_offset as usize;
        let head_len = 1 + usize::from(c > 255);
        let w = width(p, c);
        let op_start = off + head_len;
        let mut v = [0u8; 8];
        v[..w].copy_from_slice(&self.bytes[op_start..op_start + w]);
        let value = u64::from_le_bytes(v);
        let mut ops = [Operand::None; 5];
        ops[0] = operand_of(self.bytes, self.ip, self.bytes.len(), off, c, w, value);
        if off != 0 {
            ops[usize::from(w != 0)] = Operand::Bytes(&self.bytes[..off]);
        }
        ops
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
        let c = self.code();
        let ops = self.operands();
        let mut i = construct(p, c, ops[0]).expect("validated compact CIL instruction");
        i.ip = self.ip;
        i.profile = p;
        i.bytes = self.bytes;
        i.advance = self.bytes.len() as u64;
        i.opcode_offset = self.opcode_offset as usize;
        i.operands = ops;
        #[cfg(feature = "info")]
        {
            i.effects.reads = read_mask(&i);
        }
        i
    }

    /// Pack this view into an owned 32-byte [`crate::Inst`].
    ///
    /// Returns [`Error::Unsupported`] for `switch` (`0x45`).
    pub fn try_inst(&self) -> Result<crate::Inst> {
        let c = self.code();
        if c == 0x45 {
            return Err(Error::Unsupported);
        }
        let p = self.profile();
        let off = self.opcode_offset as usize;
        let head_len = 1 + usize::from(c > 255);
        let w = width(p, c);
        let op_start = off + head_len;
        let mut v = [0u8; 8];
        v[..w].copy_from_slice(&self.bytes[op_start..op_start + w]);
        let value = u64::from_le_bytes(v);
        crate::inst::pack_decoded(
            p,
            self.ip,
            &self.bytes[..off],
            self.bytes.len(),
            c,
            w,
            value,
        )
    }
}

impl<'a> CompactRecordView<'a> for CompactInstruction<'a> {
    type Record = crate::Inst;

    #[inline]
    fn profile(&self) -> Profile {
        self.profile()
    }

    #[inline]
    fn ip(&self) -> u64 {
        self.ip()
    }

    #[inline]
    fn bytes(&self) -> &'a [u8] {
        self.bytes()
    }

    #[inline]
    fn advance(&self) -> u64 {
        self.bytes.len() as u64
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
    fn expand(&self) -> Instruction<'a> {
        self.expand()
    }

    #[inline]
    fn try_record(&self) -> Result<Self::Record> {
        self.try_inst()
    }
}

impl CompactBackend for CompactDecoder {
    const TARGET: Target = Target::Cil;
    type View<'a> = CompactInstruction<'a>;
    type Record = crate::Inst;

    #[inline]
    fn new(profile: Profile) -> Result<Self> {
        Self::new(profile)
    }

    #[inline]
    fn profile(&self) -> Profile {
        self.profile()
    }

    #[inline]
    fn read_view<'a>(
        &'a self,
        bytes: &'a [u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(Self::View<'a>, State)> {
        self.read(bytes, ip, state, final_input)
    }

    #[inline]
    fn scan_summary(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        position: usize,
        final_input: bool,
    ) -> Result<(Summary, State)> {
        self.scan(bytes, ip, state, position, final_input)
    }

    #[inline]
    fn decode_record(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(Self::Record, usize, u64, State)> {
        let inst = self.decode_inst(bytes, ip, final_input)?;
        let len = inst.len();
        Ok((inst, len, len as u64, state))
    }
}
