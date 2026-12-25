//! Compact borrowed Lua and LuaJIT instruction views and streaming scanner.
//!
//! [`CompactDecoder`] validates opcode words, companion payload words, and
//! stream boundaries via the same core rules as [`crate::decode`] without
//! constructing a full [`Instruction`] record.
use crate::{
    Dialect, Extra, RAW_WORDS, annotate, check_profile, companion, companion_operand,
    dialect_from_tag, flow_of, profile_from_tag, profile_tag, unpack, unpack_fields,
};
use varcha_core::{
    CompactBackend, CompactRecordView, Error, Flow, Instruction, Operand, Profile, Result, State,
    Summary, Target, require,
};

/// A reusable compact reader for one validated Lua or LuaJIT [`Profile`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactDecoder {
    dialect: Dialect,
    tag: u8,
}

const _: () = assert!(core::mem::size_of::<CompactDecoder>() <= 40);

/// A borrowed 32-byte view of one decoded PUC Lua or LuaJIT instruction.
///
/// Covers all 409 dialect/opcode pairs across Lua 5.1–5.4 and LuaJIT
/// 2.1/2.1-bitops, including grouped companion words (`LOADKX`, extended
/// `SETLIST`, Lua 5.4 `NEWTABLE`) and grouped Lua 5.1 `CLOSURE` binding words.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactInstruction<'a> {
    bytes: &'a [u8],
    ip: u64,
    code: u16,
    flow: Flow,
    tag: u8,
}

const _: () = assert!(core::mem::size_of::<CompactInstruction<'_>>() == 32);

impl CompactDecoder {
    /// Create a compact decoder for `profile`.
    ///
    /// Returns [`Error::Unsupported`] for non-Lua targets and [`Error::Profile`]
    /// for unsupported modes, extensions, or option bits.
    #[inline]
    pub fn new(profile: Profile) -> Result<Self> {
        check_profile(profile)?;
        let dialect = crate::dialect(profile)?;
        Ok(Self {
            dialect,
            tag: profile_tag(profile, dialect),
        })
    }

    /// Return the profile configured on this decoder.
    #[inline]
    pub const fn profile(&self) -> Profile {
        crate::profile_from_dialect_tag(self.dialect, self.tag)
    }

    #[inline(always)]
    fn decode_head<'a>(
        &self,
        bytes: &'a [u8],
        final_input: bool,
    ) -> Result<(&'a [u8], u8, u32, &'static crate::Form, Extra)> {
        require(bytes, 4, final_input)?;
        let p = self.profile();
        let word = unpack(p, bytes);
        let mask = (1u32 << self.dialect.opcode_bits()) - 1;
        let op = (word & mask) as u8;
        let form = self.dialect.form(op).ok_or(Error::Invalid)?;
        let extra = if p.options & RAW_WORDS == 0 {
            if self.dialect.extra_code() == Some(op) {
                return Err(Error::Context);
            }
            companion(self.dialect, op, word)
        } else {
            Extra::None
        };
        let size = if extra == Extra::None { 4 } else { 8 };
        require(bytes, size, final_input)?;
        if extra != Extra::None && extra != Extra::Raw {
            let payload = unpack(p, &bytes[4..]);
            if Some((payload & mask) as u8) != self.dialect.extra_code() {
                return Err(Error::Invalid);
            }
        }
        Ok((&bytes[..size], op, word, form, extra))
    }

    /// Scan one instruction without allocating or constructing an [`Instruction`].
    ///
    /// Boundary, opcode, and companion-word checks match [`crate::decode`].
    #[inline(always)]
    pub fn scan(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        position: usize,
        final_input: bool,
    ) -> Result<(Summary, State)> {
        let (slice, op, word, form, _extra) = self.decode_head(bytes, final_input)?;
        Ok((
            Summary {
                position,
                ip,
                len: slice.len(),
                advance: slice.len() as u64,
                code: self.dialect.form_id(op),
                flow: flow_of(self.dialect, form, word),
                available: true,
            },
            state,
        ))
    }

    /// Decode one instruction into a borrowed 32-byte [`CompactInstruction`].
    ///
    /// Matches [`crate::decode`] for standalone streams, including grouped
    /// companion words and `RAW_WORDS` mode. For Lua 5.1 `CLOSURE` with known
    /// capture count, use [`Self::read_closure`].
    #[inline(always)]
    pub fn read<'a>(
        &self,
        bytes: &'a [u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(CompactInstruction<'a>, State)> {
        let (slice, op, word, form, _extra) = self.decode_head(bytes, final_input)?;
        Ok((
            CompactInstruction {
                bytes: slice,
                ip,
                code: self.dialect.form_id(op) as u16,
                flow: flow_of(self.dialect, form, word),
                tag: self.tag,
            },
            state,
        ))
    }

    /// Decode a Lua 5.1 `CLOSURE` together with `captures` following binding words.
    ///
    /// Requires [`Dialect::Lua51`] without [`RAW_WORDS`], opcode `36` (`CLOSURE`),
    /// and `captures <= 255`. Every binding word is validated as a `MOVE` or
    /// `GETUPVAL` capture descriptor via [`crate::chunk::Capture`].
    pub fn read_closure<'a>(
        &self,
        bytes: &'a [u8],
        ip: u64,
        captures: usize,
        state: State,
        final_input: bool,
    ) -> Result<(CompactInstruction<'a>, State)> {
        if self.dialect != Dialect::Lua51 || self.profile().options & RAW_WORDS != 0 {
            return Err(Error::Profile);
        }
        if captures > 255 {
            return Err(Error::Range);
        }
        let (slice, op, word, form, _extra) = self.decode_head(bytes, final_input)?;
        if op != 36 {
            return Err(Error::Operand);
        }
        let total = 4 + captures * 4;
        require(bytes, total, final_input)?;
        let group = &bytes[..total];
        if captures != 0 {
            let p = self.profile();
            for binding in group[4..].as_chunks::<4>().0 {
                crate::chunk::Capture::from_word(p, binding)?;
            }
        }
        let _ = slice;
        Ok((
            CompactInstruction {
                bytes: group,
                ip,
                code: self.dialect.form_id(op) as u16,
                flow: flow_of(self.dialect, form, word),
                tag: self.tag,
            },
            state,
        ))
    }

    /// Decode one instruction directly into an owned 32-byte [`crate::Inst`].
    ///
    /// Matches [`crate::decode`] for standalone streams and preserves unused
    /// modifier bits and companion payload words without borrowing `bytes`.
    #[inline(always)]
    pub fn decode_inst(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<crate::Inst> {
        let Some(c4) = bytes.first_chunk::<4>() else {
            require(bytes, 4, final_input)?;
            unreachable!()
        };
        let be = self.tag & crate::TAG_BIG_ENDIAN != 0;
        let word = if be {
            u32::from_be_bytes(*c4)
        } else {
            u32::from_le_bytes(*c4)
        };
        let mask = (1u32 << self.dialect.opcode_bits()) - 1;
        let op = (word & mask) as u8;
        let form = self.dialect.form(op).ok_or(Error::Invalid)?;
        if self.tag & crate::TAG_RAW_WORDS != 0 {
            return crate::inst::pack_decoded(
                self.dialect,
                self.tag,
                ip,
                word,
                form,
                Extra::None,
                0,
                4,
                op,
            );
        }
        if self.dialect.extra_code() == Some(op) {
            return Err(Error::Context);
        }
        let extra = companion(self.dialect, op, word);
        if extra == Extra::None {
            return crate::inst::pack_decoded(
                self.dialect,
                self.tag,
                ip,
                word,
                form,
                Extra::None,
                0,
                4,
                op,
            );
        }
        let Some(c8) = bytes.first_chunk::<8>() else {
            require(bytes, 8, final_input)?;
            unreachable!()
        };
        let b4 = [c8[4], c8[5], c8[6], c8[7]];
        let payload = if be {
            u32::from_be_bytes(b4)
        } else {
            u32::from_le_bytes(b4)
        };
        if extra != Extra::Raw && Some((payload & mask) as u8) != self.dialect.extra_code() {
            return Err(Error::Invalid);
        }
        crate::inst::pack_decoded(
            self.dialect,
            self.tag,
            ip,
            word,
            form,
            extra,
            payload,
            8,
            op,
        )
    }
}

impl<'a> CompactInstruction<'a> {
    #[inline]
    fn dialect(&self) -> Dialect {
        dialect_from_tag(self.tag).expect("validated compact Lua dialect")
    }

    /// Return the profile used to decode this instruction.
    #[inline]
    pub const fn profile(&self) -> Profile {
        match profile_from_tag(self.tag) {
            Some(p) => p,
            None => crate::DEFAULT,
        }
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

    /// Return the encoded length in bytes (`4`, `8`, or `4 + 4 * captures`).
    #[inline]
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Return the logical address advance in bytes.
    #[inline]
    pub const fn advance(&self) -> u64 {
        self.bytes.len() as u64
    }

    /// Return whether the encoded slice is empty (always `false` for decoded records).
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Return the dialect-scoped form ID `(mode << 8) | opcode`.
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

    /// Return the semantically unused modifier bits from the primary word.
    #[inline]
    pub fn modifiers(&self) -> u64 {
        self.expand().modifiers
    }

    /// Return the byte offset of the opcode word (always `0` for Lua).
    #[inline]
    pub const fn opcode_offset(&self) -> usize {
        0
    }

    /// Return the mnemonic for this instruction's dialect and opcode.
    #[inline]
    pub fn mnemonic(&self) -> &'static str {
        self.dialect()
            .form(self.code as u8)
            .map_or("", |form| form.name)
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
        let d = self.dialect();
        let op = self.code as u8;
        let form = d.form(op).expect("validated compact Lua form");
        let word = unpack(p, self.bytes);
        let mut i = Instruction::new(p, self.ip, self.bytes, d.form_id(op), form.name);
        let slot = unpack_fields(&mut i, d, form, word);
        let raw = p.options & RAW_WORDS != 0;
        let extra = if raw {
            Extra::None
        } else {
            companion(d, op, word)
        };
        if extra != Extra::None {
            let payload = unpack(p, &self.bytes[4..]);
            i.operands[slot] =
                companion_operand(d, extra, payload).expect("validated compact Lua companion");
        } else if d == Dialect::Lua51 && op == 36 && !raw && self.bytes.len() > 4 {
            i.operands[slot] = Operand::Bytes(&self.bytes[4..]);
        }
        annotate(&mut i, d, form);
        i
    }

    /// Pack this view into an owned 32-byte [`crate::Inst`].
    ///
    /// Returns [`Error::Unsupported`] only for a grouped Lua 5.1 `CLOSURE` with
    /// more than four capture binding words.
    #[inline(always)]
    pub fn try_inst(&self) -> Result<crate::Inst> {
        let d = self.dialect();
        let op = self.code as u8;
        let form = d.form(op).ok_or(Error::Invalid)?;
        let be = self.tag & crate::TAG_BIG_ENDIAN != 0;
        let b0 = [self.bytes[0], self.bytes[1], self.bytes[2], self.bytes[3]];
        let word = if be {
            u32::from_be_bytes(b0)
        } else {
            u32::from_le_bytes(b0)
        };
        let raw = self.tag & crate::TAG_RAW_WORDS != 0;
        if !(d == Dialect::Lua51 && op == 36 && !raw && self.bytes.len() > 4) {
            let extra = if raw {
                Extra::None
            } else {
                companion(d, op, word)
            };
            let payload = if extra == Extra::None {
                0
            } else {
                let b4 = [self.bytes[4], self.bytes[5], self.bytes[6], self.bytes[7]];
                if be {
                    u32::from_be_bytes(b4)
                } else {
                    u32::from_le_bytes(b4)
                }
            };
            return crate::inst::pack_decoded(
                d,
                self.tag,
                self.ip,
                word,
                form,
                extra,
                payload,
                self.bytes.len(),
                op,
            );
        }
        let p = self.profile();
        let bindings = &self.bytes[4..];
        if !bindings.len().is_multiple_of(4) || bindings.len() > 255 * 4 {
            return Err(Error::Operand);
        }
        for binding in bindings.as_chunks::<4>().0 {
            crate::chunk::Capture::from_word(p, binding)?;
        }
        let count = bindings.len() / 4;
        if count > crate::inst::MAX_INLINE_CAPTURES {
            return Err(Error::Unsupported);
        }
        let mut tail = [0u32; crate::inst::MAX_INLINE_CAPTURES];
        for (dst, src) in tail.iter_mut().zip(bindings.as_chunks::<4>().0) {
            *dst = unpack(p, src);
        }
        Ok(crate::inst::pack_closure(
            self.tag,
            self.ip,
            word,
            form,
            tail,
            count as u8,
            self.bytes.len() as u8,
        ))
    }

    /// Format this compact view without constructing a `304`-byte [`Instruction`].
    #[cfg(feature = "format")]
    #[inline]
    pub fn format(
        &self,
        syntax: varcha_core::Syntax,
        out: &mut dyn core::fmt::Write,
    ) -> core::fmt::Result {
        <Self as CompactRecordView<'_>>::format_view(self, syntax, out)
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
    fn operands(&self) -> [varcha_core::Operand<'a>; 5] {
        self.operands()
    }

    #[inline]
    fn expand(&self) -> Instruction<'a> {
        self.expand()
    }

    #[inline]
    fn try_record(&self) -> Result<Self::Record> {
        self.try_inst()
    }

    #[cfg(feature = "format")]
    #[inline]
    fn format_view(
        &self,
        syntax: varcha_core::Syntax,
        out: &mut dyn core::fmt::Write,
    ) -> core::fmt::Result {
        if syntax != varcha_core::Syntax::Default {
            return Err(core::fmt::Error);
        }
        if let Ok(inst) = self.try_inst() {
            crate::format_inst(&inst, out)
        } else {
            crate::format(&self.expand(), syntax, out)
        }
    }
}

impl CompactBackend for CompactDecoder {
    const TARGET: Target = Target::Lua;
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
