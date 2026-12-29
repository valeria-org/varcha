//! Compact borrowed Power instruction views and streaming scanner.
//!
//! [`CompactDecoder`] validates and reads 2- and 4-byte VLE, 4-byte classic,
//! and 8-byte POWER10 prefixed instructions into a 32-byte
//! [`CompactInstruction`] view without allocating or building a full
//! [`Instruction`] upfront.

use crate::{
    check_profile, classic_unavail_mask, decode_words, fetch_words_checked, opt, read_word,
    recognize_classic_4b_fast, recognize_classic_4b_mode_opts, recognize_prefixed_8b_mode_opts,
    recognize_words, unpack_err, unpack_packed_head,
};
use varcha_core::{Error, Flow, Instruction, Operand, Profile, Result, State, Summary, Target};

const FLAG_MODE64: u32 = 1 << 0;
const OPT_SHIFT: u32 = 1;
const OPT_MASK: u32 = opt::MASK as u32;
const FLOW_SHIFT: u32 = 9;
const FLOW_MASK: u32 = 0b111;
const FLAG_AVAILABLE: u32 = 1 << 12;

#[inline(always)]
const fn pack_meta_base(profile: &Profile) -> u32 {
    let mut meta = (profile.options as u32 & OPT_MASK) << OPT_SHIFT;
    if profile.mode == 64 {
        meta |= FLAG_MODE64;
    }
    meta
}

#[inline(always)]
const fn pack_meta_with_base(base_meta: u32, flow: Flow, available: bool) -> u32 {
    base_meta
        | ((flow as u32 & FLOW_MASK) << FLOW_SHIFT)
        | if available { FLAG_AVAILABLE } else { 0 }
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactDecoder {
    ip_bad_mask: u64,
    options: u64,
    mode: u32,
    base_meta: u32,
    base_inst_meta: u32,
    unavail_mask: u8,
}

const _: () = assert!(core::mem::size_of::<CompactDecoder>() == 32);

/// Borrowed 32-byte view of one decoded Power instruction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactInstruction<'a> {
    bytes: &'a [u8],
    ip: u64,
    w0: u32,
    meta: u32,
}

const _: () = assert!(core::mem::size_of::<CompactInstruction<'_>>() == 32);

#[cold]
#[inline(never)]
fn ip_error(ip: u64) -> Error {
    if ip & 3 != 0 {
        Error::Alignment
    } else {
        Error::Range
    }
}

#[cold]
#[inline(never)]
fn short_error(bytes_len: usize, need: usize, final_input: bool) -> Error {
    if final_input {
        Error::Truncated
    } else {
        Error::NeedMore(need - bytes_len)
    }
}

impl CompactDecoder {
    /// Construct a compact decoder for `profile`.
    #[inline]
    pub fn new(profile: Profile) -> Result<Self> {
        check_profile(profile)?;
        let vle = (profile.options & opt::VLE) != 0;
        let ip_bad_mask = (if vle { 1 } else { 3 })
            | (if profile.mode == 32 {
                0xffff_ffff_0000_0000
            } else {
                0
            });
        let base_meta = pack_meta_base(&profile);
        let base_inst_meta = crate::inst::base_meta(&profile);
        let unavail_mask = classic_unavail_mask(profile.mode, profile.options);
        Ok(Self {
            ip_bad_mask,
            options: profile.options,
            mode: profile.mode,
            base_meta,
            base_inst_meta,
            unavail_mask,
        })
    }

    /// Return the profile configured on this decoder.
    #[inline(always)]
    pub const fn profile(&self) -> Profile {
        Profile::new(Target::Power, self.mode).with_options(self.options)
    }

    #[inline(always)]
    fn read_word_classic(&self, bytes: &[u8; 4]) -> u32 {
        if (self.options & opt::LITTLE_ENDIAN) != 0 {
            u32::from_le_bytes(*bytes)
        } else {
            u32::from_be_bytes(*bytes)
        }
    }

    #[cold]
    #[inline(never)]
    fn scan_vle(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        position: usize,
        final_input: bool,
    ) -> Result<(Summary, State)> {
        let p = self.profile();
        let (w0, w1, len) = fetch_words_checked(&p, bytes, ip, state, final_input)?;
        let head = recognize_words(&p, ip, w0, w1, len)?;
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

    #[cold]
    #[inline(never)]
    fn read_vle<'a>(
        &self,
        bytes: &'a [u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(CompactInstruction<'a>, State)> {
        let p = self.profile();
        let (w0, w1, len) = fetch_words_checked(&p, bytes, ip, state, final_input)?;
        let head = recognize_words(&p, ip, w0, w1, len)?;
        Ok((
            CompactInstruction {
                bytes: &bytes[..len],
                ip,
                w0,
                meta: pack_meta_with_base(self.base_meta, head.flow, head.available),
            },
            state,
        ))
    }

    #[cold]
    #[inline(never)]
    fn decode_inst_vle(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<crate::Inst> {
        let p = self.profile();
        let (w0, w1, len) = fetch_words_checked(&p, bytes, ip, State::default(), final_input)?;
        let head = recognize_words(&p, ip, w0, w1, len)?;
        Ok(crate::inst::from_head(&p, ip, w0, w1, len, head))
    }

    #[inline(never)]
    fn decode_inst_prefixed(
        &self,
        bytes: &[u8],
        ip: u64,
        w0: u32,
        final_input: bool,
    ) -> Result<crate::Inst> {
        if (self.options & opt::POWER10) == 0 {
            return Err(Error::Unsupported);
        }
        if ip & 63 == 60 {
            return Err(Error::Alignment);
        }
        let Some(chunk8) = bytes.first_chunk::<8>() else {
            return Err(short_error(bytes.len(), 8, final_input));
        };
        let w1 = self.read_word_classic(&[chunk8[4], chunk8[5], chunk8[6], chunk8[7]]);
        let packed = recognize_prefixed_8b_mode_opts(self.mode, self.options, ip, w0, w1);
        if (packed as i64) < 0 {
            return Err(unpack_err(packed));
        }
        Ok(crate::inst::from_packed_prefixed_8b(
            self.base_inst_meta,
            ip,
            w0,
            w1,
            packed,
        ))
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
        if (self.options & opt::VLE) != 0 {
            return self.scan_vle(bytes, ip, state, position, final_input);
        }
        if (ip & self.ip_bad_mask) != 0 {
            return Err(ip_error(ip));
        }
        if (state.a | state.b) != 0 {
            return Err(Error::Context);
        }
        let Some(chunk4) = bytes.first_chunk::<4>() else {
            return Err(short_error(bytes.len(), 4, final_input));
        };
        let w0 = self.read_word_classic(chunk4);
        if (w0 >> 26) != 1 {
            let head = unpack_packed_head(recognize_classic_4b_fast(
                self.mode,
                self.options,
                self.unavail_mask,
                w0,
            ))?;
            return Ok((
                Summary {
                    position,
                    ip,
                    len: 4,
                    advance: 4,
                    code: head.code,
                    flow: head.flow,
                    available: head.available,
                },
                state,
            ));
        }
        if (self.options & opt::POWER10) == 0 {
            return Err(Error::Unsupported);
        }
        if ip & 63 == 60 {
            return Err(Error::Alignment);
        }
        let Some(chunk8) = bytes.first_chunk::<8>() else {
            return Err(short_error(bytes.len(), 8, final_input));
        };
        let w1 = self.read_word_classic(&[chunk8[4], chunk8[5], chunk8[6], chunk8[7]]);
        let head = unpack_packed_head(recognize_prefixed_8b_mode_opts(
            self.mode,
            self.options,
            ip,
            w0,
            w1,
        ))?;
        Ok((
            Summary {
                position,
                ip,
                len: 8,
                advance: 8,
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
        if (self.options & opt::VLE) != 0 {
            return self.read_vle(bytes, ip, state, final_input);
        }
        if (ip & self.ip_bad_mask) != 0 {
            return Err(ip_error(ip));
        }
        if (state.a | state.b) != 0 {
            return Err(Error::Context);
        }
        let Some(chunk4) = bytes.first_chunk::<4>() else {
            return Err(short_error(bytes.len(), 4, final_input));
        };
        let w0 = self.read_word_classic(chunk4);
        if (w0 >> 26) != 1 {
            let packed = recognize_classic_4b_mode_opts(self.mode, self.options, w0);
            if (packed as i64) < 0 {
                return Err(unpack_err(packed));
            }
            let flow_bits = ((packed >> 32) as u32) & FLOW_MASK;
            let avail_bit = ((packed >> 40) as u32) & 1;
            return Ok((
                CompactInstruction {
                    bytes: &chunk4[..],
                    ip,
                    w0,
                    meta: self.base_meta
                        | (flow_bits << FLOW_SHIFT)
                        | if avail_bit != 0 { FLAG_AVAILABLE } else { 0 },
                },
                state,
            ));
        }
        if (self.options & opt::POWER10) == 0 {
            return Err(Error::Unsupported);
        }
        if ip & 63 == 60 {
            return Err(Error::Alignment);
        }
        let Some(chunk8) = bytes.first_chunk::<8>() else {
            return Err(short_error(bytes.len(), 8, final_input));
        };
        let w1 = self.read_word_classic(&[chunk8[4], chunk8[5], chunk8[6], chunk8[7]]);
        let packed = recognize_prefixed_8b_mode_opts(self.mode, self.options, ip, w0, w1);
        if (packed as i64) < 0 {
            return Err(unpack_err(packed));
        }
        let flow_bits = ((packed >> 32) as u32) & FLOW_MASK;
        let avail_bit = ((packed >> 40) as u32) & 1;
        Ok((
            CompactInstruction {
                bytes: &chunk8[..],
                ip,
                w0,
                meta: self.base_meta
                    | (flow_bits << FLOW_SHIFT)
                    | if avail_bit != 0 { FLAG_AVAILABLE } else { 0 },
            },
            state,
        ))
    }

    /// Decode one instruction directly into an owned 32-byte [`crate::Inst`].
    #[inline(always)]
    pub fn decode_inst(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<crate::Inst> {
        if (self.options & opt::VLE) != 0 {
            return self.decode_inst_vle(bytes, ip, final_input);
        }
        if (ip & self.ip_bad_mask) != 0 {
            return Err(ip_error(ip));
        }
        let Some(chunk4) = bytes.first_chunk::<4>() else {
            return Err(short_error(bytes.len(), 4, final_input));
        };
        let w0 = self.read_word_classic(chunk4);
        if (w0 >> 26) != 1 {
            let packed = recognize_classic_4b_fast(self.mode, self.options, self.unavail_mask, w0);
            if (packed as i64) < 0 {
                return Err(unpack_err(packed));
            }
            return Ok(crate::inst::from_packed_classic_4b(
                self.base_inst_meta,
                ip,
                w0,
                packed,
            ));
        }
        self.decode_inst_prefixed(bytes, ip, w0, final_input)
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
    pub fn to_inst(&self) -> crate::Inst {
        let w1 = self.w1();
        let len = self.bytes.len();
        let p = self.profile();
        let head = recognize_words(&p, self.ip, self.w0, w1, len)
            .expect("validated compact Power instruction");
        crate::inst::from_head(&p, self.ip, self.w0, w1, len, head)
    }

    /// Convert this borrowed view into its owned 32-byte [`crate::Inst`] record.
    #[inline]
    pub fn try_inst(&self) -> Result<crate::Inst> {
        Ok(self.to_inst())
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

    /// Format this compact view without constructing a `304`-byte [`Instruction`].
    #[cfg(feature = "format")]
    #[inline]
    pub fn format(
        &self,
        syntax: varcha_core::Syntax,
        out: &mut dyn core::fmt::Write,
    ) -> core::fmt::Result {
        <Self as varcha_core::CompactRecordView<'_>>::format_view(self, syntax, out)
    }
}

impl<'a> varcha_core::CompactRecordView<'a> for CompactInstruction<'a> {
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
        self.advance()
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
        _syntax: varcha_core::Syntax,
        out: &mut dyn core::fmt::Write,
    ) -> core::fmt::Result {
        crate::format_inst(&self.to_inst(), out)
    }
}

impl varcha_core::CompactBackend for CompactDecoder {
    const TARGET: Target = Target::Power;
    type View<'a>
        = CompactInstruction<'a>
    where
        Self: 'a;
    type Record = crate::Inst;

    #[inline]
    fn new(profile: Profile) -> Result<Self> {
        Self::new(profile)
    }

    #[inline]
    fn profile(&self) -> Profile {
        self.profile()
    }

    #[inline(always)]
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

    #[inline(always)]
    fn decode_record(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(Self::Record, usize, u64, State)> {
        if state != State::default() {
            self.scan(bytes, ip, state, 0, final_input)?;
            return Err(Error::Context);
        }
        let inst = self.decode_inst(bytes, ip, final_input)?;
        let len = inst.len();
        Ok((inst, len, len as u64, state))
    }
}
