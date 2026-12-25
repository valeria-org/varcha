//! Compact borrowed RISC-V instruction views and streaming scanner.
//!
//! [`CompactDecoder`] validates and reads 16-bit and 32-bit RISC-V
//! instructions into a 32-byte [`CompactInstruction`] view without building
//! a full [`Instruction`] record.

use crate::codec::{
    decode_word, entry_flow, finish_entry_avail, pack_head_ctx, populate, recognize_32_ctx,
    recognize_32_entry, recognize_compressed_ctx, recognize_compressed_entry,
    recognize_word_packed_ctx, unpack_err, unpack_flow,
};
use crate::forms::{Form, satisfied_ext_mask};
use crate::{check_profile, cold_fetch_short, cold_ip_err, ext, ip_bad_mask, opt};
use varcha_core::{Error, Flow, Instruction, Operand, Profile, Result, State, Summary, Target};

const FLAG_RV64: u32 = 1 << 28;
const FLAG_STRICT: u32 = 1 << 29;
const FLAG_NO_ALIASES: u32 = 1 << 30;
const FLAG_AVAILABLE: u32 = 1 << 31;

const _: () = assert!(
    ((FLAG_STRICT >> 29) as u64) == opt::STRICT
        && ((FLAG_NO_ALIASES >> 29) as u64) == opt::NO_ALIASES
);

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
    head_ctx: u64,
    ip_bad_mask: u64,
    extensions: u64,
    base_flags: u32,
    options: u32,
    mode: u8,
    rv64: bool,
}

const _: () = assert!(core::mem::size_of::<CompactDecoder>() <= 40);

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
        let sat_mask = satisfied_ext_mask(&profile);
        let rv64 = profile.mode == 64;
        let strict = profile.options & opt::STRICT != 0;
        Ok(Self {
            head_ctx: pack_head_ctx(rv64, sat_mask, strict),
            ip_bad_mask: ip_bad_mask(&profile),
            extensions: profile.extensions,
            base_flags: pack_flags(&profile, false),
            options: profile.options as u32,
            mode: profile.mode as u8,
            rv64,
        })
    }

    /// Return the profile configured on this decoder.
    #[inline]
    pub const fn profile(&self) -> Profile {
        unpack_profile(self.base_flags)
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
        if (ip & self.ip_bad_mask) != 0 {
            return Err(cold_ip_err(self.mode, ip));
        }
        let (len, packed) = if let Some(chunk4) = bytes.first_chunk::<4>() {
            let raw = u32::from_le_bytes(*chunk4);
            if (raw & 3) != 3 {
                (2usize, recognize_compressed_ctx(self.head_ctx, raw as u16))
            } else if (raw & 0x1c) == 0x1c {
                return Err(Error::Unsupported);
            } else {
                (4usize, recognize_32_ctx(self.head_ctx, raw))
            }
        } else {
            let (word, len) = cold_fetch_short(bytes, final_input)?;
            (len, recognize_word_packed_ctx(self.head_ctx, word, len))
        };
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
        if (ip & self.ip_bad_mask) != 0 {
            return Err(cold_ip_err(self.mode, ip));
        }
        let (word, slice, entry) = if let Some(chunk4) = bytes.first_chunk::<4>() {
            let raw = u32::from_le_bytes(*chunk4);
            if (raw & 3) != 3 {
                let w = raw & 0xffff;
                (
                    w,
                    &chunk4[..2],
                    recognize_compressed_entry(self.rv64, w as u16),
                )
            } else if (raw & 0x1c) == 0x1c {
                return Err(Error::Unsupported);
            } else {
                (raw, &chunk4[..], recognize_32_entry(self.rv64, raw))
            }
        } else {
            let (word, len) = cold_fetch_short(bytes, final_input)?;
            let e = if len == 2 {
                recognize_compressed_entry(self.rv64, word as u16)
            } else {
                recognize_32_entry(self.rv64, word)
            };
            (word, &bytes[..len], e)
        };
        let avail_flag = finish_entry_avail(self.head_ctx, entry)?;
        Ok((
            CompactInstruction {
                bytes: slice,
                ip,
                word,
                flags: self.base_flags | avail_flag,
            },
            state,
        ))
    }

    /// Decode one instruction directly into an owned 32-byte [`crate::Inst`].
    #[inline(always)]
    pub fn decode_inst(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<crate::Inst> {
        if (ip & self.ip_bad_mask) != 0 {
            return Err(cold_ip_err(self.mode, ip));
        }
        let (word, len, packed) = if let Some(chunk4) = bytes.first_chunk::<4>() {
            let raw = u32::from_le_bytes(*chunk4);
            if (raw & 3) != 3 {
                let w = raw & 0xffff;
                (w, 2usize, recognize_compressed_ctx(self.head_ctx, w as u16))
            } else if (raw & 0x1c) == 0x1c {
                return Err(Error::Unsupported);
            } else {
                (raw, 4usize, recognize_32_ctx(self.head_ctx, raw))
            }
        } else {
            let (word, len) = cold_fetch_short(bytes, final_input)?;
            (
                word,
                len,
                recognize_word_packed_ctx(self.head_ctx, word, len),
            )
        };
        if packed & 0x8000_0000 != 0 {
            return Err(unpack_err(packed));
        }
        Ok(crate::inst::from_fields(
            ip,
            self.extensions,
            word,
            self.options,
            packed & 0xffff,
            self.mode,
            len as u8,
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

    /// Return the logical address advance in bytes (`2` or `4`).
    #[inline]
    pub const fn advance(&self) -> u64 {
        self.bytes.len() as u64
    }

    /// Return the raw 16-bit (zero-extended) or 32-bit instruction word.
    #[inline]
    pub const fn word(&self) -> u32 {
        self.word
    }

    #[inline(always)]
    fn entry(&self) -> u32 {
        let rv64 = (self.flags & FLAG_RV64) != 0;
        if self.bytes.len() == 2 {
            recognize_compressed_entry(rv64, self.word as u16)
        } else {
            recognize_32_entry(rv64, self.word)
        }
    }

    /// Return the form ID matching [`Instruction::code`].
    #[inline]
    pub fn code(&self) -> u32 {
        self.entry() & 0xffff
    }

    /// Return the canonical [`Form`].
    #[inline]
    fn form(&self) -> Option<Form> {
        Form::from_code(self.code())
    }

    /// Return the structural control-flow class.
    #[inline]
    pub fn flow(&self) -> Flow {
        let e = self.entry();
        if e == 0 {
            Flow::Next
        } else {
            entry_flow(e, self.word)
        }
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
    #[inline]
    pub fn summary(&self, position: usize) -> Summary {
        let e = self.entry();
        Summary {
            position,
            ip: self.ip,
            len: self.bytes.len(),
            advance: self.bytes.len() as u64,
            code: e & 0xffff,
            flow: if e == 0 {
                Flow::Next
            } else {
                entry_flow(e, self.word)
            },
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
    #[inline]
    pub fn to_inst(&self) -> crate::Inst {
        let e = self.entry();
        debug_assert!(e != 0);
        let mode = if (self.flags & FLAG_RV64) != 0 {
            64
        } else {
            32
        };
        let extensions = (self.flags & (ext::MASK as u32)) as u64;
        let options = (self.flags >> 29) & 3;
        crate::inst::from_fields(
            self.ip,
            extensions,
            self.word,
            options,
            e & 0xffff,
            mode,
            self.bytes.len() as u8,
            entry_flow(e, self.word),
            self.is_available(),
        )
    }

    /// Alias for [`Self::to_inst`].
    #[inline]
    pub fn inst(&self) -> crate::Inst {
        self.to_inst()
    }

    /// Convert this borrowed view into its owned 32-byte [`crate::Inst`] record.
    #[inline]
    pub fn try_inst(&self) -> Result<crate::Inst> {
        Ok(self.to_inst())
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
        syntax: varcha_core::Syntax,
        out: &mut dyn core::fmt::Write,
    ) -> core::fmt::Result {
        if syntax != varcha_core::Syntax::Default {
            return Err(core::fmt::Error);
        }
        let mode = if (self.flags & FLAG_RV64) != 0 {
            64
        } else {
            32
        };
        let options = (self.flags >> 29) & 3;
        let code = self.entry() & 0xffff;
        let mut buf = crate::format::StackBuf::new();
        if crate::format::format_word(mode, options, self.ip, self.word, code, &mut buf).is_some() {
            return out.write_str(buf.as_str());
        }
        buf.clear();
        let full = self.expand();
        if crate::render(
            &full,
            &mut varcha_core::printing::Printer::plain(&mut buf, varcha_core::Syntax::Default),
        )
        .is_ok()
        {
            out.write_str(buf.as_str())
        } else {
            crate::render(
                &full,
                &mut varcha_core::printing::Printer::plain(out, varcha_core::Syntax::Default),
            )
        }
    }
}

impl varcha_core::CompactBackend for CompactDecoder {
    const TARGET: Target = Target::Riscv;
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
        let inst = self.decode_inst(bytes, ip, final_input)?;
        let len = inst.len();
        Ok((inst, len, len as u64, state))
    }
}
