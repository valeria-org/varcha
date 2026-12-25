//! Borrowed Arm instructions. Both stream operations use the same validated
//! word reader and layout selection. Only expansion needs the IP-dependent
//! operands of a common A64 form.
use super::*;
use a64::base::{self, Head, Kind};
use varcha_core::Summary;

/// A reusable Arm reader for A64, A32, T32 and 16-bit Thumb.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactDecoder {
    pub(crate) profile: Profile,
}

const _: () = assert!(core::mem::size_of::<CompactDecoder>() <= 40);

/// Encoded word view plus compact metadata. Every variant fits in 16 bytes so
/// [`CompactInstruction`] stays within 40 bytes in safe Rust.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Span<'a> {
    A64 {
        bytes: &'a [u8; 4],
        code: u32,
        flow: Flow,
        kind: Kind,
        available: bool,
    },
    Legacy4 {
        bytes: &'a [u8; 4],
        code: u32,
        flow: Flow,
        it: u8,
        // Bits 0..=4 hold VPTSTATE (0..=31); bit 7 marks unavailability.
        vpt_unavail: u8,
    },
    Legacy2 {
        bytes: &'a [u8; 2],
        code: u32,
        flow: Flow,
        it: u8,
        vpt_unavail: u8,
    },
}

/// An immutable view borrowing one instruction and its decoder. The source
/// can begin at any byte offset in memory. Only the logical IP must be aligned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactInstruction<'a> {
    profile: &'a Profile,
    ip: u64,
    modifiers: u64,
    span: Span<'a>,
}

const UNAVAILABLE: u8 = 1 << 7;

impl CompactDecoder {
    /// A reader for `profile`. Returns [`Error::Profile`] when
    /// [`check_profile`] rejects it.
    #[inline]
    pub fn new(profile: Profile) -> Result<Self> {
        check_profile(profile)?;
        Ok(Self { profile })
    }
    /// The profile this reader decodes with.
    #[inline]
    pub const fn profile(&self) -> Profile {
        self.profile
    }

    /// Decode one instruction, preserving the caller's state on failure.
    #[inline(always)]
    pub fn read<'a>(
        &'a self,
        bytes: &'a [u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(CompactInstruction<'a>, State)> {
        let (modifiers, span, next) = if self.profile.mode == 64 {
            let (source, h) = self.recognize(bytes, ip, state, final_input)?;
            (
                h.modifiers,
                Span::A64 {
                    bytes: source,
                    code: h.code(),
                    flow: h.flow(),
                    kind: h.kind(),
                    available: h.available(),
                },
                state,
            )
        } else {
            self.legacy_span(bytes, ip, state, final_input)?
        };
        Ok((
            CompactInstruction {
                profile: &self.profile,
                ip,
                modifiers,
                span,
            },
            next,
        ))
    }

    /// Scan one instruction with the same boundary and state checks as `read`.
    #[inline]
    pub fn scan(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        position: usize,
        final_input: bool,
    ) -> Result<(Summary, State)> {
        if self.profile.mode != 64 {
            return self.scan_legacy(bytes, ip, state, position, final_input);
        }
        let (source, h) = self.recognize(bytes, ip, state, final_input)?;
        let len = source.len();
        Ok((
            Summary {
                position,
                ip,
                len,
                advance: len as u64,
                code: h.code(),
                flow: h.flow(),
                available: h.available(),
            },
            state,
        ))
    }

    #[inline(always)]
    pub(crate) fn recognize<'a>(
        &self,
        bytes: &'a [u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(&'a [u8; 4], Head)> {
        if ip & 3 != 0 {
            return Err(Error::Alignment);
        }
        if state != State::default() {
            return Err(Error::Context);
        }
        require(bytes, 4, final_input)?;
        // A64 forbids BIG_ENDIAN in check_profile, so the word is always LE.
        let source = bytes.first_chunk::<4>().expect("checked four-byte input");
        let w = u32::from_le_bytes(*source);
        // SVE (bits 28:25 == 0010) and primary SME (bit 31 == 1, bits 28:25
        // == 0000) both have `w & 0x1a00_0000 == 0` and have no common layout.
        // One test picks the function with one call site and no branch here.
        let selector: fn(&Profile, u32) -> Result<Option<Head>> = if w & 0x1a00_0000 == 0 {
            base::scalable
        } else {
            base::select
        };
        let head = match selector(&self.profile, w)? {
            Some(h) => h,
            None => self.extended(source, w, ip)?,
        };
        // A64 requires and keeps the empty state.
        Ok((source, head))
    }

    #[inline(never)]
    fn extended(&self, source: &[u8], w: u32, ip: u64) -> Result<Head> {
        // SMSTART and SMSTOP live in the system space (0xd5). A zero mask
        // names an unallocated PSTATE field and falls through to `remainder`.
        if w & !0x700 == 0xd503_407f {
            if w & 0x600 != 0 {
                return Ok(Head::of(
                    Kind::Matrix,
                    w & !0x600,
                    MATRIX,
                    Flow::Next,
                    self.profile.options & (SME | SME2) != 0,
                ));
            }
            return self.remainder(source, w, ip);
        }
        if let Some(h) = a64::simd::brief(&self.profile, w)? {
            return Ok(h);
        }
        if let Some(head) = a64::brief(&self.profile, w) {
            return head;
        }
        self.remainder(source, w, ip)
    }

    #[inline(never)]
    fn remainder(&self, source: &[u8], w: u32, ip: u64) -> Result<Head> {
        let mut i = Instruction::new(self.profile, ip, source, 0, "");
        a64::extended(&mut i, w)?;
        Ok(Head::extended(i.code, i.modifiers, i.available).with_flow(i.flow))
    }

    #[inline(never)]
    fn legacy_span<'a>(
        &self,
        bytes: &'a [u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(u64, Span<'a>, State)> {
        if self.profile.mode == 32 {
            if ip & 3 != 0 {
                return Err(Error::Alignment);
            }
            if ip >> 32 != 0 {
                return Err(Error::Range);
            }
            if state != State::default() {
                return Err(Error::Context);
            }
            require(bytes, 4, final_input)?;
            let b4 = bytes.first_chunk::<4>().expect("checked four-byte input");
            let w = if self.profile.options & BIG_ENDIAN != 0 {
                u32::from_be_bytes(*b4)
            } else {
                u32::from_le_bytes(*b4)
            };
            let (code, modifiers, flow, available, next) =
                arm32::recognize_a32(&self.profile, ip, w)?;
            return Ok((
                modifiers,
                Span::Legacy4 {
                    bytes: b4,
                    code,
                    flow,
                    it: 0,
                    vpt_unavail: if available { 0 } else { UNAVAILABLE },
                },
                next,
            ));
        }
        let (source, w) = word_legacy_checked(&self.profile, bytes, ip, state, final_input)?;
        let (code, modifiers, flow, available, next) = if source.len() == 2 {
            arm32::recognize_thumb16(&self.profile, ip, w, state)?
        } else {
            arm32::recognize_t32(&self.profile, ip, w, state)?
        };
        debug_assert!(state.a <= 255 && state.b <= 31);
        let it = state.a as u8;
        let vpt_unavail = (state.b as u8) | if available { 0 } else { UNAVAILABLE };
        let span = if let Some(b2) = source.first_chunk::<2>().filter(|_| source.len() == 2) {
            Span::Legacy2 {
                bytes: b2,
                code,
                flow,
                it,
                vpt_unavail,
            }
        } else {
            let b4 = source
                .first_chunk::<4>()
                .expect("validated four-byte Arm input");
            Span::Legacy4 {
                bytes: b4,
                code,
                flow,
                it,
                vpt_unavail,
            }
        };
        Ok((modifiers, span, next))
    }

    #[cold]
    #[inline(never)]
    fn scan_legacy(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        position: usize,
        final_input: bool,
    ) -> Result<(Summary, State)> {
        self.scan_legacy_hot(bytes, ip, state, position, final_input)
    }

    #[inline(never)]
    fn scan_legacy_hot(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        position: usize,
        final_input: bool,
    ) -> Result<(Summary, State)> {
        let (source, w) = word_legacy_checked(&self.profile, bytes, ip, state, final_input)?;
        let len = source.len();
        let (code, _modifiers, flow, available, next) =
            arm32::recognize_legacy(&self.profile, ip, w, len, state)?;
        Ok((
            Summary {
                position,
                ip,
                len,
                advance: len as u64,
                code,
                flow,
                available,
            },
            next,
        ))
    }
}

impl<'a> CompactInstruction<'a> {
    /// The decoder's profile.
    #[inline(always)]
    pub const fn profile(&self) -> Profile {
        *self.profile
    }
    /// Address of the instruction.
    #[inline]
    pub const fn ip(&self) -> u64 {
        self.ip
    }
    /// The encoded bytes, borrowed from the input. Two for narrow Thumb, four otherwise.
    #[inline]
    pub const fn bytes(&self) -> &'a [u8] {
        match self.span {
            Span::A64 { bytes, .. } | Span::Legacy4 { bytes, .. } => bytes,
            Span::Legacy2 { bytes, .. } => bytes,
        }
    }
    /// Encoded length in bytes: two for narrow Thumb, four otherwise.
    #[inline]
    pub const fn len(&self) -> usize {
        match self.span {
            Span::Legacy2 { .. } => 2,
            Span::A64 { .. } | Span::Legacy4 { .. } => 4,
        }
    }
    /// Always false. A decoded instruction has at least one byte.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        false
    }
    /// Logical address advance in bytes: two for narrow Thumb, four otherwise.
    #[inline]
    pub const fn advance(&self) -> u64 {
        self.len() as u64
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
    /// Form ID.
    #[inline]
    pub const fn code(&self) -> u32 {
        match self.span {
            Span::A64 { code, .. } | Span::Legacy4 { code, .. } | Span::Legacy2 { code, .. } => {
                code
            }
        }
    }
    /// Decoder modifiers.
    #[inline]
    pub const fn modifiers(&self) -> u64 {
        self.modifiers
    }
    /// Structural control flow.
    #[inline]
    pub const fn flow(&self) -> Flow {
        match self.span {
            Span::A64 { flow, .. } | Span::Legacy4 { flow, .. } | Span::Legacy2 { flow, .. } => {
                flow
            }
        }
    }
    /// Whether the decoding profile supports this form.
    #[inline]
    pub const fn is_available(&self) -> bool {
        match self.span {
            Span::A64 { available, .. } => available,
            Span::Legacy4 { vpt_unavail, .. } | Span::Legacy2 { vpt_unavail, .. } => {
                vpt_unavail & UNAVAILABLE == 0
            }
        }
    }
    /// State before this instruction. A64 and A32 require empty state.
    #[inline]
    pub const fn state(&self) -> State {
        match self.span {
            Span::A64 { .. } => State { a: 0, b: 0 },
            Span::Legacy4 {
                it, vpt_unavail, ..
            }
            | Span::Legacy2 {
                it, vpt_unavail, ..
            } => State {
                a: it as u64,
                b: (vpt_unavail & 31) as u64,
            },
        }
    }

    /// The summary of this view, equal to what [`CompactDecoder::scan`]
    /// returns for the same input. `position` is the instruction's offset
    /// in the caller's input.
    #[inline]
    pub fn summary(&self, position: usize) -> Summary {
        Summary {
            position,
            ip: self.ip,
            len: self.len(),
            advance: self.len() as u64,
            code: self.code(),
            flow: self.flow(),
            available: self.is_available(),
        }
    }

    /// Build a view from the fields of an owned A64 record.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_parts(
        profile: &'a Profile,
        bytes: &'a [u8; 4],
        ip: u64,
        modifiers: u64,
        code: u32,
        flow: Flow,
        kind: Kind,
        available: bool,
    ) -> Self {
        Self {
            profile,
            ip,
            modifiers,
            span: Span::A64 {
                bytes,
                code,
                flow,
                kind,
                available,
            },
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_parts_two(
        profile: &'a Profile,
        bytes: &'a [u8; 2],
        ip: u64,
        modifiers: u64,
        code: u32,
        state: State,
        flow: Flow,
        available: bool,
    ) -> Self {
        let it = state.a as u8;
        let vpt_unavail = (state.b as u8) | if available { 0 } else { UNAVAILABLE };
        Self {
            profile,
            ip,
            modifiers,
            span: Span::Legacy2 {
                bytes,
                code,
                flow,
                it,
                vpt_unavail,
            },
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_parts_four_legacy(
        profile: &'a Profile,
        bytes: &'a [u8; 4],
        ip: u64,
        modifiers: u64,
        code: u32,
        state: State,
        flow: Flow,
        available: bool,
    ) -> Self {
        let it = state.a as u8;
        let vpt_unavail = (state.b as u8) | if available { 0 } else { UNAVAILABLE };
        Self {
            profile,
            ip,
            modifiers,
            span: Span::Legacy4 {
                bytes,
                code,
                flow,
                it,
                vpt_unavail,
            },
        }
    }

    #[inline]
    pub(crate) const fn kind(&self) -> Kind {
        match self.span {
            Span::A64 { kind, .. } => kind,
            Span::Legacy4 { .. } | Span::Legacy2 { .. } => Kind::Extended,
        }
    }

    #[inline]
    pub(crate) fn a64_word(&self) -> u32 {
        // A64 instructions always use little-endian byte order.
        match self.span {
            Span::A64 { bytes, .. } | Span::Legacy4 { bytes, .. } => u32::from_le_bytes(*bytes),
            Span::Legacy2 { .. } => unreachable!("validated A64 word"),
        }
    }

    pub(crate) fn legacy_word(&self) -> u32 {
        let big = self.profile.options & BIG_ENDIAN != 0;
        match self.span {
            Span::Legacy2 { bytes, .. } => {
                if big {
                    u16::from_be_bytes(*bytes) as u32
                } else {
                    u16::from_le_bytes(*bytes) as u32
                }
            }
            Span::Legacy4 { bytes, .. } | Span::A64 { bytes, .. } => {
                if big {
                    u32::from_be_bytes(*bytes)
                } else if self.profile.mode == 16 {
                    u32::from_le_bytes(*bytes).rotate_left(16)
                } else {
                    u32::from_le_bytes(*bytes)
                }
            }
        }
    }
    /// Mnemonic in lower case. Extension forms decode the word again to
    /// find it.
    pub fn mnemonic(&self) -> &'static str {
        let kind = self.kind();
        if kind == Kind::Extended {
            self.extended_name()
        } else {
            kind.name(self.a64_word())
        }
    }

    /// Operand slots in architectural order. Common integer, branch and
    /// transfer layouts extract operands directly from the word and IP.
    pub fn operands(&self) -> [Operand<'a>; 5] {
        match self.kind() {
            Kind::Extended => self.expanded_operands(),
            k => {
                let mut out = [Operand::None; 5];
                if k == Kind::Transfer {
                    load::write_operands(self.a64_word(), self.ip, &mut out);
                } else {
                    k.write_operands(self.a64_word(), self.ip, &mut out);
                }
                out
            }
        }
    }

    // Keep the 304-byte temporary off the plain getters' stack frames.
    #[inline(never)]
    fn extended_name(&self) -> &'static str {
        self.replay().mnemonic
    }
    #[inline(never)]
    fn expanded_operands(&self) -> [Operand<'a>; 5] {
        self.expand().operands
    }

    /// Obtain the editable record and ordinary effects. Expand once if
    /// repeatedly using operands or analysis on an extension form.
    pub fn expand(&self) -> Instruction<'a> {
        let kind = self.kind();
        if matches!(kind, Kind::Extended | Kind::Scalable | Kind::Matrix) {
            return self.replay();
        }
        let mut i = Instruction::new(*self.profile, self.ip, self.bytes(), 0, "");
        let h = Head::of(
            kind,
            self.code(),
            self.modifiers,
            self.flow(),
            self.is_available(),
        );
        h.fill(&mut i, self.a64_word())
            .expect("validated A64 layout");
        i
    }

    #[inline(never)]
    fn replay(&self) -> Instruction<'a> {
        let mut i = Instruction::new(*self.profile, self.ip, self.bytes(), 0, "");
        if self.profile.mode != 64 {
            let state = self.state();
            let w = self.legacy_word();
            legacy(&mut i, w, state).expect("validated Arm instruction");
            return i;
        }
        let w = self.a64_word();
        match self.kind() {
            Kind::Scalable => sve::decode(&mut i, w),
            Kind::Matrix => sme::decode(&mut i, w),
            _ => a64::extended(&mut i, w),
        }
        .expect("validated A64 extension");
        i
    }
}

impl<'a> varcha_core::CompactRecordView<'a> for CompactInstruction<'a> {
    type Record = Inst;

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
        let inst = self.try_inst().map_err(|_| core::fmt::Error)?;
        crate::format_inst(&inst, self.profile(), out)
    }
}

impl varcha_core::CompactBackend for CompactDecoder {
    const TARGET: Target = Target::Arm;
    type View<'a>
        = CompactInstruction<'a>
    where
        Self: 'a;
    type Record = Inst;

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
        let (view, next) = self.read(bytes, ip, state, final_input)?;
        let len = view.len();
        Ok((view.to_inst(), len, len as u64, next))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simd_words_retain_a_compact_plan_even_when_disabled() {
        for options in [0, NO_FP, NO_ASIMD] {
            let p = A64.with_options(options);
            let d = CompactDecoder::new(p).unwrap();
            for (word, expected) in [
                (0x6f00_e411u32, "movi"),
                (0x4ea3_1ca3, "orr"),
                (0x4e08_0d00, "dup"),
                (0x4e03_1d80, "ins"),
                (0x0e62_86d7, "add"),
                (0x2f10_a739, "ushll"),
                (0x0e31_b800, "addv"),
                (0x4d40_c900, "ld1r"),
                (0x4cdf_7020, "ld1"),
                (0x5ef1_b863, "addp"),
                (0x4f80_1292, "fmla"),
                (0x4e20_d400, "fadd"),
            ] {
                let b = word.to_le_bytes();
                let (v, _) = d.read(&b, 4, State::default(), true).unwrap();
                assert_eq!(v.kind(), Kind::Simd);
                assert_eq!(v.is_available(), options == 0);
                assert_eq!(v.mnemonic(), expected);
                let full = decode(p, &b, 4, State::default(), true).unwrap().0;
                assert_eq!(v.expand(), full);
                assert_eq!(v.operands(), full.operands);
                assert_eq!(
                    d.scan(&b, 4, State::default(), 4, false).unwrap().0,
                    v.summary(4)
                );
            }
        }
    }

    #[test]
    fn overlapping_ordered_and_crypto_words_keep_their_own_decoders() {
        let d = CompactDecoder::new(A64).unwrap();
        for word in [
            0x0d01_8400u32,
            0x0d41_8400,
            0x4d01_8400,
            0x4d41_8400,
            0x4e28_4800,
            0x0ee0_e000,
            0x5e00_0000,
            0x9eae_0000,
            0x9eaf_0000,
        ] {
            let b = word.to_le_bytes();
            let (v, _) = d.read(&b, 0, State::default(), true).unwrap();
            assert_ne!(v.kind(), Kind::Simd);
            assert_eq!(
                v.expand(),
                decode(A64, &b, 0, State::default(), true).unwrap().0
            );
        }
    }

    #[test]
    fn scalable_and_smstart_dispatch_matches_general_reader() {
        for options in [0, SME, SME2, SVE | SME | SME2] {
            let p = A64.with_options(options);
            let d = CompactDecoder::new(p).unwrap();
            for word in [
                // UDF and unallocated op0=0, op1=0000 encodings under w & 0x1a00_0000 == 0
                0x0000_0000u32,
                0x0000_ffff,
                0x0001_0000,
                0x2000_0000,
                0x6100_0000,
                // Primary SME (valid and unallocated)
                0x8080_0000,
                0xa000_0000,
                0xc000_0000,
                0xc08a_4000,
                0xc100_0000,
                0xc120_8000,
                0xe000_0000,
                0x8000_0000,
                // SVE-space SME and neighboring SVE encodings
                0x04bf_5800,
                0x0420_5800,
                0x052e_8000,
                0x2520_4000,
                0x2520_7810,
                0x4400_c000,
                0x0420_0000,
                0x8400_0000,
                // SMSTART / SMSTOP: zero-mask unallocated and valid masks
                0xd503_407f,
                0xd503_417f,
                0xd503_427f,
                0xd503_437f,
                0xd503_467f,
                0xd503_477f,
            ] {
                let b = word.to_le_bytes();
                let compact = d.read(&b, 0x1000, State::default(), true);
                let general = decode(p, &b, 0x1000, State::default(), true);
                match (compact, general) {
                    (Ok((v, n1)), Ok((full, n2))) => {
                        assert_eq!(n1, n2, "{word:#010x} opt {options:#x}");
                        assert_eq!(v.code(), full.code, "{word:#010x} opt {options:#x}");
                        assert_eq!(
                            v.modifiers(),
                            full.modifiers,
                            "{word:#010x} opt {options:#x}"
                        );
                        assert_eq!(v.flow(), full.flow, "{word:#010x} opt {options:#x}");
                        assert_eq!(
                            v.is_available(),
                            full.available,
                            "{word:#010x} opt {options:#x}"
                        );
                        assert_eq!(v.expand(), full, "{word:#010x} opt {options:#x}");
                    }
                    (Err(e1), Err(e2)) => {
                        assert_eq!(e1, e2, "{word:#010x} opt {options:#x}");
                    }
                    (c, g) => panic!(
                        "{word:#010x} opt {options:#x}: compact={:?} general={:?}",
                        c.map(|(v, _)| v.code()),
                        g.map(|(f, _)| f.code),
                    ),
                }
            }
        }
    }
}
