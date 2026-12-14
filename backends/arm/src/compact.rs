//! Borrowed Arm instructions. Both stream operations use the same validated
//! word reader and layout selection. Only expansion needs the IP-dependent
//! operands of a common A64 form.
use super::*;
use a64::base::{self, Head, Kind};
use varcha_core::Summary;

/// A reusable AArch64 reader.
#[derive(Clone, Debug)]
pub struct CompactDecoder {
    profile: Profile,
}

/// An immutable view borrowing one instruction and its decoder. The source
/// can begin at any byte offset in memory. Only the logical IP must be aligned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactInstruction<'a> {
    profile: &'a Profile,
    bytes: &'a EncodedWord,
    ip: u64,
    modifiers: u64,
    code: u32,
    // ITSTATE fits eight bits and VPTSTATE fits five. Store both without
    // deriving them from instruction modifiers. Bit 15 marks unavailability.
    context: u16,
    flow: Flow,
    kind: Kind,
}

const UNAVAILABLE: u16 = 1 << 15;

impl CompactDecoder {
    /// A reader for `profile`. Returns [`Error::Profile`] when
    /// [`check_profile`] rejects it.
    pub fn new(profile: Profile) -> Result<Self> {
        check_profile(profile)?;
        Ok(Self { profile })
    }
    /// The profile this reader decodes with.
    pub const fn profile(&self) -> Profile {
        self.profile
    }

    /// Decode one instruction, preserving the caller's state on failure.
    #[inline]
    pub fn read<'a>(
        &'a self,
        bytes: &'a [u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(CompactInstruction<'a>, State)> {
        let (source, h, next) = self.recognize(bytes, ip, state, final_input)?;
        debug_assert!(state.a <= 255 && state.b <= 31);
        let context =
            state.a as u16 | (state.b as u16) << 8 | if h.available() { 0 } else { UNAVAILABLE };
        Ok((
            CompactInstruction {
                profile: &self.profile,
                bytes: source,
                ip,
                modifiers: h.modifiers,
                code: h.code(),
                context,
                flow: h.flow(),
                kind: h.kind(),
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
        let (source, h, next) = self.recognize(bytes, ip, state, final_input)?;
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
            next,
        ))
    }

    #[inline(always)]
    fn recognize<'a>(
        &self,
        bytes: &'a [u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(&'a EncodedWord, Head, State)> {
        let (source, w) = word(&self.profile, bytes, ip, state, final_input)?;
        #[cfg(feature = "wip-arm32")]
        if self.profile.mode != 64 {
            let (head, next) = self.legacy(source, w, ip, state)?;
            return Ok((source, head, next));
        }
        // SVE words skip the common selector, which has no SVE layout.
        // Choosing the function keeps one call site and no branch in the
        // inlined reader.
        let selector: fn(&Profile, u32) -> Result<Option<Head>> = if sve::matches(w) {
            base::scalable
        } else {
            base::select
        };
        let head = match selector(&self.profile, w)? {
            Some(h) => h,
            None => self.extended(source, w, ip)?,
        };
        // A64 requires and keeps the empty state.
        Ok((source, head, state))
    }

    #[inline(never)]
    fn extended(&self, source: &[u8], w: u32, ip: u64) -> Result<Head> {
        // The SVE words that SME claims, the SME groups (op0 1, op1 0000)
        // and SMSTART and SMSTOP: with the SVE words of base::scalable,
        // exactly the words for which sme::matches or sve::matches holds.
        // None of them is an Advanced SIMD word.
        if sve::matches(w) || w & 0x9e00_0000 == 0x8000_0000 || w >> 24 == 0xd5 && sme::matches(w) {
            return self.scalable(source, w, ip);
        }
        if let Some(h) = a64::simd::brief(&self.profile, w)? {
            return Ok(h);
        }
        if let Some(head) = a64::brief(&self.profile, w) {
            return head;
        }
        self.remainder(source, w, ip)
    }

    // Kept apart so that the recipe's frame stays off the path of the
    // other extensions.
    #[inline(never)]
    fn scalable(&self, source: &[u8], w: u32, ip: u64) -> Result<Head> {
        // The Advanced SIMD group never overlaps these, so the order of
        // the general reader reduces to SME before SVE.
        if !sme::matches(w) {
            return sve::brief(&self.profile, w);
        }
        match sme::brief(&self.profile, w)? {
            Some(h) => Ok(h),
            None => self.remainder(source, w, ip),
        }
    }

    #[inline(never)]
    fn remainder(&self, source: &[u8], w: u32, ip: u64) -> Result<Head> {
        let mut i = Instruction::new(self.profile, ip, source, 0, "");
        a64::extended(&mut i, w)?;
        Ok(Head::extended(i.code, i.modifiers, i.available).with_flow(i.flow))
    }

    #[cfg(feature = "wip-arm32")]
    #[inline(never)]
    fn legacy(&self, source: &[u8], w: u32, ip: u64, state: State) -> Result<(Head, State)> {
        let mut i = Instruction::new(self.profile, ip, source, 0, "");
        let next = legacy(&mut i, w, state)?;
        Ok((
            Head::extended(i.code, i.modifiers, i.available).with_flow(i.flow),
            next,
        ))
    }
}

impl<'a> CompactInstruction<'a> {
    /// The decoder's profile.
    pub const fn profile(&self) -> &'a Profile {
        self.profile
    }
    /// Address of the instruction.
    pub const fn ip(&self) -> u64 {
        self.ip
    }
    /// The encoded bytes, borrowed from the input. A64 uses four.
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
    /// Encoded length in bytes, four for A64.
    pub const fn len(&self) -> usize {
        self.bytes().len()
    }
    /// Always false. A decoded instruction has at least one byte.
    pub const fn is_empty(&self) -> bool {
        self.bytes().is_empty()
    }
    /// Form ID.
    pub const fn code(&self) -> u32 {
        self.code
    }
    /// Decoder modifiers.
    pub const fn modifiers(&self) -> u64 {
        self.modifiers
    }
    /// Structural control flow.
    pub const fn flow(&self) -> Flow {
        self.flow
    }
    /// Whether the decoding profile supports this form.
    pub const fn is_available(&self) -> bool {
        self.context & UNAVAILABLE == 0
    }
    /// State before this instruction. A64 requires empty state.
    pub const fn state(&self) -> State {
        State {
            a: (self.context & 255) as u64,
            b: ((self.context >> 8) & 31) as u64,
        }
    }

    /// The summary of this view, equal to what [`CompactDecoder::scan`]
    /// returns for the same input. `position` is the instruction's offset
    /// in the caller's input.
    pub fn summary(&self, position: usize) -> Summary {
        Summary {
            position,
            ip: self.ip,
            len: self.len(),
            advance: self.len() as u64,
            code: self.code,
            flow: self.flow,
            available: self.is_available(),
        }
    }

    /// Build a view from the fields of an owned record.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_parts(
        profile: &'a Profile,
        bytes: &'a EncodedWord,
        ip: u64,
        modifiers: u64,
        code: u32,
        flow: Flow,
        kind: Kind,
        available: bool,
    ) -> Self {
        Self {
            profile,
            bytes,
            ip,
            modifiers,
            code,
            context: if available { 0 } else { UNAVAILABLE },
            flow,
            kind,
        }
    }

    pub(crate) const fn kind(&self) -> Kind {
        self.kind
    }

    pub(crate) fn a64_word(&self) -> u32 {
        // A64 instructions always use little-endian byte order.
        #[cfg(not(feature = "wip-arm32"))]
        let bytes = *self.bytes;
        #[cfg(feature = "wip-arm32")]
        let bytes = self.bytes.try_into().expect("validated A64 word");
        u32::from_le_bytes(bytes)
    }
    /// Mnemonic in lower case. Extension forms decode the word again to
    /// find it.
    pub fn mnemonic(&self) -> &'static str {
        if self.kind == Kind::Extended {
            self.extended_name()
        } else {
            self.kind.name(self.a64_word())
        }
    }

    /// Operand slots in architectural order. Common integer, branch and
    /// transfer layouts extract operands directly from the word and IP.
    pub fn operands(&self) -> [Operand<'a>; 5] {
        match self.kind {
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
        if matches!(self.kind, Kind::Extended | Kind::Scalable | Kind::Matrix) {
            return self.replay();
        }
        let mut i = Instruction::new(*self.profile, self.ip, self.bytes, 0, "");
        let h = Head::of(
            self.kind,
            self.code,
            self.modifiers,
            self.flow,
            self.is_available(),
        );
        h.fill(&mut i, self.a64_word())
            .expect("validated A64 layout");
        i
    }

    #[inline(never)]
    fn replay(&self) -> Instruction<'a> {
        let mut i = Instruction::new(*self.profile, self.ip, self.bytes, 0, "");
        #[cfg(feature = "wip-arm32")]
        if self.profile.mode != 64 {
            let state = self.state();
            let (_, w) =
                word(self.profile, self.bytes, self.ip, state, true).expect("validated Arm bytes");
            legacy(&mut i, w, state).expect("validated Arm instruction");
            return i;
        }
        let w = self.a64_word();
        match self.kind {
            Kind::Scalable => sve::decode(&mut i, w),
            Kind::Matrix => sme::decode(&mut i, w),
            _ => a64::extended(&mut i, w),
        }
        .expect("validated A64 extension");
        i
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
                assert_eq!(v.kind, Kind::Simd);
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
            assert_ne!(v.kind, Kind::Simd);
            assert_eq!(
                v.expand(),
                decode(A64, &b, 0, State::default(), true).unwrap().0
            );
        }
    }
}
