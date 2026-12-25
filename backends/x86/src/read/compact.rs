//! Borrowed x86 records. Keep policy in the decoder and use the exact
//! instruction bytes for variable-size values. There is no backing arena.
use super::*;
use crate::inst::Packer;
use forms::plain::{Layout, recipe};
use varcha_core::Summary;

/// A reusable x86 decoder with a validated, immutable processor profile.
#[derive(Clone, Debug)]
pub struct CompactDecoder {
    profile: Profile,
}

const _: () = assert!(core::mem::size_of::<CompactDecoder>() <= 40);

/// A self-contained view over one instruction, borrowing its source and
/// decoder. Use `expand` for the editable representation and flag analysis.
/// Keeping the view is cheap. For repeated edits or repeated operand reads,
/// expand once and keep the result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactInstruction<'a> {
    profile: &'a Profile,
    bytes: &'a [u8],
    ip: u64,
    modifiers: u64,
    code: u32,
    plan: Plan,
    available: bool,
}

// Vectors here always fall through. Use the same three bytes as a
// plain instruction's offset, flow and layout for its validated fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Plan {
    Plain {
        layout: Layout,
        offset: u8,
        flow: Flow,
    },
    Packed(packed::Cached),
    Replay {
        offset: u8,
        flow: Flow,
    },
}

#[derive(Clone, Copy)]
pub(super) struct Head {
    code: u32,
    len: u8,
    offset: u8,
    flow: Flow,
    layout: Layout,
    modifiers: u64,
    /// Keeps the head above 16 bytes. rustc returns smaller aggregates
    /// packed into integers, and the inline readers then merged their
    /// heads as packed words and spilled them; a larger head returns
    /// through memory, which the optimizer splits into separate values.
    /// A word here measured 1 to 1.6 ns faster per summary than a byte,
    /// which shares a word with the form ID.
    _abi: u32,
}

/// A long-mode plain head with its REX and ModRM bytes for the record
/// fill, while summaries keep `Head`. Each byte field takes a word: beside
/// the form ID, the compiler packed the fields of a head that chooses its
/// bytes from words into one word and took them apart again.
#[derive(Clone, Copy)]
struct Plain {
    modifiers: u64,
    code: u32,
    len: usize,
    offset: usize,
    flow: Flow,
    layout: Layout,
    rex: u64,
    mr: u64,
}

impl CompactDecoder {
    /// A decoder for `profile`. Returns
    /// [`Error::Profile`](varcha_core::Error::Profile) when
    /// [`check_profile`](crate::check_profile) rejects the profile.
    #[inline]
    pub fn new(profile: Profile) -> Result<Self> {
        check(profile)?;
        Ok(Self { profile })
    }

    /// The validated profile this decoder reads with.
    pub const fn profile(&self) -> Profile {
        self.profile
    }

    /// Decode one instruction into a packed record with all explicit
    /// operands. Effects are computed on request. Errors and structural
    /// policy match `decode`.
    #[inline(always)]
    pub fn decode_inst(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<Inst> {
        Ok(self.decode_inst_len(bytes, ip, final_input)?.0)
    }

    /// Decode the instruction at `*position` in `bytes` into a packed
    /// record, as `decode_inst`, and on success advance `position` past it
    /// and `ip` by its length in the mode's address width. The next start
    /// comes directly from the reader rather than from the record's
    /// length field, so a decoding loop does not wait on packing it.
    ///
    /// ```
    /// use varcha_x86::{CompactDecoder, DEFAULT};
    /// let decoder = CompactDecoder::new(DEFAULT).unwrap();
    /// let code = [0x48, 0x8b, 0x44, 0x24, 0x20, 0xc3];
    /// let (mut position, mut ip) = (0, 0x1000);
    /// let mov = decoder.decode_inst_next(&code, &mut position, &mut ip, true).unwrap();
    /// assert_eq!((mov.mnemonic(), position, ip), ("mov", 5, 0x1005));
    /// let ret = decoder.decode_inst_next(&code, &mut position, &mut ip, true).unwrap();
    /// assert_eq!((ret.mnemonic(), position), ("ret", 6));
    /// ```
    #[inline(always)]
    pub fn decode_inst_next(
        &self,
        bytes: &[u8],
        position: &mut usize,
        ip: &mut u64,
        final_input: bool,
    ) -> Result<Inst> {
        let source = bytes.get(*position..).ok_or(Error::Range)?;
        let (inst, len) = self.decode_inst_len(source, *ip, final_input)?;
        *position += len;
        // `Profile::next_ip` for a validated x86 mode: keep the mode's 16,
        // 32 or 64 low bits.
        let mode = self.profile.mode;
        let next = ip.wrapping_add(len as u64);
        *ip = if mode == 64 {
            next
        } else {
            next & (u64::MAX >> (64 - mode))
        };
        Ok(inst)
    }

    // The record and its length. One-pass readers supply the length they
    // measured, before it is packed into the record.
    #[inline(always)]
    fn decode_inst_len(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<(Inst, usize)> {
        let p = &self.profile;
        // A complete window holds any instruction, so the plain readers
        // need no length checks. Shorter inputs take the general path.
        if let Some(w) = bytes.first_chunk() {
            let w = Window::full(w, final_input);
            if p.mode == 64 {
                if let Some(f) = index::plain_record(p, w.bytes(), |h, rex, mr, len| Plain {
                    modifiers: h.modifiers,
                    code: h.code,
                    len,
                    offset: usize::from(h.offset),
                    flow: h.flow,
                    layout: h.layout,
                    rex: u64::from(rex),
                    mr: u64::from(mr),
                })? {
                    let h = Head {
                        code: f.code,
                        len: f.len as u8,
                        offset: f.offset as u8,
                        flow: f.flow,
                        layout: f.layout,
                        modifiers: f.modifiers,
                        _abi: 0,
                    };
                    return Ok((
                        h.fill::<true>(p, w.bytes(), ip, f.rex as u8, f.mr as u8),
                        f.len,
                    ));
                }
                // Vector heads in this frame, so that their records are
                // packed in registers and their lengths do not return
                // through memory.
                if vector_lead(w.bytes()) {
                    if let Some(h) = self.vector(w.bytes()) {
                        return Ok((h.fill(w.bytes(), ip), h.len()));
                    }
                    if let Some(h) = self.maps(w.bytes()) {
                        return Ok((h.fill(w.bytes(), ip), h.len()));
                    }
                }
            } else if let Some(found) = if p.mode == 32 {
                legacy_inst::<32>(p, w, ip)?
            } else {
                legacy_inst::<16>(p, w, ip)?
            } {
                return Ok(found);
            }
        }
        let inst = self.other_inst(bytes, ip, final_input)?;
        Ok((inst, inst.len()))
    }

    /// A map 0F vector head in a complete long-mode window.
    #[inline(always)]
    fn vector(&self, bytes: &[u8]) -> Option<vex::Head> {
        let p = &self.profile;
        debug_assert_eq!(p.mode, 64);
        if p.extensions_1 & KNC != 0 {
            return None;
        }
        vex::recognize(p, bytes.first_chunk()?)
    }

    /// A map 0F38 or 0F3A vector head in a complete long-mode window.
    #[inline(always)]
    fn maps(&self, bytes: &[u8]) -> Option<maps::Head> {
        let p = &self.profile;
        debug_assert_eq!(p.mode, 64);
        if p.extensions_1 & KNC != 0 {
            return None;
        }
        maps::recognize(p, bytes.first_chunk()?)
    }

    // Records outside the plain and vector heads, which `decode_inst_len`
    // reads in its own frame. In a complete long-mode window, a plain head
    // with a lead 66 that the cursor's head leaves, alignment padding and
    // the x87 heads apart (FLDZ and the like) are read here in a small
    // frame with one record fill; the others in `other_inst_rest`. In the
    // cursor's head the x87 heads cost the loops whose mode is a runtime
    // value.
    #[inline(never)]
    fn other_inst(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<Inst> {
        let p = &self.profile;
        if let Some(w) = bytes.first_chunk() {
            if p.mode == 64
                && let Some((h, rex, mr)) = if w[0] != 0x66 {
                    index::x87_record(p, w, |h, rex, mr, _| (h, rex, mr))
                } else if matches!(w[1], 0x66 | 0x2e | 0x0f) {
                    index::alignment_full(p, w)
                } else {
                    index::opsize_full(p, w)
                }
            {
                return Ok(h.fill::<true>(p, w, ip, rex, mr));
            }
        } else if p.mode == 64 {
            let mut buffer = [0; 16];
            let w = Window::short(&mut buffer, bytes, final_input);
            if let Some((h, rex, mr)) = index::plain_short(p, w)? {
                return Ok(h.fill::<true>(p, w.bytes(), ip, rex, mr));
            }
        } else if let Some(inst) = self.other_legacy_short(bytes, ip, final_input)? {
            return Ok(inst);
        }
        self.other_inst_rest(bytes, ip, final_input)
    }

    #[inline(never)]
    fn other_legacy_short(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<Option<Inst>> {
        let p = &self.profile;
        debug_assert_ne!(p.mode, 64);
        let mut buffer = [0; 16];
        let w = Window::short(&mut buffer, bytes, final_input);
        Ok(index::legacy::recognize_merged(p, w)?
            .map(|(h, mr)| h.fill::<false>(p, w.bytes(), ip, 0, mr)))
    }

    // The other records of `other_inst`: the same readers as `decode` and
    // `extended`, each filling the record directly. Only the general
    // reader's result is packed afterwards.
    #[inline(never)]
    fn other_inst_rest(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<Inst> {
        let p = &self.profile;
        if bytes.first() == Some(&0x9b)
            && let Some(h) = index::legacy::wait(p)
        {
            return Ok(h.inst(p, bytes, ip));
        }
        if let Some(w) = bytes.first_chunk() {
            // Complete windows fill in place. A plain head with 66 has an
            // opcode or REX byte after it, alignment padding 66, 2E or 0F.
            if p.mode == 64 && (w[0] == 0x66 && matches!(w[1], 0x66 | 0x2e | 0x0f) || w[0] == 0x2e)
            {
                if let Some((h, rex, mr)) = index::alignment_full(p, w) {
                    return Ok(h.fill::<true>(p, w, ip, rex, mr));
                }
            } else if let Some((h, rex, mr)) = index::plain66(p, w, final_input)? {
                return Ok(h.fill::<true>(p, w, ip, rex, mr));
            }
            if p.mode == 64
                && let Some((h, rex, mr)) = index::repeat(p, w)
            {
                return Ok(h.fill::<true>(p, w, ip, rex, mr));
            }
            // LOCK heads with a complete window after F0, in this frame.
            if p.mode == 64
                && p.extensions_1 & KNC == 0
                && w[0] == 0xf0
                && let Some(source) = bytes[1..].first_chunk()
            {
                if let Some((h, rex, mr)) = index::lock_full(p, source, final_input)? {
                    return Ok(h.fill::<true>(p, w, ip, rex, mr));
                }
            } else if let Some((h, rex, mr)) = self.prefixed_with(bytes, final_input)? {
                return Ok(h.fill::<true>(p, w, ip, rex, mr));
            }
        } else {
            if let Some(h) = plain(p, bytes, final_input)? {
                return Ok(h.inst(p, bytes, ip));
            }
            if let Some(h) = self.prefixed(bytes, final_input)? {
                return Ok(h.inst(p, bytes, ip));
            }
        }
        if p.mode == 64 {
            if let Some(i) = packed::inst(p, bytes, ip) {
                return Ok(i);
            }
        } else if let Some(view) = index::legacy::floating(p, bytes, ip) {
            return view.inst();
        }
        self.general_inst(bytes, ip, final_input)
    }

    // Decode once with the general reader and pack the result.
    #[inline(never)]
    fn general_inst(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<Inst> {
        let mut slot = None;
        let (i, _) = decode_inner(self.profile, bytes, ip, final_input, &mut slot)?;
        Inst::from_instruction(i)
    }

    /// Decode one borrowed compact view, matching [`CompactDecoder::decode`].
    /// x86 carries no decoder state and returns `state` unchanged.
    #[inline]
    pub fn read<'a>(
        &'a self,
        bytes: &'a [u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(CompactInstruction<'a>, State)> {
        Ok((self.decode(bytes, ip, final_input)?, state))
    }

    /// Scan one instruction summary, matching [`CompactDecoder::summary_at`].
    /// x86 carries no decoder state and returns `state` unchanged.
    #[inline]
    pub fn scan(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        position: usize,
        final_input: bool,
    ) -> Result<(Summary, State)> {
        Ok((self.summary_at(bytes, ip, position, final_input)?, state))
    }

    /// Recognize exactly one instruction. Truncation and structural
    /// diagnostics follow the same policy as `decode_fields`.
    #[inline(always)]
    pub fn decode<'a>(
        &'a self,
        bytes: &'a [u8],
        ip: u64,
        final_input: bool,
    ) -> Result<CompactInstruction<'a>> {
        if self.profile.mode != 64 {
            return self.legacy_decode(bytes, ip, final_input);
        }
        if bytes.len() < 16 {
            return self.short_decode(bytes, ip, final_input);
        }
        if let Some(head) = index::plain_full(&self.profile, bytes, final_input)? {
            return Ok(head.bind(&self.profile, bytes, ip));
        }
        self.long_decode(bytes, ip, final_input)
    }

    // Complete long-mode windows outside the plain index.
    #[inline(never)]
    fn long_decode<'a>(
        &'a self,
        bytes: &'a [u8],
        ip: u64,
        final_input: bool,
    ) -> Result<CompactInstruction<'a>> {
        if let Some(h) = self.vector(bytes) {
            return Ok(h.bind(&self.profile, bytes, ip));
        }
        self.extended(bytes, ip, final_input)
    }

    #[inline(never)]
    fn short_decode<'a>(
        &'a self,
        bytes: &'a [u8],
        ip: u64,
        final_input: bool,
    ) -> Result<CompactInstruction<'a>> {
        match plain(&self.profile, bytes, final_input)? {
            Some(head) => Ok(head.bind(&self.profile, bytes, ip)),
            None => self.extended(bytes, ip, final_input),
        }
    }

    // Keep the legacy result in this frame so that a successful long-mode
    // read can store directly into the caller's compact record.
    #[inline(never)]
    fn legacy_decode<'a>(
        &'a self,
        bytes: &'a [u8],
        ip: u64,
        final_input: bool,
    ) -> Result<CompactInstruction<'a>> {
        let p = &self.profile;
        if let Some(w) = bytes.first_chunk() {
            return match index::legacy::recognize_merged(p, Window::full(w, final_input))? {
                Some((h, _)) => Ok(h.bind(p, bytes, ip)),
                None => self.extended(bytes, ip, final_input),
            };
        }
        self.short_decode(bytes, ip, final_input)
    }

    // Alignment can start with operand size overrides, CS or 0F.
    // Other than LOCK, no other lead needs special prefix handling.
    #[inline(always)]
    fn prefixed(&self, bytes: &[u8], final_input: bool) -> Result<Option<Head>> {
        match bytes.first() {
            Some(0x66 | 0x2e | 0x0f | 0xf0) => special(&self.profile, bytes, final_input),
            _ => Ok(None),
        }
    }

    /// As `prefixed`, with the REX and ModRM bytes. Only long mode has
    /// these heads.
    #[inline(always)]
    fn prefixed_with(&self, bytes: &[u8], final_input: bool) -> Result<Option<(Head, u8, u8)>> {
        match bytes.first() {
            Some(0x66 | 0x2e | 0x0f | 0xf0) => {
                index::special_with(&self.profile, bytes, final_input)
            }
            _ => Ok(None),
        }
    }

    #[inline]
    fn deferred<'a>(&'a self, bytes: &'a [u8], ip: u64) -> Option<CompactInstruction<'a>> {
        if self.profile.mode == 64 {
            packed::read(&self.profile, bytes, ip)
        } else {
            index::legacy::floating(&self.profile, bytes, ip)
        }
    }

    #[inline(never)]
    fn extended<'a>(
        &'a self,
        bytes: &'a [u8],
        ip: u64,
        final_input: bool,
    ) -> Result<CompactInstruction<'a>> {
        if let Some(h) = apart(&self.profile, bytes) {
            return Ok(h.bind(&self.profile, bytes, ip));
        }
        if let Some(h) = self.prefixed(bytes, final_input)? {
            return Ok(h.bind(&self.profile, bytes, ip));
        }
        if let Some(view) = self.deferred(bytes, ip) {
            return Ok(view);
        }
        self.replay(bytes, ip, final_input)
    }

    // Only the fallback needs space for a full instruction. Both compact
    // projections can share that frame and the operand-dependent checks.
    #[inline(never)]
    fn replay<'a>(
        &'a self,
        bytes: &'a [u8],
        ip: u64,
        final_input: bool,
    ) -> Result<CompactInstruction<'a>> {
        let mut slot = None;
        let (i, _) = decode_inner(self.profile, bytes, ip, final_input, &mut slot)?;
        debug_assert_eq!(i.advance, i.bytes.len() as u64);
        Ok(CompactInstruction {
            profile: &self.profile,
            bytes: i.bytes,
            ip,
            modifiers: i.modifiers,
            code: i.code,
            plan: Plan::Replay {
                offset: i.opcode_offset as u8,
                flow: i.flow,
            },
            available: i.available,
        })
    }

    /// The index entry of the instruction at the start of `bytes`, as
    /// [`summary_at`](Self::summary_at) at position zero.
    #[inline]
    pub fn summary(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<Summary> {
        self.summary_at(bytes, ip, 0, final_input)
    }

    /// Scan one instruction at a caller-supplied position within a stream.
    #[inline(always)]
    pub fn summary_at(
        &self,
        bytes: &[u8],
        ip: u64,
        position: usize,
        final_input: bool,
    ) -> Result<Summary> {
        // Each mode returns its own head: merging the two inline readers'
        // heads measurably slowed the long-mode scan.
        let p = &self.profile;
        // The out-of-line readers return a `Brief` in a register, so that
        // every path meets in registers before the caller stores the summary.
        // Each slow path sets up its own error slot, so that the inline
        // heads store nothing for it.
        if p.mode != 64 {
            if let Some(w) = bytes.first_chunk()
                && let Some(s) =
                    index::legacy::recognize_with(p, Window::full(w, final_input), |h| {
                        h.summary(p, ip, position)
                    })?
            {
                return Ok(s);
            }
            let mut error = Error::Invalid;
            return self
                .other_brief(bytes, ip, position, final_input, &mut error)
                .summary(ip, position, error);
        }
        if bytes.len() < 16 {
            let mut error = Error::Invalid;
            return self
                .other_brief(bytes, ip, position, final_input, &mut error)
                .summary(ip, position, error);
        }
        if let Some(h) = index::plain_full(p, bytes, final_input)? {
            return Ok(h.summary(p, ip, position));
        }
        // Vector heads inline, as in `decode_inst_len`.
        if let Some(w) = bytes.first_chunk()
            && vector_lead(w)
        {
            if let Some(h) = self.vector(w) {
                return Ok(h.summary(ip, position));
            }
            if let Some(h) = self.maps(w) {
                return Ok(h.summary(ip, position));
            }
        }
        let mut error = Error::Invalid;
        self.long_brief(bytes, ip, position, final_input, &mut error)
            .summary(ip, position, error)
    }

    /// Measure consecutive instructions from `*position` in `bytes`,
    /// writing each length to `lengths` and advancing `position` past it.
    /// Each length and error is that of [`summary_at`](Self::summary_at)
    /// at the same position. The scan stops when `lengths` is full, at the
    /// end of `bytes`, or before an instruction that fails. Returns the
    /// number of lengths written. If the first instruction fails, returns
    /// its error and leaves `position` unchanged; a later failure ends the
    /// scan there, and the next call reports it. At the end of `bytes`, or
    /// with an empty `lengths`, returns zero.
    ///
    /// The scan measures instructions ahead of the current one, so that
    /// each length does not wait on the one before it: give it room for
    /// hundreds of lengths. Lengths do not depend on the address, so the
    /// scan takes none.
    ///
    /// ```
    /// use varcha_x86::{CompactDecoder, DEFAULT};
    /// let decoder = CompactDecoder::new(DEFAULT).unwrap();
    /// let code = [0x48, 0x8b, 0x44, 0x24, 0x20, 0x90, 0xc3, 0x0f, 0x0b];
    /// let (mut position, mut lengths) = (0, [0; 8]);
    /// let n = decoder.scan_lengths(&code, &mut position, true, &mut lengths).unwrap();
    /// assert_eq!((&lengths[..n], position), (&[5, 1, 1, 2][..], 9));
    /// assert_eq!(decoder.scan_lengths(&code, &mut position, true, &mut lengths), Ok(0));
    /// ```
    #[inline]
    pub fn scan_lengths(
        &self,
        bytes: &[u8],
        position: &mut usize,
        final_input: bool,
        lengths: &mut [u8],
    ) -> Result<usize> {
        let start = *position;
        if start > bytes.len() {
            return Err(Error::Range);
        }
        let (count, end, error) = match self.profile.mode {
            64 if self.profile.extensions_1 & (KNC | FORCE_RESERVED_NOP) == 0 => {
                self.scan_long(bytes, start, final_input, lengths)
            }
            32 => self.scan_legacy::<32>(bytes, start, final_input, lengths),
            16 => self.scan_legacy::<16>(bytes, start, final_input, lengths),
            _ => self.scan_serial(bytes, start, final_input, lengths),
        };
        *position = end;
        match error {
            Some(e) if count == 0 => Err(e),
            _ => Ok(count),
        }
    }

    /// The long-mode length scan for a profile that neither is Knights
    /// Corner nor forces reserved NOPs: two chains of the plain table.
    #[inline(never)]
    fn scan_long(
        &self,
        bytes: &[u8],
        start: usize,
        final_input: bool,
        out: &mut [u8],
    ) -> (usize, usize, Option<Error>) {
        index::lengths::scan_chains(
            bytes,
            start,
            out,
            &LongHeads(self),
            // In a zero-padded copy of a short input the plain table alone,
            // whose lengths stand there; see `long_head`.
            index::lengths::long_head,
            index::lengths::UNMEASURED,
            // The heads outside the table as `summary_at` reads them:
            // vector heads inline, others through the summary reader.
            |q| {
                let rest = &bytes[q..];
                if let Some(w) = rest.first_chunk()
                    && vector_lead(w)
                {
                    if let Some(h) = self.vector(w) {
                        return Ok(h.len());
                    }
                    if let Some(h) = self.maps(w) {
                        return Ok(h.len());
                    }
                }
                self.exact_len(rest, final_input)
            },
            |q, dst| self.run_summaries(bytes, q, final_input, dst),
        )
    }

    /// The length of a head the long-mode table leaves in a complete
    /// window, as `summary_at` reads it, or zero: a vector head, alignment
    /// padding, a plain head with an operand-size override or an x87 head
    /// apart. Out of line, so that the plain heads' loop keeps its
    /// registers.
    #[inline(never)]
    fn apart_len(&self, w: &[u8; 16]) -> usize {
        let p = &self.profile;
        if vector_lead(w) {
            if let Some(h) = self.vector(w) {
                return h.len();
            }
            if let Some(h) = self.maps(w) {
                return h.len();
            }
        } else if matches!(w[1], 0x66 | 0x2e | 0x0f) {
            // A lead 66 that starts no vector head.
            if let Some((h, _, _)) = index::alignment_full(p, w) {
                return usize::from(h.len);
            }
        } else if let Ok(Some((h, _, _))) = index::plain66(p, w, true) {
            return usize::from(h.len);
        }
        index::x87_record(p, w, |_, _, _, len| len).unwrap_or(0)
    }

    /// The 16- or 32-bit length scan, with the mode `MODE` as a constant:
    /// two chains of the plain legacy reader.
    #[inline(never)]
    fn scan_legacy<const MODE: u32>(
        &self,
        bytes: &[u8],
        start: usize,
        final_input: bool,
        out: &mut [u8],
    ) -> (usize, usize, Option<Error>) {
        debug_assert_eq!(self.profile.mode, MODE);
        let d = Self {
            profile: Profile {
                mode: MODE,
                ..self.profile
            },
        };
        let p = &d.profile;
        index::lengths::scan_chains(
            bytes,
            start,
            out,
            &LegacyHeads(p),
            |_| 0,
            &[0; 256],
            |q| d.exact_len(&bytes[q..], final_input),
            |q, dst| d.run_summaries(bytes, q, final_input, dst),
        )
    }

    /// The length scan for other profiles: one summary per length.
    #[inline(never)]
    fn scan_serial(
        &self,
        bytes: &[u8],
        start: usize,
        final_input: bool,
        out: &mut [u8],
    ) -> (usize, usize, Option<Error>) {
        let (count, error) = self.run_summaries(bytes, start, final_input, out);
        let end = start
            + out[..count]
                .iter()
                .map(|&len| usize::from(len))
                .sum::<usize>();
        (count, end, error)
    }

    /// The lengths of `summary_at` from `at` into `out`, as many as fit or
    /// up to the end of `bytes`, and the error after them, if any. Out of
    /// line, so that its loop has registers of its own.
    #[inline(never)]
    fn run_summaries(
        &self,
        bytes: &[u8],
        mut at: usize,
        final_input: bool,
        out: &mut [u8],
    ) -> (usize, Option<Error>) {
        for (k, slot) in out.iter_mut().enumerate() {
            if at >= bytes.len() {
                return (k, None);
            }
            match self.summary_at(&bytes[at..], 0, at, final_input) {
                Ok(s) => {
                    *slot = s.len as u8;
                    at += s.len;
                }
                Err(e) => return (k, Some(e)),
            }
        }
        (out.len(), None)
    }

    /// The length of the instruction at the start of `bytes`, as
    /// `summary_at`, for the heads the length scan's head readers cannot
    /// measure.
    #[inline(never)]
    fn exact_len(&self, bytes: &[u8], final_input: bool) -> Result<usize> {
        let p = &self.profile;
        // In a complete long-mode window, the heads the long-mode table
        // leaves that `summary_at` reads apart, without its inline heads
        // and out-of-line calls: alignment padding, the heads with an
        // operand-size override and the x87 heads apart. `plain66` finds no
        // head with 66 0F, which the vector heads read first there.
        if p.mode == 64
            && let Some(w) = bytes.first_chunk()
        {
            if w[0] == 0x66 && matches!(w[1], 0x66 | 0x2e | 0x0f) || w[0] == 0x2e {
                if let Some((h, _, _)) = index::alignment_full(p, w) {
                    return Ok(usize::from(h.len));
                }
            } else if let Ok(Some((h, _, _))) = index::plain66(p, w, final_input) {
                return Ok(usize::from(h.len));
            }
            if let Some(len) = index::x87_record(p, w, |_, _, _, len| len) {
                return Ok(len);
            }
        }
        Ok(self.summary_at(bytes, 0, 0, final_input)?.len)
    }

    /// `long_summary` as a `Brief`, with any error in `error`.
    #[inline(never)]
    fn long_brief(
        &self,
        bytes: &[u8],
        ip: u64,
        position: usize,
        final_input: bool,
        error: &mut Error,
    ) -> Brief {
        Brief::of(self.long_summary(bytes, ip, position, final_input), error)
    }

    /// `other_summary` as a `Brief`, with any error in `error`.
    #[inline(never)]
    fn other_brief(
        &self,
        bytes: &[u8],
        ip: u64,
        position: usize,
        final_input: bool,
        error: &mut Error,
    ) -> Brief {
        Brief::of(self.other_summary(bytes, ip, position, final_input), error)
    }

    // Complete long-mode windows outside the plain index and the vector
    // heads, which `summary_at` reads inline.
    #[inline(always)]
    fn long_summary(
        &self,
        bytes: &[u8],
        ip: u64,
        position: usize,
        final_input: bool,
    ) -> Result<Summary> {
        if let Some(w) = bytes.first_chunk() {
            // As in `other_inst`.
            if w[0] == 0x66 && matches!(w[1], 0x66 | 0x2e | 0x0f) || w[0] == 0x2e {
                if let Some((h, _, _)) = index::alignment_full(&self.profile, w) {
                    return Ok(h.summary(&self.profile, ip, position));
                }
            } else if let Some((h, _, _)) = index::plain66(&self.profile, w, final_input)? {
                return Ok(h.summary(&self.profile, ip, position));
            }
        }
        if let Some(w) = bytes.first_chunk()
            && let Some((h, _, _)) = index::repeat(&self.profile, w)
        {
            return Ok(h.summary(&self.profile, ip, position));
        }
        self.extended_summary(bytes, ip, position, final_input)
    }

    // Short inputs and every form outside the plain window readers.
    #[inline(always)]
    fn other_summary(
        &self,
        bytes: &[u8],
        ip: u64,
        position: usize,
        final_input: bool,
    ) -> Result<Summary> {
        if bytes.len() < 16
            && let Some(h) = plain(&self.profile, bytes, final_input)?
        {
            return Ok(h.summary(&self.profile, ip, position));
        }
        self.extended_summary(bytes, ip, position, final_input)
    }

    #[inline(never)]
    fn extended_summary(
        &self,
        bytes: &[u8],
        ip: u64,
        position: usize,
        final_input: bool,
    ) -> Result<Summary> {
        if let Some(h) = apart(&self.profile, bytes) {
            return Ok(h.summary(&self.profile, ip, position));
        }
        if let Some(h) = self.prefixed(bytes, final_input)? {
            return Ok(h.summary(&self.profile, ip, position));
        }
        if let Some(view) = self.deferred(bytes, ip) {
            return Ok(view.summary(position));
        }
        Ok(self.replay(bytes, ip, final_input)?.summary(position))
    }
}

/// The long-mode head reader of the length scan: the plain table, then the
/// map 0F, 0F38 and 0F3A vector heads, in the order of `summary_at`.
struct LongHeads<'a>(&'a CompactDecoder);

impl index::lengths::Heads for LongHeads<'_> {
    #[inline(always)]
    fn len(&self, w: &[u8; 16]) -> usize {
        match index::lengths::long_head(w) {
            0 => self.0.apart_len(w),
            len => len,
        }
    }
}

/// The 16- and 32-bit head reader of the length scan: the plain legacy
/// reader, whose lengths are those of `summary_at` where it finds a head.
/// Its errors and misses go to the summary reader.
struct LegacyHeads<'a>(&'a Profile);

impl index::lengths::Heads for LegacyHeads<'_> {
    #[inline(always)]
    fn len(&self, w: &[u8; 16]) -> usize {
        match index::legacy::recognize_with(self.0, Window::full(w, true), |h| usize::from(h.len)) {
            Ok(Some(len)) => len,
            _ => 0,
        }
    }
    /// The plain legacy reader costs about as much as the summary reader,
    /// so that the chains are faster on short instructions as well.
    fn short_dense(&self) -> bool {
        false
    }
}

/// Whether a complete long-mode window can start a vector head. A leading
/// 66 selects one only before 0F or a REX byte and 0F; 66 0F 1F is
/// alignment padding. Other leads are left to the vector readers.
#[inline(always)]
fn vector_lead(w: &[u8; 16]) -> bool {
    if w[0] != 0x66 {
        return true;
    }
    if w[1] == 0x0f {
        return w[2] != 0x1f;
    }
    w[1] & 0xf0 == 0x40 && w[2] == 0x0f
}

/// The form, length, flow and availability of a summary in one word, or
/// `FAILED`. Out-of-line summary readers return it in a register: a
/// `Summary` returned through memory met the inline heads there, and the
/// caller's copy then read its narrow fields back with one wide load that
/// cannot be forwarded from the stores.
#[derive(Clone, Copy)]
struct Brief(u64);

impl Brief {
    const FAILED: Self = Self(u64::MAX);

    /// Pack `s`, or store its error in `error` and return `FAILED`.
    #[inline(always)]
    fn of(s: Result<Summary>, error: &mut Error) -> Self {
        match s {
            Ok(s) => {
                debug_assert_eq!(s.advance, s.len as u64);
                debug_assert!(s.len < 16);
                Self(
                    u64::from(s.code)
                        | (s.len as u64) << 32
                        | (s.flow as u64) << 40
                        | u64::from(s.available) << 48,
                )
            }
            Err(e) => {
                *error = e;
                Self::FAILED
            }
        }
    }

    /// The summary at `ip` and `position`, or `error` for `FAILED`.
    #[inline(always)]
    fn summary(self, ip: u64, position: usize, error: Error) -> Result<Summary> {
        if self.0 == Self::FAILED.0 {
            return Err(error);
        }
        let len = ((self.0 >> 32) & 0xff) as usize;
        Ok(Summary {
            position,
            ip,
            len,
            advance: len as u64,
            code: self.0 as u32,
            flow: crate::inst::flow_from((self.0 >> 40) as u32),
            available: (self.0 >> 48) & 1 != 0,
        })
    }
}

/// The plain 16- or 32-bit record of `decode_inst_len` with the mode
/// `MODE` restated as a constant, so that a caller whose mode is known only
/// at run time gets one copy of the legacy reader per mode, as a loop over
/// one mode does.
#[inline(always)]
fn legacy_inst<const MODE: u32>(
    p: &Profile,
    w: Window<'_, true>,
    ip: u64,
) -> Result<Option<(Inst, usize)>> {
    debug_assert_eq!(p.mode, MODE);
    let p = &Profile { mode: MODE, ..*p };
    Ok(index::legacy::recognize_merged(p, w)?
        .map(|(h, mr)| (h.fill::<false>(p, w.bytes(), ip, 0, mr), usize::from(h.len))))
}

impl Head {
    #[inline]
    fn summary(&self, profile: &Profile, ip: u64, position: usize) -> Summary {
        Summary {
            position,
            ip,
            len: self.len as usize,
            advance: u64::from(self.len),
            code: self.code,
            flow: self.flow,
            available: self.available(profile),
        }
    }

    /// Whether the profile has the form. The long-mode readers leave 82,
    /// unavailable there, to the general reader.
    #[inline]
    fn available(self, p: &Profile) -> bool {
        debug_assert!(self.code & 0x3ff != 0x82 || p.mode != 64);
        self.modifiers & INVALID_LOCK == 0
            && (p.options & (NO_CMOV | NO_X87 | NO_SSE3) == 0 || restricted(p, self.code))
    }

    /// `available` for a 16- or 32-bit plain head, which never has an
    /// invalid LOCK: the legacy readers leave those to the general reader.
    #[inline(always)]
    fn legacy_available(self, p: &Profile) -> bool {
        debug_assert!(self.modifiers & INVALID_LOCK == 0);
        p.options & NO_CMOV == 0 || !matches!(self.code & 0x3ff, 0x140..=0x14f)
    }

    /// One-pass packing for validated plain layouts in any mode. Reads the
    /// same fields as `plain_parts` without the general cursor. Each layout
    /// has straight-line operand code after a single dispatch.
    #[inline]
    fn inst(self, profile: &Profile, bytes: &[u8], ip: u64) -> Inst {
        let mut buffer = [0; 16];
        let w = Window::short(&mut buffer, bytes, true).bytes();
        let offset = usize::from(self.offset);
        let mr = if self.layout.modrm() {
            w[(offset + 1) & 15]
        } else {
            0
        };
        if profile.mode != 64 {
            return self.fill::<false>(profile, w, ip, 0, mr);
        }
        let prefixes = usize::from(plain_prefixes(forms::key(self.code), self.offset));
        let rex = if prefixes != 0 && w[(prefixes - 1) & 15] & 0xf0 == 0x40 {
            w[(prefixes - 1) & 15]
        } else {
            0
        };
        self.fill::<true>(profile, w, ip, rex, mr)
    }

    /// As `inst`, with the REX byte or zero and the ModRM byte already
    /// read; layouts without ModRM ignore `mr`. `w` holds the instruction
    /// from its first byte. `LONG` selects long mode.
    /// Each layout computes the packed words as plain values, so that no
    /// operand accumulator is kept in memory across the dispatch.
    #[inline(always)]
    fn fill<const LONG: bool>(
        self,
        profile: &Profile,
        w: &[u8; 16],
        ip: u64,
        rex: u8,
        mr: u8,
    ) -> Inst {
        use crate::inst::words::{IMM, PCREL, REG, SIGNED, TARGET};
        use Layout::*;
        debug_assert_eq!(LONG, profile.mode == 64);
        let layout = self.layout;
        let tag = ((self.code >> 14) & 15) as u8;
        // Integer sizes are their own size tags. Only the packed SSE
        // entries, RegRm and RmReg layouts without immediates, have tag 3
        // for 16 bytes, which the memory width alone reads through SIZES.
        let size = tag;
        let offset = usize::from(self.offset);
        let q = Rex(rex, tag);
        let addr16 = !LONG && address_bits(*profile, self.modifiers) == 16;
        let len = usize::from(self.len);
        let next_ip = ip.wrapping_add(len as u64);
        // In long mode the header bits are computed before the dispatch,
        // with the form ID in one word as they lie in the record, so that
        // one value instead of the form ID, length, offset and flow stays
        // live across it. The legacy fill measured faster packing them at
        // the end.
        let header = if LONG {
            u64::from(self.code)
                | u64::from(Packer::header(
                    len,
                    offset,
                    self.flow,
                    self.available(profile),
                    64,
                )) << 32
        } else {
            0
        };
        // The first byte after the opcode, and after ModRM.
        let at = offset + 1;
        let after = at + 1;
        let (regs, kinds, disp, imm, pcrel) = match layout {
            Empty => (0, 0, 0, 0, false),
            Embedded => (q.embedded(w, offset), REG, 0, 0, false),
            EmbeddedImm => (
                q.embedded(w, offset),
                REG | IMM << 3,
                0,
                little(w, at, size, false),
                false,
            ),
            AccImm => {
                let (v, k) = wide(w, at, size);
                (u64::from(reg_row(tag, 0)[0]), REG | k << 3, 0, v, false)
            }
            Immediate => {
                let (v, k) = wide(w, at, size);
                (0, k, 0, v, false)
            }
            SignedByte => (0, SIGNED, 0, little(w, at, 1, true), false),
            UnsignedWord => (0, IMM, 0, little(w, at, 2, false), false),
            Relative => {
                let rel = little(w, at, size, true) as i64;
                let target = next_ip.wrapping_add_signed(rel);
                // Long-mode plain branches have no size override, so
                // their targets wrap at 64 bits.
                let target = if LONG {
                    target
                } else {
                    let op = forms::key(self.code);
                    let g = ((self.code >> 10) & 15) as u8;
                    wrap(
                        target,
                        rtm::target_bits(*profile, op, g, size, self.modifiers),
                    )
                };
                (0, TARGET, target, 0, false)
            }
            Rm => {
                let o = q.operand::<LONG>(w, after, mr, tag, next_ip, addr16, 0, 0);
                (o.regs, o.kind, o.disp, 0, o.pcrel)
            }
            RmReg => {
                let reg = q.reg(mr);
                let o = q.operand::<LONG>(w, after, mr, tag, next_ip, addr16, 0, reg);
                (o.regs, o.kind | REG << 3, o.disp, 0, o.pcrel)
            }
            RegRm | RegRmByte | RegRmWord | RegRmDword => {
                let rm_tag = match layout {
                    RegRmByte => 1,
                    RegRmWord => 2,
                    RegRmDword => size.min(4),
                    _ => tag,
                };
                let reg = q.reg(mr);
                let o = q.operand::<LONG>(w, after, mr, rm_tag, next_ip, addr16, reg, 0);
                (o.regs, REG | o.kind << 3, o.disp, 0, o.pcrel)
            }
            RegRmImm => {
                let reg = q.reg(mr);
                let o = q.operand::<LONG>(w, after, mr, tag, next_ip, addr16, reg, 0);
                let (v, k) = wide(w, o.end, size);
                (o.regs, REG | o.kind << 3 | k << 6, o.disp, v, o.pcrel)
            }
            RegRmSigned => {
                let reg = q.reg(mr);
                let o = q.operand::<LONG>(w, after, mr, tag, next_ip, addr16, reg, 0);
                (
                    o.regs,
                    REG | o.kind << 3 | SIGNED << 6,
                    o.disp,
                    little(w, o.end, 1, true),
                    o.pcrel,
                )
            }
            RmImm => {
                let o = q.operand::<LONG>(w, after, mr, tag, next_ip, addr16, 0, 0);
                let (v, k) = wide(w, o.end, size);
                (o.regs, o.kind | k << 3, o.disp, v, o.pcrel)
            }
            RmSigned => {
                let o = q.operand::<LONG>(w, after, mr, tag, next_ip, addr16, 0, 0);
                (
                    o.regs,
                    o.kind | SIGNED << 3,
                    o.disp,
                    little(w, o.end, 1, true),
                    o.pcrel,
                )
            }
            RmByte => {
                let o = q.operand::<LONG>(w, after, mr, tag, next_ip, addr16, 0, 0);
                (
                    o.regs,
                    o.kind | IMM << 3,
                    o.disp,
                    little(w, o.end, 1, false),
                    o.pcrel,
                )
            }
            RmOne => {
                let o = q.operand::<LONG>(w, after, mr, tag, next_ip, addr16, 0, 0);
                (o.regs, o.kind | IMM << 3, o.disp, 1, o.pcrel)
            }
            RmCl => {
                let cl = u64::from(Register::CL.0);
                let o = q.operand::<LONG>(w, after, mr, tag, next_ip, addr16, 0, cl);
                (o.regs, o.kind | REG << 3, o.disp, 0, o.pcrel)
            }
        };
        let meta = kinds | if pcrel { PCREL } else { 0 };
        let words = Packer::words(regs, meta, disp, imm);
        if LONG {
            words.finish_coded(ip, self.modifiers, header)
        } else {
            words.finish(
                ip,
                self.code,
                self.modifiers,
                len,
                offset,
                self.flow,
                self.legacy_available(profile),
                profile.mode,
            )
        }
    }

    #[inline]
    fn bind<'a>(self, profile: &'a Profile, bytes: &'a [u8], ip: u64) -> CompactInstruction<'a> {
        CompactInstruction {
            profile,
            bytes: &bytes[..self.len as usize],
            ip,
            modifiers: self.modifiers,
            code: self.code,
            plan: Plan::Plain {
                layout: self.layout,
                offset: self.offset,
                flow: self.flow,
            },
            available: self.available(profile),
        }
    }
}

mod index;
mod maps;
mod packed;
mod vex;
use index::Window;
pub(super) use index::{legacy_plain, plain, plain_full, special};
pub(super) use packed::direct;

/// Whether a plain head's form is available under a profile with
/// `NO_CMOV`, `NO_X87` or `NO_SSE3`, as `forms::available` decides: CMOVcc,
/// and the long-mode x87 heads of the plain cache, which take every
/// profile. Out of line: the default feature set never asks.
#[cold]
#[inline(never)]
fn restricted(p: &Profile, code: u32) -> bool {
    let op = code & 0x3ff;
    let g = (code >> 10) & 15;
    let no = |option| p.options & option != 0;
    !(no(NO_CMOV) && matches!(op, 0x140..=0x14f)
        || no(NO_X87) && matches!(op, 0x9b | 0xd8..=0xdf)
        || no(NO_SSE3) && g == 1 && matches!(op, 0xdb | 0xdd | 0xdf)
        || no(NO_CMOV) && matches!((op, g), (0xda | 0xdb, 8..=11) | (0xdb | 0xdf, 13 | 14)))
}

/// Mnemonic of a validated plain form.
#[inline]
fn plain_name(profile: &Profile, code: u32, modifiers: u64) -> &'static str {
    let op = forms::key(code);
    if op == 0xe3 {
        // JCXZ, JECXZ or JRCXZ by the address size.
        return crate::inst::form_name(*profile, code, modifiers).expect("validated JCXZ");
    }
    if matches!(op, 0x9b | 0xd8..=0xdf) {
        return x87_form(code).name;
    }
    if matches!(op, 0x40 | 0x48 | 0x98 | 0x99) {
        // Legacy INC and DEC, and the accumulator sign extensions.
        let size = forms::from_size_tag(((code >> 14) & 15) as u8);
        return forms::form(op, forms::NONE, size, profile.mode as u8, 0, 0)
            .expect("legacy INC or DEC, or a sign extension")
            .name;
    }
    if op >= 0x200 {
        vector::basic_recipe(op, 0, 16, false)
            .expect("validated packed form")
            .name
    } else {
        let g = ((code >> 10) & 15) as u8;
        recipe(op, g, 0).expect("validated integer form").0
    }
}

/// The x87 heads that the inline readers leave to the out-of-line ones:
/// WAIT in every mode, and an escape in a complete long-mode window. In
/// the inline heads, both measured the gate streams' loops slower (see
/// benchmarks/inst/X87.md).
#[inline]
pub(super) fn apart(p: &Profile, bytes: &[u8]) -> Option<Head> {
    if bytes.first() == Some(&0x9b) {
        return index::legacy::wait(p);
    }
    match bytes.first_chunk() {
        Some(w) if p.mode == 64 => index::x87_record(p, w, |h, _, _, _| h),
        _ => None,
    }
}

/// The form of a validated x87 head's form ID, whose slots and name its
/// plain layout does not give. A stack register's form reads the same for
/// every ST(i), so that the form ID's ModRM.rm, zero there, selects it.
fn x87_form(code: u32) -> forms::Form {
    let op = forms::key(code);
    let g = ((code >> 10) & 15) as u8;
    let size = forms::from_size_tag(((code >> 14) & 15) as u8);
    x87::form(op, g, size, ((code >> 27) & 7) as u8).expect("validated x87 head")
}

/// The extension bits of an address's index and base fields, 0 or 8.
#[derive(Clone, Copy)]
struct Fields64 {
    x: u8,
    b: u8,
}

/// The r/m operand of a plain layout as packed words: the register word
/// with the r/m register or the memory operand's base, index, scale and
/// width, and any registers before and after it, then the displacement.
#[derive(Clone, Copy)]
struct Operand64 {
    kind: u32,
    regs: u64,
    disp: u64,
    pcrel: bool,
    /// Position after the address.
    end: usize,
}

/// A memory operand as packed words, with its end position.
#[derive(Clone, Copy)]
struct Address {
    mem: u64,
    disp: u64,
    pcrel: bool,
    end: usize,
}

impl Address {
    #[cfg(test)]
    fn new(
        base: u16,
        index: u16,
        scale: u8,
        width: u16,
        disp: u64,
        pcrel: bool,
        end: usize,
    ) -> Self {
        use crate::inst::words::{BASE, INDEX, SCALE, WIDTH};
        Self {
            mem: u64::from(base) << BASE
                | u64::from(index) << INDEX
                | u64::from(scale) << SCALE
                | u64::from(width) << WIDTH,
            disp,
            pcrel,
            end,
        }
    }
}

/// An immediate of the operand size and its kind. Eight-byte operations
/// take a sign-extended imm32.
#[inline(always)]
fn wide(w: &[u8; 16], at: usize, size: u8) -> (u64, u32) {
    use crate::inst::words::{IMM, SIGNED};
    if size == 8 {
        (little(w, at, 4, true), SIGNED)
    } else {
        (little(w, at, size, false), IMM)
    }
}

/// The REX byte of a plain long-mode record, or zero, and the size tag of
/// the record's operand size. Each operand reads the bits it needs, so
/// that none of them stays live across the layout dispatch of the fill.
#[derive(Clone, Copy)]
struct Rex(u8, u8);

/// The `REG_IDS` row of registers of size tag `tag` under `rex`, a REX
/// byte or zero, whose bit 6 states its presence.
#[inline(always)]
fn reg_row(tag: u8, rex: u8) -> &'static [u16; 16] {
    debug_assert!(rex == 0 || rex & 0xf0 == 0x40);
    &REG_IDS[(usize::from(tag) << 1 | usize::from(rex >> 6)) & 31]
}

impl Rex {
    /// The ModRM reg field as a register of the operand size, from
    /// `REG_FIELDS` with the field and the REX bits in place.
    #[inline(always)]
    fn reg(self, mr: u8) -> u64 {
        u64::from(
            REG_FIELDS[(usize::from(self.1) << 7 | usize::from(self.0 & 0x44 | mr & 0x38)) & 2047],
        )
    }

    /// The register of size tag `tag` in the low three bits of `field`,
    /// ModRM.rm or the opcode, with REX.B, from `LOW_FIELDS`.
    #[inline(always)]
    fn low(self, tag: u8, field: u8) -> u64 {
        u64::from(
            LOW_FIELDS
                [(usize::from(tag) << 7 | usize::from(self.0 & 0x41 | (field & 7) << 1)) & 2047],
        )
    }

    /// The register in the low opcode bits.
    #[inline(always)]
    fn embedded(self, w: &[u8; 16], offset: usize) -> u64 {
        self.low(self.1, w[offset & 15])
    }

    /// ModRM.rm as a register or an address of the mode's width, or a
    /// 16-bit address, of size tag `tag`, with the register `before` it in
    /// slot 0 and the register `after` it in the next free slot, or zero.
    /// `pos` follows ModRM. Each case places its registers with constant
    /// shifts.
    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    fn operand<const LONG: bool>(
        self,
        w: &[u8; 16],
        pos: usize,
        mr: u8,
        tag: u8,
        next_ip: u64,
        addr16: bool,
        before: u64,
        after: u64,
    ) -> Operand64 {
        use crate::inst::words::{MEM, REG};
        debug_assert!(before == 0 || after == 0);
        if mr >= 0xc0 {
            let rm = self.low(tag, mr);
            return Operand64 {
                kind: REG,
                regs: if before != 0 {
                    before | rm << 9
                } else {
                    rm | after << 9
                },
                disp: 0,
                pcrel: false,
                end: pos,
            };
        }
        let width = u16::from(SIZES[usize::from(tag) & 15]) * 8;
        let a = if LONG {
            long_address(w, pos, mr, self.0, width, 1, next_ip)
        } else {
            legacy_address(w, pos, mr, width, addr16)
        };
        Operand64 {
            kind: MEM,
            regs: a.mem | before | after,
            disp: a.disp,
            pcrel: a.pcrel,
            end: a.end,
        }
    }
}

impl Fields64 {
    /// A memory ModRM.rm of 64-bit addressing from the address tables, as
    /// `long_address` with these extension bits. `tuple` scales a
    /// compressed disp8.
    #[inline(always)]
    pub(super) fn table_address(
        self,
        w: &[u8; 16],
        pos: usize,
        mr: u8,
        width: u16,
        tuple: u8,
        next_ip: u64,
    ) -> Address {
        debug_assert!(self.x & !8 == 0 && self.b & !8 == 0);
        let rex = (self.x >> 2) | (self.b >> 3);
        long_address(w, pos, mr, rex, width, tuple, next_ip)
    }

    /// A memory ModRM.rm of 32- or 64-bit addressing. `tuple` scales a
    /// compressed disp8.
    #[cfg(test)]
    fn address<const LONG: bool>(
        self,
        w: &[u8; 16],
        mut pos: usize,
        mr: u8,
        width: u16,
        tuple: u8,
        next_ip: u64,
    ) -> Address {
        // Register IDs of the address width: 64-bit in long mode, else 32-bit.
        let gpr = if LONG { 97 } else { 65 };
        let kind = mr >> 6;
        let rm = mr & 7;
        let (mut index, mut scale, mut field) = (0, 0, rm);
        if rm == 4 {
            let sib = w[pos & 15];
            pos += 1;
            field = sib & 7;
            let i = ((sib >> 3) & 7) + self.x;
            scale = sib >> 6;
            if i != 4 {
                index = gpr + u16::from(i);
            }
        }
        let no_base = kind == 0 && field == 5;
        let base = if no_base {
            0
        } else {
            gpr + u16::from(field + self.b)
        };
        let disp = match kind {
            1 => {
                pos += 1;
                w[(pos - 1) & 15] as i8 as i64 * i64::from(tuple)
            }
            2 => {
                pos += 4;
                little(w, pos - 4, 4, true) as i64
            }
            _ if no_base => {
                pos += 4;
                little(w, pos - 4, 4, true) as i64
            }
            _ => 0,
        };
        let pcrel = LONG && no_base && rm != 4;
        let value = if pcrel {
            next_ip.wrapping_add_signed(disp)
        } else if !LONG && no_base && index == 0 {
            // A legacy absolute address is unsigned.
            disp as u32 as u64
        } else {
            disp as u64
        };
        Address::new(base, index, scale, width, value, pcrel, pos)
    }
}

/// A memory ModRM of 16- or 32-bit addressing outside long mode, from
/// the `MODRM16`, `MODRM32` and `SIB32` tables: the base, index and scale
/// bits of the register word and the displacement's kind. `pos` follows
/// ModRM.
#[inline(always)]
fn legacy_address(w: &[u8; 16], mut pos: usize, mr: u8, width: u16, addr16: bool) -> Address {
    use crate::inst::words::WIDTH;
    let (e, disp, len) = if addr16 {
        let e = MODRM16[usize::from(mr) & 0xff];
        let (disp, len) = match e & KIND {
            DISP8 => (little(w, pos, 1, true), 1),
            DISP16 => (little(w, pos, 2, true), 2),
            ABS16 => (little(w, pos, 2, false), 2),
            _ => (0, 0),
        };
        (e, disp, len)
    } else {
        let mut e = MODRM32[usize::from(mr) & 0xff];
        if e & SIB_FOLLOWS != 0 {
            e |= SIB32[(e as usize & SIB_ROW) | usize::from(w[pos & 15])];
            pos += 1;
        }
        let (disp, len) = match e & KIND {
            DISP8 => (little(w, pos, 1, true), 1),
            DISP32 => (little(w, pos, 4, true), 4),
            ABS32 => (little(w, pos, 4, false), 4),
            _ => (0, 0),
        };
        (e, disp, len)
    };
    Address {
        mem: e & ADDRESS_REGS | u64::from(width) << WIDTH,
        disp,
        pcrel: false,
        end: pos + len,
    }
}

/// A memory ModRM of 64-bit addressing in a long-mode record, from the
/// `MODRM64` and `SIB64` tables with the B and X bits of `rex`, a REX
/// byte or the same two bits of a vector prefix. A RIP-relative
/// displacement becomes the absolute target after the instruction, and
/// `tuple` scales a compressed disp8. `pos` follows ModRM.
#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn long_address(
    w: &[u8; 16],
    mut pos: usize,
    mr: u8,
    rex: u8,
    width: u16,
    tuple: u8,
    next_ip: u64,
) -> Address {
    use crate::inst::words::WIDTH;
    let mut e = MODRM64[(usize::from(rex & 1) << 8 | usize::from(mr)) & 511];
    if e & SIB_FOLLOWS != 0 {
        // REX.X selects the upper half of the SIB table.
        let row = (e as usize & SIB_ROW) | usize::from(rex & 2) << 9;
        e |= SIB64[(row | usize::from(w[pos & 15])) & 2047];
        pos += 1;
    }
    let (disp, len, pcrel) = match e & KIND {
        DISP8 => (
            (little(w, pos, 1, true) as i64 * i64::from(tuple)) as u64,
            1,
            false,
        ),
        DISP32 => (little(w, pos, 4, true), 4, false),
        RELATIVE32 => (next_ip.wrapping_add(little(w, pos, 4, true)), 4, true),
        _ => (0, 0, false),
    };
    Address {
        mem: e & ADDRESS_REGS | u64::from(width) << WIDTH,
        disp,
        pcrel,
        end: pos + len,
    }
}

// Address table entries: the base, index and scale bits of the register
// word in the memory slots, and below them, where a memory operand's word
// has its register operands, the displacement kind, whether a SIB byte
// follows and the row of the SIB table. A legacy absolute address is
// unsigned, a long-mode one without a base or SIB is RIP-relative.
const KIND: u64 = 7;
const DISP8: u64 = 1;
const DISP16: u64 = 2;
const ABS16: u64 = 3;
const DISP32: u64 = 4;
const ABS32: u64 = 5;
const RELATIVE32: u64 = 6;
const SIB_FOLLOWS: u64 = 8;
/// The SIB table row bits of an entry with `SIB_FOLLOWS`: `(mod == 0) << 8`,
/// and in long mode `REX.B << 9`.
const SIB_ROW: usize = 0x300;
/// The register word bits of an entry: everything from the base slot up.
const ADDRESS_REGS: u64 = !((1 << crate::inst::words::BASE) - 1);
const _: () = assert!(SIB_ROW < 1 << crate::inst::words::BASE);

/// 64-bit ModRM addresses by `REX.B << 8 | ModRM`.
const MODRM64: &[u64; 512] = &{
    let mut table = [0; 512];
    let mut n = 0;
    while n < 512 {
        let (b, mr) = ((n >> 8) as u16 * 8, n & 255);
        let (kind, rm) = (mr >> 6, mr & 7);
        let disp = match kind {
            1 => DISP8,
            2 => DISP32,
            _ => 0,
        };
        if mr < 0xc0 {
            table[n] = if rm == 4 {
                SIB_FOLLOWS | disp | ((kind == 0) as u64) << 8 | (n as u64 >> 8) << 9
            } else if kind == 0 && rm == 5 {
                RELATIVE32
            } else {
                address_regs(97 + rm as u16 + b, 0, 0) | disp
            };
        }
        n += 1;
    }
    table
};

/// The SIB byte's part of a 64-bit address, at `REX.X << 10 | REX.B << 9
/// | (mod == 0) << 8 | SIB`. Without a base, the displacement is a
/// disp32; an index of 4 without REX.X is none.
const SIB64: &[u64; 2048] = &{
    let mut table = [0; 2048];
    let mut n = 0;
    while n < 2048 {
        let (x, b, no_disp, sib) = (
            (n >> 10) as u16 * 8,
            (n >> 9 & 1) as u16 * 8,
            n >> 8 & 1 != 0,
            n & 255,
        );
        let (base, i, scale) = (sib as u16 & 7, (sib as u16 >> 3) & 7, (sib >> 6) as u8);
        let index = if i + x == 4 { 0 } else { 97 + i + x };
        table[n] = if no_disp && base == 5 {
            address_regs(0, index, scale) | DISP32
        } else {
            address_regs(97 + base + b, index, scale)
        };
        n += 1;
    }
    table
};

const fn address_regs(base: u16, index: u16, scale: u8) -> u64 {
    use crate::inst::words::{BASE, INDEX, SCALE};
    (base as u64) << BASE | (index as u64) << INDEX | (scale as u64) << SCALE
}

/// 32-bit ModRM addresses outside long mode by ModRM byte.
const MODRM32: &[u64; 256] = &{
    let mut table = [0; 256];
    let mut mr = 0;
    while mr < 0xc0 {
        let (kind, rm) = (mr >> 6, mr & 7);
        let disp = match kind {
            1 => DISP8,
            2 => DISP32,
            _ => 0,
        };
        table[mr] = if rm == 4 {
            SIB_FOLLOWS | disp | ((kind == 0) as u64) << 8
        } else if kind == 0 && rm == 5 {
            ABS32
        } else {
            address_regs(65 + rm as u16, 0, 0) | disp
        };
        mr += 1;
    }
    table
};

/// The SIB byte's part of a 32-bit address, at `(mod == 0) << 8 | SIB`.
/// Without a base, the displacement is a disp32, unsigned without an
/// index as well.
const SIB32: &[u64; 512] = &{
    let mut table = [0; 512];
    let mut n = 0;
    while n < 512 {
        let (no_disp, sib) = (n >> 8 != 0, n & 255);
        let (base, i, scale) = (sib & 7, (sib >> 3) & 7, (sib >> 6) as u8);
        let index = if i == 4 { 0 } else { 65 + i as u16 };
        table[n] = if no_disp && base == 5 {
            let disp = if index == 0 { ABS32 } else { DISP32 };
            address_regs(0, index, scale) | disp
        } else {
            address_regs(65 + base as u16, index, scale)
        };
        n += 1;
    }
    table
};

/// 16-bit ModRM addresses by ModRM byte: a fixed base and index pair and
/// an optional displacement, unsigned only without either register.
const MODRM16: &[u64; 256] = &{
    const BX: u16 = Register::BX.0;
    const BP: u16 = Register::BP.0;
    const SI: u16 = Register::SI.0;
    const DI: u16 = Register::DI.0;
    const PAIRS: [(u16, u16); 8] = [
        (BX, SI),
        (BX, DI),
        (BP, SI),
        (BP, DI),
        (SI, 0),
        (DI, 0),
        (BP, 0),
        (BX, 0),
    ];
    let mut table = [0; 256];
    let mut mr = 0;
    while mr < 0xc0 {
        let (kind, rm) = (mr >> 6, mr & 7);
        let (base, index) = PAIRS[rm];
        table[mr] = match kind {
            0 if rm == 6 => ABS16,
            0 => address_regs(base, index, 0),
            1 => address_regs(base, index, 0) | DISP8,
            _ => address_regs(base, index, 0) | DISP16,
        };
        mr += 1;
    }
    table
};

/// A 16-bit ModRM address: a fixed base and index pair and an optional
/// displacement, unsigned only without either register.
#[cfg(test)]
fn address16(w: &[u8; 16], mut pos: usize, mr: u8, width: u16) -> Address {
    const BX: u16 = Register::BX.0;
    const BP: u16 = Register::BP.0;
    const SI: u16 = Register::SI.0;
    const DI: u16 = Register::DI.0;
    const PAIRS: [(u16, u16); 8] = [
        (BX, SI),
        (BX, DI),
        (BP, SI),
        (BP, DI),
        (SI, 0),
        (DI, 0),
        (BP, 0),
        (BX, 0),
    ];
    let kind = mr >> 6;
    let rm = mr & 7;
    let absolute = kind == 0 && rm == 6;
    let (base, index) = if absolute {
        (0, 0)
    } else {
        PAIRS[usize::from(rm)]
    };
    let disp = if absolute {
        pos += 2;
        little(w, pos - 2, 2, false)
    } else {
        match kind {
            1 => {
                pos += 1;
                little(w, pos - 1, 1, true)
            }
            2 => {
                pos += 2;
                little(w, pos - 2, 2, true)
            }
            _ => 0,
        }
    };
    Address::new(base, index, 0, width, disp, false, pos)
}

/// Operand size in bytes of each form size tag.
const SIZES: &[u8; 16] = &{
    let mut table = [0; 16];
    let mut tag = 0;
    while tag < 16 {
        table[tag] = forms::from_size_tag(tag as u8);
        tag += 1;
    }
    table
};

/// Register ID for a ModRM or opcode field, matching `Register::field`
/// for general registers and XMM registers below 16. One load without
/// branches: REX presence is data-dependent.
#[cfg(test)]
fn reg_id(index: u8, size: u8, ext: bool) -> u16 {
    debug_assert!(matches!(size, 1 | 2 | 4 | 8) || size == 16 && index < 16);
    debug_assert!(index < 16);
    REG_IDS[usize::from(forms::size_tag(size)) << 1 | usize::from(ext)][usize::from(index) & 15]
}

/// `reg_id` for the general and XMM register sizes by size tag, REX
/// presence and index, one row of sixteen fields per `tag << 1 | ext`.
/// The lookup replaces about a dozen operations per register, which
/// measured 0.7 to 1.4 ns per record. A fill takes the row once for each
/// operand size, straight from the form ID's size tag, so that its
/// registers share one table address.
const REG_IDS: &[[u16; 16]; 32] = &{
    let mut table = [[0; 16]; 32];
    let mut n = 0;
    while n < 512 {
        let (tag, ext, index) = ((n >> 5) as u8, n & 16 != 0, (n & 15) as u8);
        let size = forms::from_size_tag(tag);
        if matches!(size, 1 | 2 | 4 | 8 | 16) {
            let high = (size == 1) & !ext & (index & 0xfc == 4);
            table[n >> 4][n & 15] = 1
                + 32 * size.trailing_zeros() as u16
                + 4 * (size == 16) as u16
                + index as u16
                + 124 * high as u16;
        }
        n += 1;
    }
    table
};

/// `REG_IDS` by size tag and a ModRM byte's reg field with the REX byte's
/// presence and R bits, each in place: `tag << 7 | rex & 0x44 | mr & 0x38`,
/// so that the fill takes the reg operand with three operations and one
/// load instead of a row address and a field index. The size tag of the
/// x87 registers gives ST0, the fixed operand of an x87 register head,
/// whose ModRM.reg selects the operation.
const REG_FIELDS: &[u16; 2048] = &{
    let mut table = [0; 2048];
    let mut n = 0;
    while n < 2048 {
        let (tag, i) = (n >> 7, n & 127);
        let field = (i >> 3) & 7 | (i & 4) << 1;
        table[n] = REG_IDS[tag << 1 | i >> 6][field];
        if tag == X87_TAG {
            table[n] = Register::ST0.0;
        }
        n += 1;
    }
    table
};

/// The size tag of an x87 register, which no general or XMM register has.
const X87_TAG: usize = forms::size_tag(10) as usize;
const _: () = assert!(REG_IDS[X87_TAG << 1][0] == 0 && REG_IDS[X87_TAG << 1 | 1][0] == 0);

/// `REG_IDS` by size tag and a field in the low three bits of ModRM.rm or
/// the opcode, shifted up by one, with the REX byte's presence and B bits
/// in place: `tag << 7 | rex & 0x41 | (field & 7) << 1`. The size tag of
/// the x87 registers gives ST(i) of ModRM.rm, for the x87 register heads.
const LOW_FIELDS: &[u16; 2048] = &{
    let mut table = [0; 2048];
    let mut n = 0;
    while n < 2048 {
        let (tag, i) = (n >> 7, n & 127);
        let field = (i >> 1) & 7 | (i & 1) << 3;
        table[n] = REG_IDS[tag << 1 | i >> 6][field];
        if tag == X87_TAG {
            table[n] = Register::ST0.0 + (field & 7) as u16;
        }
        n += 1;
    }
    table
};

/// Little-endian field of 1, 2, 4 or 8 bytes at `at`, sign-extended on
/// request. Every field ends within the window, so the clamped start
/// only lets the compiler drop the bounds check.
#[inline(always)]
fn little(w: &[u8; 16], at: usize, n: u8, signed: bool) -> u64 {
    match n {
        1 => {
            let v = w[at & 15];
            if signed {
                v as i8 as i64 as u64
            } else {
                u64::from(v)
            }
        }
        2 => {
            let a = at.min(14);
            let v = u16::from_le_bytes([w[a], w[a + 1]]);
            if signed {
                v as i16 as i64 as u64
            } else {
                u64::from(v)
            }
        }
        4 => {
            let a = at.min(12);
            let v = u32::from_le_bytes([w[a], w[a + 1], w[a + 2], w[a + 3]]);
            if signed {
                v as i32 as i64 as u64
            } else {
                u64::from(v)
            }
        }
        _ => {
            let a = at.min(8);
            let mut v = [0; 8];
            v.copy_from_slice(&w[a..a + 8]);
            u64::from_le_bytes(v)
        }
    }
}

// Both compact plans store the final opcode byte offset. The prefix
// span excludes the map escape in a two-byte legacy opcode.
#[inline]
fn plain_prefixes(op: u16, offset: u8) -> u8 {
    offset - u8::from(op >= 0x100)
}

#[inline]
fn initial_fields(prefixes: u8, offset: u8) -> Fields {
    Fields {
        prefixes: Span {
            offset: 0,
            len: prefixes,
        },
        opcode: Span { offset, len: 1 },
        ..Fields::default()
    }
}

impl<'a> CompactInstruction<'a> {
    /// The profile of the decoder that read this instruction.
    pub const fn profile(&self) -> &'a Profile {
        self.profile
    }
    /// Form ID.
    pub const fn code(&self) -> u32 {
        self.code
    }
    /// The encoded bytes of this instruction alone.
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
    /// Address of the first byte.
    pub const fn ip(&self) -> u64 {
        self.ip
    }
    /// Structural control flow.
    pub const fn flow(&self) -> Flow {
        match self.plan {
            Plan::Plain { flow, .. } | Plan::Replay { flow, .. } => flow,
            Plan::Packed(_) => Flow::Next,
        }
    }
    /// Decoder modifiers, as in
    /// [`Instruction::modifiers`](varcha_core::Instruction::modifiers).
    pub const fn modifiers(&self) -> u64 {
        self.modifiers
    }
    /// Whether the decoding profile supports this form.
    pub const fn is_available(&self) -> bool {
        self.available
    }
    /// Encoded length in bytes.
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }
    /// Whether the encoding is empty. A decoded view always holds at
    /// least one byte.
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
    /// Offset of the final opcode byte within the encoding, after any
    /// prefixes and map escape bytes.
    pub const fn opcode_offset(&self) -> usize {
        match self.plan {
            Plan::Plain { offset, .. } | Plan::Replay { offset, .. } => offset as usize,
            Plan::Packed(cached) => cached.offset() as usize,
        }
    }

    /// The index entry of this instruction at stream `position`.
    #[inline]
    pub fn summary(&self, position: usize) -> Summary {
        Summary {
            position,
            ip: self.ip,
            len: self.len(),
            advance: self.len() as u64,
            code: self.code,
            flow: self.flow(),
            available: self.available,
        }
    }

    /// Mnemonic in lower case.
    pub fn mnemonic(&self) -> &'static str {
        match self.plan {
            Plan::Plain { .. } => self.plain_name(),
            Plan::Packed(_) => packed::form(self).name,
            Plan::Replay { .. } => self.replay(false).0.mnemonic,
        }
    }

    fn plain_name(&self) -> &'static str {
        plain_name(self.profile, self.code, self.modifiers)
    }

    /// Expanded operand slots in architectural order, padded with `Operand::None`.
    pub fn operands(&self) -> [Operand<'a>; 5] {
        let mut out = [Operand::None; 5];
        self.parts(&mut out);
        out
    }

    /// Write all five operand slots and return their physical fields in one pass.
    /// Slots after the last operand are set to `Operand::None` even when reusing
    /// the array for a shorter instruction.
    ///
    /// ```
    /// use varcha_core::Operand;
    /// use varcha_x86::{CompactDecoder, DEFAULT};
    /// let decoder = CompactDecoder::new(DEFAULT).unwrap();
    /// let mut slots = [Operand::None; 5];
    /// let mov = decoder.decode(&[0x89, 0xc1], 0, true).unwrap();
    /// let fields = mov.operands_into(&mut slots);
    /// assert_eq!(fields.modrm, Some(1));
    /// assert_eq!(slots, mov.operands());
    /// let nop = decoder.decode(&[0x90], 2, true).unwrap();
    /// nop.operands_into(&mut slots);
    /// assert_eq!(slots, [Operand::None; 5]);
    /// ```
    pub fn operands_into(&self, out: &mut [Operand<'a>; 5]) -> Fields {
        *out = [Operand::None; 5];
        self.parts(out)
    }

    /// Return the physical byte spans. Plain and packed records carry
    /// enough layout information to avoid constructing operand values.
    pub fn fields(&self) -> Fields {
        let (prefixes, offset, modrm) = match self.plan {
            Plan::Plain { offset, layout, .. } => (
                plain_prefixes(forms::key(self.code), offset),
                offset,
                // An x87 head without operands has ModRM all the same.
                layout.modrm() || matches!(forms::key(self.code), 0xd8..=0xdf),
            ),
            Plan::Packed(cache) => (
                cache.prefixes(),
                cache.offset(),
                // VZEROUPPER and VZEROALL end immediately after the opcode.
                self.len() > usize::from(cache.offset()) + 1,
            ),
            Plan::Replay { .. } => return self.replay_fields(),
        };
        let mut fields = initial_fields(prefixes, offset);
        let mut end = offset + 1;
        if modrm {
            fields.modrm = Some(end);
            let mr = self.bytes[usize::from(end)];
            let addr16 = address_bits(*self.profile, self.modifiers) == 16;
            let mut buffer = [0; 16];
            let w = Window::short(&mut buffer, self.bytes, true);
            let (after, sib) = index::legacy::address_extent(w, usize::from(end), mr, addr16)
                .expect("validated address");
            fields.sib = sib;
            let disp = end + 1 + u8::from(sib.is_some());
            end = after as u8;
            if end > disp {
                fields.displacement = Some(Span {
                    offset: disp,
                    len: end - disp,
                });
            }
        }
        // Both compact layouts have at most one literal after the address.
        let len = self.len() as u8;
        if len > end {
            fields.immediate = Some(Span {
                offset: end,
                len: len - end,
            });
        }
        fields
    }

    #[inline(never)]
    fn replay_fields(&self) -> Fields {
        self.raw(&mut None).1
    }

    #[inline(always)]
    fn parts(&self, out: &mut [Operand<'a>; 5]) -> Fields {
        match self.plan {
            Plan::Plain { layout, .. } => self.plain_parts(layout, out),
            Plan::Packed(cache) => packed::parts(self, cache, packed::form(self), out),
            Plan::Replay { .. } => return self.replay_parts(out),
        }
        .expect("validated operands and fields")
    }

    // Only the general reader needs storage for a whole editable record.
    // Keep it off the plain and packed operand callers' stacks.
    #[inline(never)]
    fn replay_parts(&self, out: &mut [Operand<'a>; 5]) -> Fields {
        let mut slot = None;
        let (i, fields) = self.raw(&mut slot);
        *out = i.operands;
        fields
    }

    /// Pack this instruction and its explicit operands. Effects are not
    /// computed. Returns `Operand` only for a record the packed form cannot
    /// represent.
    #[inline(always)]
    pub fn inst(&self) -> Result<Inst> {
        if let Plan::Plain {
            layout,
            offset,
            flow,
        } = self.plan
        {
            let head = Head {
                code: self.code,
                len: self.len() as u8,
                offset,
                flow,
                layout,
                modifiers: self.modifiers,
                _abi: 0,
            };
            return Ok(head.inst(self.profile, self.bytes, self.ip));
        }
        if let Plan::Packed(cache) = self.plan {
            return Ok(packed::view_inst(self, cache));
        }
        self.packed_inst()
    }

    /// Convert this borrowed view into its owned packed record.
    #[inline]
    pub fn try_inst(&self) -> Result<Inst> {
        self.inst()
    }

    // The general record needs a large frame. Keep it out of the
    // one-pass caller.
    #[cold]
    #[inline(never)]
    fn packed_inst(&self) -> Result<Inst> {
        Inst::from_instruction(&self.unanalyzed())
    }

    /// The editable record without effects.
    fn unanalyzed(&self) -> Instruction<'a> {
        match self.plan {
            Plan::Plain { layout, .. } => {
                let mut i = self.start(self.bytes);
                self.plain_parts(layout, &mut i.operands)
                    .expect("validated plain instruction");
                i
            }
            Plan::Packed(cache) => packed::unanalyzed(self, cache),
            Plan::Replay { .. } => self.replay(false).0,
        }
    }

    /// Logical address advance in bytes.
    #[inline]
    pub const fn advance(&self) -> u64 {
        self.bytes.len() as u64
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

    /// Materialize an editable instruction and its ordinary flag effects.
    pub fn expand(&self) -> Instruction<'a> {
        let layout = match self.plan {
            Plan::Plain { layout, .. } => layout,
            Plan::Packed(cache) => return packed::expand(self, cache).0,
            Plan::Replay { .. } => return self.replay(true).0,
        };
        let mut i = self.start(self.bytes);
        self.finish(layout, &mut i)
            .expect("validated plain instruction");
        i
    }

    /// Obtain the editable record and physical spans in one expansion.
    pub fn expand_fields(&self) -> (Instruction<'a>, Fields) {
        let layout = match self.plan {
            Plan::Plain { layout, .. } => layout,
            Plan::Packed(cache) => return packed::expand(self, cache),
            Plan::Replay { .. } => return self.replay(true),
        };
        let mut out = (self.start(self.bytes), Fields::default());
        out.1 = self
            .finish(layout, &mut out.0)
            .expect("validated plain instruction");
        out
    }

    #[inline(never)]
    fn replay(&self, analyze: bool) -> (Instruction<'a>, Fields) {
        // The instruction's profile, starting IP and exact bytes cannot be
        // edited by the caller. Project only the requested effects.
        let mut slot = None;
        let (i, fields) = self.raw(&mut slot);
        if analyze {
            i.effects = effects::analyze(i, None);
        }
        (*i, fields)
    }

    #[inline]
    fn raw<'s>(&self, slot: &'s mut Option<Instruction<'a>>) -> (&'s mut Instruction<'a>, Fields) {
        decode_inner(*self.profile, self.bytes, self.ip, true, slot)
            .expect("validated extended instruction")
    }

    #[inline]
    fn start<'b>(&self, source: &'b [u8]) -> Instruction<'b> {
        self.start_named(source, self.plain_name())
    }

    #[inline]
    fn start_named<'b>(&self, source: &'b [u8], name: &'static str) -> Instruction<'b> {
        let mut i = Instruction::new(*self.profile, self.ip, source, self.code, name);
        i.opcode_offset = self.opcode_offset();
        i.flow = self.flow();
        i.available = self.available;
        i.modifiers = self.modifiers;
        i
    }

    #[inline(always)]
    fn finish(&self, layout: Layout, i: &mut Instruction<'_>) -> Result<Fields> {
        let fields = self.plain_parts(layout, &mut i.operands)?;
        i.effects = effects::analyze(i, None);
        Ok(fields)
    }

    fn plain_parts(
        &self,
        layout: forms::plain::Layout,
        operands: &mut [Operand<'_>; 5],
    ) -> Result<Fields> {
        let size = forms::from_size_tag(((self.code >> 14) & 15) as u8);
        let mut p = Prefix::default();
        let mode = self.profile.mode;
        let addr = address_bits(*self.profile, self.modifiers);
        let op = forms::key(self.code);
        let offset = self.opcode_offset() as u8;
        let prefixes = plain_prefixes(op, offset);
        if mode == 64 && prefixes != 0 {
            let last = self.bytes[usize::from(prefixes - 1)];
            if last & 0xf0 == 0x40 {
                p.apply_rex(last);
            }
        }
        let mut c = Cursor {
            bytes: self.bytes,
            pos: self.opcode_offset() + 1,
            last: true,
            fields: initial_fields(prefixes, offset),
        };
        // An x87 head without operands has ModRM all the same.
        let mr = if layout.modrm() || matches!(op, 0xd8..=0xdf) {
            c.fields.modrm = Some(c.pos as u8);
            c.byte()?
        } else {
            0
        };
        let next_ip = self.ip.wrapping_add(self.len() as u64);
        // An x87 head's layout reads its packed record; its form gives the
        // operands.
        let slots = if matches!(op, 0x9b | 0xd8..=0xdf) {
            x87_form(self.code).slots
        } else {
            layout.slots(size)
        };
        for (out, slot) in operands.iter_mut().zip(slots) {
            *out = match slot {
                Slot::Empty => break,
                Slot::Stack => Register::st(mr & 7)?.operand(),
                Slot::Reg(n) => Register::field(((mr >> 3) & 7) + p.r, n, p.ext).operand(),
                Slot::Rm(n) if mr >= 0xc0 => Register::field((mr & 7) + p.b, n, p.ext).operand(),
                Slot::Rm(n) => {
                    let mut arg = memory_operand(&mut c, &p, mr, addr, u16::from(n) * 8, 1, mode)?;
                    if let Operand::Mem(m) = &mut arg
                        && m.target.is_some()
                    {
                        m.target = Some(next_ip.wrapping_add_signed(m.displacement));
                    }
                    arg
                }
                Slot::Embedded => {
                    Register::field((self.bytes[self.opcode_offset()] & 7) + p.b, size, p.ext)
                        .operand()
                }
                Slot::Fixed(r) => r.operand(),
                Slot::One => Operand::Imm(1),
                Slot::Signed(n) => Operand::Signed(c.signed(n, false)?),
                Slot::Unsigned(n) => Operand::Imm(c.number(n, false)?),
                Slot::Relative(n) => {
                    let g = ((self.code >> 10) & 15) as u8;
                    let bits = rtm::target_bits(*self.profile, op, g, n, self.modifiers);
                    Operand::Target(wrap(next_ip.wrapping_add_signed(c.signed(n, false)?), bits))
                }
                _ => unreachable!("non-scalar slot"),
            }
        }
        debug_assert_eq!(c.pos, self.len());
        Ok(c.fields)
    }
}

#[inline(always)]
pub(super) fn expand_plain<'a>(
    p: &Profile,
    bytes: &'a [u8],
    ip: u64,
    head: Head,
) -> Result<(Instruction<'a>, Fields)> {
    let source = &bytes[..head.len as usize];
    let view = head.bind(p, source, ip);
    let mut out = Ok((view.start(source), Fields::default()));
    if let Ok((i, fields)) = &mut out {
        *fields = view.finish(head.layout, i)?;
    }
    out
}

/// Full editable decode routed through the packed one-pass readers, computing
/// effects via `Inst::into_analyzed`. The rare fallback stays out of line so
/// `Option<Instruction>` never enlarges the caller's stack frame.
#[inline]
pub(super) fn decode_full<'a>(
    profile: Profile,
    bytes: &'a [u8],
    ip: u64,
    final_input: bool,
) -> Result<Instruction<'a>> {
    let d = CompactDecoder { profile };
    if let Some(w) = bytes.first_chunk() {
        let w = Window::full(w, final_input);
        let p = &d.profile;
        if p.mode == 64 {
            if let Some(f) = index::plain_record(p, w.bytes(), |h, rex, mr, len| Plain {
                modifiers: h.modifiers,
                code: h.code,
                len,
                offset: usize::from(h.offset),
                flow: h.flow,
                layout: h.layout,
                rex: u64::from(rex),
                mr: u64::from(mr),
            })? {
                let h = Head {
                    code: f.code,
                    len: f.len as u8,
                    offset: f.offset as u8,
                    flow: f.flow,
                    layout: f.layout,
                    modifiers: f.modifiers,
                    _abi: 0,
                };
                let inst = h.fill::<true>(p, w.bytes(), ip, f.rex as u8, f.mr as u8);
                return Ok(inst.into_analyzed(profile, &bytes[..f.len]));
            }
            if vector_lead(w.bytes()) {
                if let Some(h) = d.vector(w.bytes()) {
                    return Ok(h.fill(w.bytes(), ip).into_analyzed(profile, bytes));
                }
                if let Some(h) = d.maps(w.bytes()) {
                    return Ok(h.fill(w.bytes(), ip).into_analyzed(profile, bytes));
                }
            }
        } else if let Some((inst, len)) = if p.mode == 32 {
            legacy_inst::<32>(p, w, ip)?
        } else {
            legacy_inst::<16>(p, w, ip)?
        } {
            return Ok(inst.into_analyzed(profile, &bytes[..len]));
        }
    }
    other_full(&d, bytes, ip, final_input)
}

#[inline(never)]
fn other_full<'a>(
    d: &CompactDecoder,
    bytes: &'a [u8],
    ip: u64,
    final_input: bool,
) -> Result<Instruction<'a>> {
    let p = &d.profile;
    if let Some(w) = bytes.first_chunk() {
        if p.mode == 64
            && let Some((h, rex, mr)) = if w[0] != 0x66 {
                index::x87_record(p, w, |h, rex, mr, _| (h, rex, mr))
            } else if matches!(w[1], 0x66 | 0x2e | 0x0f) {
                index::alignment_full(p, w)
            } else {
                index::opsize_full(p, w)
            }
        {
            return Ok(h.fill::<true>(p, w, ip, rex, mr).into_analyzed(*p, bytes));
        }
    } else if p.mode == 64 {
        let mut buffer = [0; 16];
        let w = Window::short(&mut buffer, bytes, final_input);
        if let Some((h, rex, mr)) = index::plain_short(p, w)? {
            return Ok(h
                .fill::<true>(p, w.bytes(), ip, rex, mr)
                .into_analyzed(*p, bytes));
        }
    } else if let Some(inst) = d.other_legacy_short(bytes, ip, final_input)? {
        return Ok(inst.into_analyzed(*p, bytes));
    }
    other_full_rest(d, bytes, ip, final_input)
}

#[inline(never)]
fn other_full_rest<'a>(
    d: &CompactDecoder,
    bytes: &'a [u8],
    ip: u64,
    final_input: bool,
) -> Result<Instruction<'a>> {
    let p = &d.profile;
    if bytes.first() == Some(&0x9b)
        && let Some(h) = index::legacy::wait(p)
    {
        return Ok(h.inst(p, bytes, ip).into_analyzed(*p, bytes));
    }
    if let Some(w) = bytes.first_chunk() {
        if p.mode == 64 && (w[0] == 0x66 && matches!(w[1], 0x66 | 0x2e | 0x0f) || w[0] == 0x2e) {
            if let Some((h, rex, mr)) = index::alignment_full(p, w) {
                return Ok(h.fill::<true>(p, w, ip, rex, mr).into_analyzed(*p, bytes));
            }
        } else if let Some((h, rex, mr)) = index::plain66(p, w, final_input)? {
            return Ok(h.fill::<true>(p, w, ip, rex, mr).into_analyzed(*p, bytes));
        }
        if p.mode == 64
            && let Some((h, rex, mr)) = index::repeat(p, w)
        {
            return Ok(h.fill::<true>(p, w, ip, rex, mr).into_analyzed(*p, bytes));
        }
        if p.mode == 64
            && p.extensions_1 & KNC == 0
            && w[0] == 0xf0
            && let Some(source) = bytes[1..].first_chunk()
        {
            if let Some((h, rex, mr)) = index::lock_full(p, source, final_input)? {
                return Ok(h.fill::<true>(p, w, ip, rex, mr).into_analyzed(*p, bytes));
            }
        } else if let Some((h, rex, mr)) = d.prefixed_with(bytes, final_input)? {
            return Ok(h.fill::<true>(p, w, ip, rex, mr).into_analyzed(*p, bytes));
        }
    } else {
        if let Some(h) = plain(p, bytes, final_input)? {
            return Ok(h.inst(p, bytes, ip).into_analyzed(*p, bytes));
        }
        if let Some(h) = d.prefixed(bytes, final_input)? {
            return Ok(h.inst(p, bytes, ip).into_analyzed(*p, bytes));
        }
    }
    if p.mode == 64 {
        if let Some(inst) = packed::inst(p, bytes, ip) {
            return Ok(inst.into_analyzed(*p, bytes));
        }
    } else if let Some(view) = index::legacy::floating(p, bytes, ip) {
        return Ok(view
            .inst()
            .expect("validated x87 record")
            .into_analyzed(*p, bytes));
    }
    general_full(*p, bytes, ip, final_input)
}

#[inline(never)]
fn general_full<'a>(
    profile: Profile,
    bytes: &'a [u8],
    ip: u64,
    final_input: bool,
) -> Result<Instruction<'a>> {
    let mut slot = None;
    let (i, _) = expanded(profile, bytes, ip, final_input, &mut slot)?;
    Ok(*i)
}

// The address tables decode every ModRM, SIB, REX and displacement as the
// arithmetic readers do, which the vector readers keep.
#[cfg(test)]
#[test]
fn address_tables_match_the_address_rules() {
    let disp = [0x80, 0xff, 0x7f, 0x80, 0x12, 0x34, 0x56, 0x78];
    for mr in 0..0xc0u8 {
        for sib in 0..=255u8 {
            if mr & 7 != 4 && sib != 0 {
                continue;
            }
            // ModRM at 2, so that every field ends within the window.
            let mut w = [0x90; 16];
            w[2] = mr;
            w[3] = sib;
            let at = if mr & 7 == 4 { 4 } else { 3 };
            for (n, d) in disp.iter().enumerate() {
                w[(at + n).min(15)] = *d;
            }
            let pos = 3;
            for rex in 0..16u8 {
                let rex = 0x40 | rex;
                let fields = Fields64 {
                    x: (rex & 2) << 2,
                    b: (rex & 1) << 3,
                };
                let a = fields.address::<true>(&w, pos, mr, 64, 1, 0x1234);
                let t = long_address(&w, pos, mr, rex, 64, 1, 0x1234);
                assert_eq!(
                    (a.mem, a.disp, a.pcrel, a.end),
                    (t.mem, t.disp, t.pcrel, t.end),
                    "{mr:02x} {sib:02x} {rex:02x}"
                );
                let a = fields.address::<true>(&w, pos, mr, 64, 8, 0x1234);
                let t = fields.table_address(&w, pos, mr, 64, 8, 0x1234);
                assert_eq!(
                    (a.mem, a.disp, a.pcrel, a.end),
                    (t.mem, t.disp, t.pcrel, t.end),
                    "{mr:02x} {sib:02x} {rex:02x}"
                );
            }
            let none = Fields64 { x: 0, b: 0 };
            let a = none.address::<false>(&w, pos, mr, 32, 1, 0);
            let t = legacy_address(&w, pos, mr, 32, false);
            assert_eq!(
                (a.mem, a.disp, a.pcrel, a.end),
                (t.mem, t.disp, t.pcrel, t.end),
                "{mr:02x} {sib:02x}"
            );
            if sib == 0 {
                let a = address16(&w, pos, mr, 16);
                let t = legacy_address(&w, pos, mr, 16, true);
                assert_eq!(
                    (a.mem, a.disp, a.pcrel, a.end),
                    (t.mem, t.disp, t.pcrel, t.end),
                    "{mr:02x}"
                );
            }
        }
    }
}

// The lookup table names the same registers as the general reader.
#[cfg(test)]
#[test]
fn register_ids_match_the_register_fields() {
    for size in [1, 2, 4, 8, 16] {
        for ext in [false, true] {
            for index in 0..16 {
                assert_eq!(
                    reg_id(index, size, ext),
                    Register::field(index, size, ext).0,
                    "{index} {size} {ext}"
                );
            }
        }
    }
}

// Sign extensions and 0F 1F in the plain cache, the repeat-selected bit
// counts and the in-place alignment and LOCK heads, against the general
// reader for complete windows and every cut, in each mode and feature
// profile.
#[cfg(test)]
#[test]
fn plain_repeat_and_prefixed_heads_match_the_general_reader() {
    extern crate std;
    use std::vec::Vec;
    let bare = Profile::new(Target::X86, 64);
    let profiles = [
        DEFAULT,
        DEFAULT.with_options(ALL_FEATURES | STRICT_ENCODING),
        bare,
        bare.with_options(BMI1 | STRICT_ENCODING),
        bare.with_options(LZCNT | POPCNT),
        DEFAULT.with_extensions_1(HISTORICAL),
        DEFAULT.with_extensions_1(FORCE_RESERVED_NOP),
        DEFAULT.with_extensions_1(KNC),
        Profile::new(Target::X86, 32),
        Profile::new(Target::X86, 16).with_options(POPCNT | BMI1),
    ];
    let prefixes: [&[u8]; 21] = [
        &[],
        &[0x66],
        &[0x67],
        &[0xf0],
        &[0xf2],
        &[0xf3],
        &[0x2e],
        &[0x66, 0x66, 0x2e],
        &[0x66, 0xf3],
        &[0xf3, 0x66],
        &[0x48],
        &[0x40],
        &[0x4d],
        &[0xf3, 0x48],
        &[0xf0, 0x49],
        &[0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x2e],
        &[0x41],
        &[0x66, 0x2e],
        &[0x66, 0x41],
        &[0x66; 11],
        &[
            0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x2e,
        ],
    ];
    let opcodes: [&[u8]; 9] = [
        &[0x98],
        &[0x99],
        &[0x0f, 0xb8],
        &[0x0f, 0xbc],
        &[0x0f, 0xbd],
        &[0x0f, 0x1f],
        &[0xff],
        &[0x01],
        &[0x87],
    ];
    let mut inputs: Vec<Vec<u8>> = Vec::new();
    for prefix in prefixes {
        for opcode in opcodes {
            for mr in [0x00, 0x04, 0x05, 0x08, 0x44, 0x84, 0xc0, 0xc9, 0x0c] {
                let mut bytes = [prefix, opcode].concat();
                bytes.extend([mr, 0x25, 0xfa, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
                inputs.push(bytes);
            }
        }
    }
    let ip = u64::MAX - 5;
    let mut complete = 0;
    for p in profiles {
        let d = CompactDecoder::new(p).unwrap();
        for input in &inputs {
            for n in 1..=input.len() {
                let bytes = &input[..n];
                for last in [false, true] {
                    let mut slot = None;
                    let want = decode_inner(p, bytes, ip, last, &mut slot).map(|(i, _)| *i);
                    let inst = d.decode_inst(bytes, ip, last);
                    assert_eq!(
                        inst,
                        want.and_then(|i| Inst::from_instruction(&i)),
                        "{p:?} {bytes:02x?} {last}"
                    );
                    assert_eq!(
                        d.summary_at(bytes, ip, 3, last),
                        want.map(|i| Summary::from_instruction(&i, 3)),
                        "{p:?} {bytes:02x?} {last}"
                    );
                    if let (Ok(view), Ok(i)) = (d.decode(bytes, ip, last), want) {
                        assert_eq!(view.mnemonic(), i.mnemonic, "{bytes:02x?}");
                        assert_eq!(view.operands(), i.operands, "{bytes:02x?}");
                        assert_eq!(view.code(), i.code);
                        complete += usize::from(n >= 16);
                    }
                }
            }
        }
    }
    assert!(complete > 10_000, "{complete}");
}

// The alignment reader admits a leading 66, as do the packed SSE forms.
// Check their boundary, LOCK and nearby opcodes against the full parser,
// bypassing dispatch in both compact and editable public methods.
#[cfg(test)]
#[test]
fn extended_prefixes_preserve_error_order_and_summary() {
    let ip = u64::MAX - 3;
    let legacy = Profile::new(Target::X86, 16);
    for p in [
        DEFAULT,
        DEFAULT.with_options(ALL_FEATURES | STRICT_ENCODING),
        DEFAULT.with_extensions_1(HISTORICAL),
        DEFAULT.with_extensions_1(KNC),
        legacy,
        legacy.with_extensions_2(EARLY_16),
        Profile::new(Target::X86, 32),
    ] {
        let d = CompactDecoder::new(p).unwrap();
        let check = |input: &[u8]| {
            for n in 0..=input.len() {
                let bytes = &input[..n];
                for last in [false, true] {
                    let mut slot = None;
                    let want = decode_inner(p, bytes, ip, last, &mut slot)
                        .map(|(i, _)| Summary::from_instruction(i, 17));
                    assert_eq!(
                        d.summary_at(bytes, ip, 17, last),
                        want,
                        "{p:?} {bytes:02x?}"
                    );
                    assert_eq!(
                        d.decode(bytes, ip, last).map(|view| view.summary(17)),
                        want,
                        "{p:?} {bytes:02x?}"
                    );
                }
            }
        };
        for pad in 0..=15 {
            let mut bytes = [0x66; 24];
            bytes[pad..pad + 9].copy_from_slice(&[0x2e, 0x0f, 0x1f, 0x84, 0x25, 1, 2, 3, 4]);
            check(&bytes[..pad + 9]);
        }
        for lead in [0x66, 0x2e, 0xf0, 0xf1, 0xf2, 0xf3] {
            for op in [0x0d, 0x10, 0x18, 0x1e, 0x1f, 0x20, 0x58, 0x6f] {
                for mr in [0x04, 0x7c, 0x85, 0xc0] {
                    check(&[lead, 0x0f, op, mr, 0x25, 1, 2, 3, 4]);
                }
            }
        }
        check(&[0xf0, 0x01, 0x04, 0x25, 1, 2, 3, 4]);
        check(&[0xc5, 0xf8, 0x58, 0x44, 0x24, 0xf0]);
        check(&[0x62, 0xf1, 0x7c, 0xc0, 0x58, 0xc1]);
    }
}

impl<'a> varcha_core::CompactRecordView<'a> for CompactInstruction<'a> {
    type Record = Inst;

    #[inline]
    fn profile(&self) -> Profile {
        *self.profile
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
    fn opcode_offset(&self) -> usize {
        self.opcode_offset()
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
        if let Ok(inst) = self.inst() {
            crate::format_inst(&inst, self.bytes(), syntax, out)
        } else {
            crate::format(&self.expand(), syntax, out)
        }
    }
}

impl varcha_core::CompactBackend for CompactDecoder {
    const TARGET: Target = Target::X86;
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
        let (mut len, mut next_ip) = (0, ip);
        let inst = self.decode_inst_next(bytes, &mut len, &mut next_ip, final_input)?;
        Ok((inst, len, len as u64, state))
    }
}
