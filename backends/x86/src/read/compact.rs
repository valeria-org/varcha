//! Borrowed x86 records. Keep policy in the decoder and use the exact
//! instruction bytes for variable-size values. There is no backing arena.
use super::*;
use forms::plain::{Layout, recipe};
use varcha_core::Summary;

/// A reusable x86 decoder with a validated, immutable processor profile.
#[derive(Clone, Debug)]
pub struct CompactDecoder {
    profile: Profile,
}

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
}

impl CompactDecoder {
    #[inline]
    pub fn new(profile: Profile) -> Result<Self> {
        check(profile)?;
        Ok(Self { profile })
    }

    pub const fn profile(&self) -> Profile {
        self.profile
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
        if let Some(head) = plain(&self.profile, bytes, final_input)? {
            return Ok(head.bind(&self.profile, bytes, ip));
        }
        self.extended(bytes, ip, final_input)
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
        match index::legacy::recognize(&self.profile, bytes, final_input)? {
            Some(head) => Ok(head.bind(&self.profile, bytes, ip)),
            None => self.extended(bytes, ip, final_input),
        }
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
        if self.profile.mode != 64 {
            return self.legacy_summary(bytes, ip, position, final_input);
        }
        if let Some(h) = plain(&self.profile, bytes, final_input)? {
            return Ok(h.summary(&self.profile, ip, position));
        }
        self.extended_summary(bytes, ip, position, final_input)
    }

    #[inline(never)]
    fn legacy_summary(
        &self,
        bytes: &[u8],
        ip: u64,
        position: usize,
        final_input: bool,
    ) -> Result<Summary> {
        match index::legacy::recognize(&self.profile, bytes, final_input)? {
            Some(h) => Ok(h.summary(&self.profile, ip, position)),
            None => self.extended_summary(bytes, ip, position, final_input),
        }
    }

    #[inline(never)]
    fn extended_summary(
        &self,
        bytes: &[u8],
        ip: u64,
        position: usize,
        final_input: bool,
    ) -> Result<Summary> {
        if let Some(h) = self.prefixed(bytes, final_input)? {
            return Ok(h.bind(&self.profile, bytes, ip).summary(position));
        }
        if let Some(view) = self.deferred(bytes, ip) {
            return Ok(view.summary(position));
        }
        Ok(self.replay(bytes, ip, final_input)?.summary(position))
    }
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

    #[inline]
    fn available(self, p: &Profile) -> bool {
        self.modifiers & INVALID_LOCK == 0
            && (self.code & 0x3ff != 0x82 || p.mode != 64)
            && (p.options & NO_CMOV == 0 || !matches!(self.code & 0x3ff, 0x140..=0x14f))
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
mod packed;
pub(super) use index::{plain, special};
pub(super) use packed::direct;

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
    pub const fn profile(&self) -> &'a Profile {
        self.profile
    }
    pub const fn code(&self) -> u32 {
        self.code
    }
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
    pub const fn ip(&self) -> u64 {
        self.ip
    }
    pub const fn flow(&self) -> Flow {
        match self.plan {
            Plan::Plain { flow, .. } | Plan::Replay { flow, .. } => flow,
            Plan::Packed(_) => Flow::Next,
        }
    }
    pub const fn modifiers(&self) -> u64 {
        self.modifiers
    }
    pub const fn is_available(&self) -> bool {
        self.available
    }
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
    pub const fn opcode_offset(&self) -> usize {
        match self.plan {
            Plan::Plain { offset, .. } | Plan::Replay { offset, .. } => offset as usize,
            Plan::Packed(cached) => cached.offset() as usize,
        }
    }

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

    pub fn mnemonic(&self) -> &'static str {
        match self.plan {
            Plan::Plain { .. } => self.plain_name(),
            Plan::Packed(_) => packed::form(self).name,
            Plan::Replay { .. } => self.replay(false).0.mnemonic,
        }
    }

    fn plain_name(&self) -> &'static str {
        let op = forms::key(self.code);
        if matches!(op, 0x40 | 0x48) {
            let size = forms::from_size_tag(((self.code >> 14) & 15) as u8);
            return forms::form(op, forms::NONE, size, self.profile.mode as u8, 0, 0)
                .expect("legacy INC or DEC")
                .name;
        }
        if op >= 0x200 {
            vector::basic_recipe(op, 0, 16, false)
                .expect("validated packed form")
                .name
        } else {
            let g = ((self.code >> 10) & 15) as u8;
            recipe(op, g, 0).expect("validated integer form").0
        }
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
                layout.modrm(),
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
            let (after, sib) =
                index::legacy::address_extent(self.bytes, usize::from(end), mr, addr16, true)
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
        let mr = if layout.modrm() {
            c.fields.modrm = Some(c.pos as u8);
            c.byte()?
        } else {
            0
        };
        let next_ip = self.ip.wrapping_add(self.len() as u64);
        for (out, slot) in operands.iter_mut().zip(layout.slots(size)) {
            *out = match slot {
                Slot::Empty => break,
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
    project(p, bytes, ip, head, Fields::default(), |out, fields| {
        *out = fields
    })
}

#[inline]
pub(super) fn expand_state<'a>(
    p: &Profile,
    bytes: &'a [u8],
    ip: u64,
    head: Head,
    state: State,
) -> Result<(Instruction<'a>, State)> {
    project(p, bytes, ip, head, state, |_, _| {})
}

// Construct the requested result shape before decoding operands. Returning
// a pair with fields from the state path would copy the entire editable
// instruction again to swap the second member.
#[inline(always)]
fn project<'a, T>(
    p: &Profile,
    bytes: &'a [u8],
    ip: u64,
    head: Head,
    extra: T,
    set: impl FnOnce(&mut T, Fields),
) -> Result<(Instruction<'a>, T)> {
    let source = &bytes[..head.len as usize];
    let view = head.bind(p, source, ip);
    let mut out = Ok((view.start(source), extra));
    if let Ok((i, extra)) = &mut out {
        set(extra, view.finish(head.layout, i)?);
    }
    out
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
        DEFAULT.with_extensions_hi(HISTORICAL),
        DEFAULT.with_extensions_hi(KNC),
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
