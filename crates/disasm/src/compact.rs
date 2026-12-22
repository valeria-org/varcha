//! Typed compact streams. The reader selects the concrete view and keeps
//! all invariant configuration outside the returned record.
use super::*;

/// A read-only architecture-specific record. An expanded instruction
/// retains its original source bytes and can be edited independently.
pub trait CompactView<'a>: Copy {
    /// The encoded bytes, borrowed from the input.
    fn bytes(&self) -> &'a [u8];
    /// Mnemonic of the form.
    fn mnemonic(&self) -> &'static str;
    /// The [`Summary`] of this view, found at `position` in the input.
    fn summary(&self, position: usize) -> Summary;
    /// Explicit operand slots, padded with [`Operand::None`].
    fn operands(&self) -> [Operand<'a>; 5];
    /// The complete, editable [`Instruction`].
    fn expand(&self) -> Instruction<'a>;
}

/// Generic access to compact decoders without a union sized to fit every
/// target. The reader and the input live for at least as long as each view.
/// Backends may depend on incoming stream state and return a new state.
pub trait CompactReader {
    /// The view this reader returns, borrowing the reader and the input.
    type View<'a>: CompactView<'a>
    where
        Self: 'a;

    /// The profile every read uses.
    fn profile(&self) -> Profile;

    /// Read one instruction at the start of `bytes`, which is at checkpoint
    /// `at`, and return its view and the outgoing state. `final_input` says
    /// whether more bytes can follow, as for [`step`].
    fn read_at<'a>(
        &'a self,
        bytes: &'a [u8],
        at: Checkpoint,
        final_input: bool,
    ) -> Result<(Self::View<'a>, State)>;

    /// A target can answer this directly when the consumer needs no operands.
    fn scan_at(&self, bytes: &[u8], at: Checkpoint, final_input: bool) -> Result<(Summary, State)> {
        let (i, state) = self.read_at(bytes, at, final_input)?;
        Ok((i.summary(at.position), state))
    }
}

/// A typed stream of compact records. Holding a decoded view does not
/// prevent advancing or dropping this cursor. Views borrow the reader and
/// bytes, never the cursor. `try_decode` and `try_summary` can be mixed.
pub struct CompactStream<'a, D: CompactReader> {
    decoder: &'a D,
    rest: &'a [u8],
    at: Checkpoint,
    failed: bool,
    /// The decoder profile's address mask, chosen once for the stream.
    ip_mask: u64,
}

impl<'a, D: CompactReader> CompactStream<'a, D> {
    /// A stream over `bytes` starting at position and address zero.
    pub fn new(decoder: &'a D, bytes: &'a [u8]) -> Self {
        Self::with_ip(decoder, bytes, 0)
    }

    /// A stream over `bytes` whose first byte is at address `ip`.
    pub fn with_ip(decoder: &'a D, bytes: &'a [u8], ip: u64) -> Self {
        Self::resume(
            decoder,
            bytes,
            Checkpoint {
                position: 0,
                ip,
                state: State::default(),
            },
        )
    }

    /// The first byte of `bytes` corresponds to `at.position`.
    pub fn resume(decoder: &'a D, bytes: &'a [u8], at: Checkpoint) -> Self {
        Self {
            decoder,
            rest: bytes,
            at,
            failed: false,
            ip_mask: crate::ip_mask(decoder.profile()),
        }
    }

    /// Position, address and state of the next instruction.
    pub const fn checkpoint(&self) -> Checkpoint {
        self.at
    }
    /// Position of the next instruction in the stream input.
    pub const fn position(&self) -> usize {
        self.at.position
    }
    /// Address of the next instruction.
    pub const fn ip(&self) -> u64 {
        self.at.ip
    }
    /// The input not yet read.
    pub const fn remaining(&self) -> &'a [u8] {
        self.rest
    }

    #[inline]
    fn commit(&mut self, entry: Summary, state: State) -> Result<()> {
        self.at = self.at.after(
            self.decoder.profile(),
            self.rest,
            entry.len,
            entry.advance,
            state,
        )?;
        self.rest = &self.rest[entry.len..];
        Ok(())
    }

    /// Decode from a complete buffer. On failure the checkpoint is unchanged.
    #[inline]
    pub fn try_decode(&mut self) -> Result<Option<D::View<'a>>> {
        if self.rest.is_empty() {
            return Ok(None);
        }
        let (i, state) = self.decoder.read_at(self.rest, self.at, true)?;
        self.commit(i.summary(self.at.position), state)?;
        Ok(Some(i))
    }

    /// Fill caller storage with borrowed records. Initialize the buffer
    /// with `None` and reuse it across calls. Only the returned prefix has
    /// been written. On error the count names the accepted prefix and the
    /// checkpoint still refers to the first unaccepted instruction.
    pub fn batch(
        &mut self,
        slots: &mut [Option<D::View<'a>>],
    ) -> core::result::Result<usize, (usize, Fault)> {
        for (count, slot) in slots.iter_mut().enumerate() {
            match self.try_decode() {
                Ok(Some(i)) => *slot = Some(i),
                Ok(None) => return Ok(count),
                Err(error) => return Err((count, Fault { at: self.at, error })),
            }
        }
        Ok(slots.len())
    }

    /// Retain the next native instruction without borrowing the reader or
    /// input. This uses the summary path, so operand expansion can wait until
    /// [Snapshot::view]. A custom reader must use the native profile and the
    /// same instruction boundaries as [step].
    pub fn try_snapshot(&mut self) -> Result<Option<Snapshot>> {
        if self.rest.is_empty() {
            return Ok(None);
        }
        let (entry, state) = self.decoder.scan_at(self.rest, self.at, true)?;
        let profile = self.decoder.profile();
        let limit = match profile.target {
            Target::X86 => Snapshot::MAX_LEN,
            Target::Arm if entry.len == 4 || (profile.mode == 16 && entry.len == 2) => 4,
            Target::Arm => return Err(Error::Invalid),
            Target::Mips if entry.len == 4 || entry.len == 2 => 4,
            Target::Mips => return Err(Error::Invalid),
            Target::Power if matches!(entry.len, 2 | 4 | 8) => 8,
            Target::Power => return Err(Error::Invalid),
            Target::Riscv if entry.len == 4 || entry.len == 2 => 4,
            Target::Riscv => return Err(Error::Invalid),
            Target::Cil | Target::Evm | Target::Lua | Target::CPython | Target::Wasm => {
                if entry.len > Snapshot::MAX_LEN {
                    return Err(Error::Unsupported);
                }
                Snapshot::MAX_LEN
            }
            _ => return Err(Error::Unsupported),
        };
        let valid_advance = if profile.target == Target::Evm {
            entry.advance >= entry.len as u64 && entry.advance <= 33
        } else {
            entry.advance == entry.len as u64
        };
        if entry.len > limit
            || entry.len > self.rest.len()
            || entry.len == 0
            || entry.position != self.at.position
            || entry.ip != self.at.ip
            || !valid_advance
        {
            return Err(Error::Invalid);
        }
        let saved = Snapshot::capture(profile, self.at, &self.rest[..entry.len]);
        self.commit(entry, state)?;
        Ok(Some(saved))
    }

    /// Read the next [`Summary`] through the reader's scan path, or return
    /// `None` at the end of the input. On failure the checkpoint is unchanged.
    #[inline]
    pub fn try_summary(&mut self) -> Result<Option<Summary>> {
        if self.rest.is_empty() {
            return Ok(None);
        }
        let (entry, state) = self.decoder.scan_at(self.rest, self.at, true)?;
        self.commit(entry, state)?;
        Ok(Some(entry))
    }
}

impl<'a, D: CompactReader + RecordReader> CompactStream<'a, D> {
    /// Decode the next owned record from a complete buffer, as
    /// [`visit_records`]. On failure the checkpoint is unchanged. Records,
    /// views and summaries can be mixed on one stream. For x86 the stream
    /// advances by the length the reader measured, as
    /// `x86::CompactDecoder::decode_inst_next` does.
    // Always inline, like `record_at`: as a call the record returns
    // through memory. With the vector heads in the reader's frame the
    // cursor outgrew the inliner's threshold, and the facade's record loop
    // was 3 to 8 ns slower per record.
    #[inline(always)]
    pub fn try_record(&mut self) -> Result<Option<<D as RecordReader>::Record>> {
        if self.rest.is_empty() {
            return Ok(None);
        }
        let (record, len, advance, state) = self.decoder.record_at(self.rest, self.at, true)?;
        let (at, rest) = self
            .at
            .after_masked(self.ip_mask, self.rest, len, advance, state)?;
        (self.at, self.rest) = (at, rest);
        Ok(Some(record))
    }
}

impl<'a, D: CompactReader> Iterator for CompactStream<'a, D> {
    type Item = core::result::Result<D::View<'a>, Fault>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        match self.try_decode() {
            Ok(view) => view.map(Ok),
            Err(error) => {
                self.failed = true;
                Some(Err(Fault { at: self.at, error }))
            }
        }
    }
}

/// Visit a complete or partial chunk without allocating. The callback
/// receives the incoming checkpoint and may retain the view. A failed
/// callback, incomplete instruction or overflow leaves the first unaccepted
/// byte at the cursor. Resume with that suffix plus any new input.
#[inline]
pub fn visit_compact<'a, D: CompactReader>(
    decoder: &'a D,
    mut bytes: &'a [u8],
    cursor: &mut Checkpoint,
    final_input: bool,
    limit: usize,
    mut accept: impl FnMut(Checkpoint, D::View<'a>) -> Result<()>,
) -> Result<usize> {
    if limit != 0 && bytes.is_empty() && !final_input {
        return Err(Error::NeedMore(1));
    }
    let mut count = 0;
    while count < limit && !bytes.is_empty() {
        let (view, state) = decoder.read_at(bytes, *cursor, final_input)?;
        let entry = view.summary(cursor.position);
        let after = cursor.after(decoder.profile(), bytes, entry.len, entry.advance, state)?;
        accept(*cursor, view)?;
        *cursor = after;
        bytes = &bytes[entry.len..];
        count += 1;
    }
    Ok(count)
}

// Forward the shared read-only interface without exposing each target's
// private fields. These adapters contain no encoding or recognition rules.
#[cfg(any(
    feature = "x86",
    feature = "arm",
    feature = "mips",
    feature = "power",
    feature = "cil",
    feature = "evm",
    feature = "lua",
    feature = "cpython",
    feature = "wasm",
    feature = "riscv"
))]
macro_rules! compact_view {
    ($target:ident) => {
        impl<'a> CompactView<'a> for $target::CompactInstruction<'a> {
            #[inline]
            fn bytes(&self) -> &'a [u8] {
                self.bytes()
            }
            #[inline]
            fn mnemonic(&self) -> &'static str {
                self.mnemonic()
            }
            #[inline]
            fn operands(&self) -> [Operand<'a>; 5] {
                self.operands()
            }
            #[inline]
            fn summary(&self, position: usize) -> Summary {
                self.summary(position)
            }
            #[inline]
            fn expand(&self) -> Instruction<'a> {
                self.expand()
            }
        }
    };
}

#[cfg(any(feature = "x86", feature = "evm"))]
macro_rules! stateless_reader {
    ($target:ident) => {
        compact_view!($target);
        impl CompactReader for $target::CompactDecoder {
            type View<'a> = $target::CompactInstruction<'a>;
            #[inline]
            fn profile(&self) -> Profile {
                self.profile()
            }
            #[inline]
            fn read_at<'a>(
                &'a self,
                bytes: &'a [u8],
                at: Checkpoint,
                final_input: bool,
            ) -> Result<(Self::View<'a>, State)> {
                Ok((self.decode(bytes, at.ip, final_input)?, at.state))
            }
            #[inline]
            fn scan_at(
                &self,
                bytes: &[u8],
                at: Checkpoint,
                final_input: bool,
            ) -> Result<(Summary, State)> {
                Ok((
                    self.summary_at(bytes, at.ip, at.position, final_input)?,
                    at.state,
                ))
            }
        }
    };
}

#[cfg(feature = "x86")]
stateless_reader!(x86);
#[cfg(feature = "evm")]
stateless_reader!(evm);

#[cfg(feature = "arm")]
compact_view!(arm);
#[cfg(feature = "arm")]
impl CompactReader for arm::CompactDecoder {
    type View<'a> = arm::CompactInstruction<'a>;
    #[inline]
    fn profile(&self) -> Profile {
        self.profile()
    }
    #[inline]
    fn read_at<'a>(
        &'a self,
        bytes: &'a [u8],
        at: Checkpoint,
        final_input: bool,
    ) -> Result<(Self::View<'a>, State)> {
        self.read(bytes, at.ip, at.state, final_input)
    }
    #[inline]
    fn scan_at(&self, bytes: &[u8], at: Checkpoint, final_input: bool) -> Result<(Summary, State)> {
        self.scan(bytes, at.ip, at.state, at.position, final_input)
    }
}

#[cfg(feature = "cil")]
compact_view!(cil);
#[cfg(feature = "cil")]
impl CompactReader for cil::CompactDecoder {
    type View<'a> = cil::CompactInstruction<'a>;
    #[inline]
    fn profile(&self) -> Profile {
        self.profile()
    }
    #[inline]
    fn read_at<'a>(
        &'a self,
        bytes: &'a [u8],
        at: Checkpoint,
        final_input: bool,
    ) -> Result<(Self::View<'a>, State)> {
        self.read(bytes, at.ip, at.state, final_input)
    }
    #[inline]
    fn scan_at(&self, bytes: &[u8], at: Checkpoint, final_input: bool) -> Result<(Summary, State)> {
        self.scan(bytes, at.ip, at.state, at.position, final_input)
    }
}

#[cfg(feature = "lua")]
compact_view!(lua);
#[cfg(feature = "lua")]
impl CompactReader for lua::CompactDecoder {
    type View<'a> = lua::CompactInstruction<'a>;
    #[inline]
    fn profile(&self) -> Profile {
        self.profile()
    }
    #[inline]
    fn read_at<'a>(
        &'a self,
        bytes: &'a [u8],
        at: Checkpoint,
        final_input: bool,
    ) -> Result<(Self::View<'a>, State)> {
        self.read(bytes, at.ip, at.state, final_input)
    }
    #[inline]
    fn scan_at(&self, bytes: &[u8], at: Checkpoint, final_input: bool) -> Result<(Summary, State)> {
        self.scan(bytes, at.ip, at.state, at.position, final_input)
    }
}

#[cfg(feature = "cpython")]
compact_view!(cpython);
#[cfg(feature = "cpython")]
impl CompactReader for cpython::CompactDecoder {
    type View<'a> = cpython::CompactInstruction<'a>;
    #[inline]
    fn profile(&self) -> Profile {
        self.profile()
    }
    #[inline]
    fn read_at<'a>(
        &'a self,
        bytes: &'a [u8],
        at: Checkpoint,
        final_input: bool,
    ) -> Result<(Self::View<'a>, State)> {
        self.read(bytes, at.ip, at.state, final_input)
    }
    #[inline]
    fn scan_at(&self, bytes: &[u8], at: Checkpoint, final_input: bool) -> Result<(Summary, State)> {
        self.scan(bytes, at.ip, at.state, at.position, final_input)
    }
}

#[cfg(feature = "wasm")]
compact_view!(wasm);
#[cfg(feature = "wasm")]
impl CompactReader for wasm::CompactDecoder {
    type View<'a> = wasm::CompactInstruction<'a>;
    #[inline]
    fn profile(&self) -> Profile {
        self.profile()
    }
    #[inline]
    fn read_at<'a>(
        &'a self,
        bytes: &'a [u8],
        at: Checkpoint,
        final_input: bool,
    ) -> Result<(Self::View<'a>, State)> {
        self.read(bytes, at.ip, at.state, final_input)
    }
    #[inline]
    fn scan_at(&self, bytes: &[u8], at: Checkpoint, final_input: bool) -> Result<(Summary, State)> {
        self.scan(bytes, at.ip, at.state, at.position, final_input)
    }
}

#[cfg(feature = "mips")]
compact_view!(mips);
#[cfg(feature = "mips")]
impl CompactReader for mips::CompactDecoder {
    type View<'a> = mips::CompactInstruction<'a>;
    #[inline]
    fn profile(&self) -> Profile {
        self.profile()
    }
    #[inline]
    fn read_at<'a>(
        &'a self,
        bytes: &'a [u8],
        at: Checkpoint,
        final_input: bool,
    ) -> Result<(Self::View<'a>, State)> {
        self.read(bytes, at.ip, at.state, final_input)
    }
    #[inline]
    fn scan_at(&self, bytes: &[u8], at: Checkpoint, final_input: bool) -> Result<(Summary, State)> {
        self.scan(bytes, at.ip, at.state, at.position, final_input)
    }
}

#[cfg(feature = "power")]
compact_view!(power);
#[cfg(feature = "power")]
impl CompactReader for power::CompactDecoder {
    type View<'a> = power::CompactInstruction<'a>;
    #[inline]
    fn profile(&self) -> Profile {
        self.profile()
    }
    #[inline]
    fn read_at<'a>(
        &'a self,
        bytes: &'a [u8],
        at: Checkpoint,
        final_input: bool,
    ) -> Result<(Self::View<'a>, State)> {
        self.read(bytes, at.ip, at.state, final_input)
    }
    #[inline]
    fn scan_at(&self, bytes: &[u8], at: Checkpoint, final_input: bool) -> Result<(Summary, State)> {
        self.scan(bytes, at.ip, at.state, at.position, final_input)
    }
}

#[cfg(feature = "riscv")]
compact_view!(riscv);
#[cfg(feature = "riscv")]
impl CompactReader for riscv::CompactDecoder {
    type View<'a> = riscv::CompactInstruction<'a>;
    #[inline]
    fn profile(&self) -> Profile {
        self.profile()
    }
    #[inline]
    fn read_at<'a>(
        &'a self,
        bytes: &'a [u8],
        at: Checkpoint,
        final_input: bool,
    ) -> Result<(Self::View<'a>, State)> {
        self.read(bytes, at.ip, at.state, final_input)
    }
    #[inline]
    fn scan_at(&self, bytes: &[u8], at: Checkpoint, final_input: bool) -> Result<(Summary, State)> {
        self.scan(bytes, at.ip, at.state, at.position, final_input)
    }
}

#[cfg(any(
    feature = "x86",
    feature = "arm",
    feature = "mips",
    feature = "power",
    feature = "cil",
    feature = "evm",
    feature = "lua",
    feature = "cpython",
    feature = "wasm",
    feature = "riscv"
))]
pub(super) fn seek<D: CompactReader>(
    d: &D,
    input: &[u8],
    at: &mut Checkpoint,
    position: usize,
    final_input: bool,
) -> Result<()> {
    while at.position < position {
        let bytes = &input[at.position..];
        let (entry, state) = d.scan_at(bytes, *at, final_input)?;
        let after = at.after(d.profile(), bytes, entry.len, entry.advance, state)?;
        if after.position > position {
            return Err(Error::Alignment);
        }
        *at = after;
    }
    Ok(())
}

#[cfg(any(
    feature = "x86",
    feature = "arm",
    feature = "mips",
    feature = "power",
    feature = "cil",
    feature = "evm",
    feature = "lua",
    feature = "cpython",
    feature = "wasm",
    feature = "riscv"
))]
#[inline]
pub(super) fn summaries<D: CompactReader>(
    d: &D,
    mut rest: &[u8],
    cursor: &mut Checkpoint,
    final_input: bool,
    limit: usize,
    mut accept: impl FnMut(Summary) -> Result<()>,
) -> Result<usize> {
    if limit != 0 && rest.is_empty() && !final_input {
        return Err(Error::NeedMore(1));
    }
    let mut count = 0;
    while count < limit && !rest.is_empty() {
        let (entry, state) = d.scan_at(rest, *cursor, final_input)?;
        let after = cursor.after(d.profile(), rest, entry.len, entry.advance, state)?;
        accept(entry)?;
        *cursor = after;
        rest = &rest[entry.len..];
        count += 1;
    }
    Ok(count)
}
