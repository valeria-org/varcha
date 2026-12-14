//! Runtime selection without requiring an expanded instruction per step.
use super::*;

/// A checked decoder selected at runtime. Use [NativeDecoder::visit] to
/// select the backend once per chunk, or pass this to a [CompactStream]
/// to interleave views, scans and snapshots.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum NativeDecoder {
    /// The x86 compact decoder.
    #[cfg(feature = "x86")]
    X86(x86::CompactDecoder),
    /// The A64 compact decoder.
    #[cfg(feature = "arm")]
    Arm(arm::CompactDecoder),
}

/// Borrowed, immutable result from a [NativeDecoder]. Match the variant
/// for target-specific projections such as x86 constant offsets. The view
/// borrows the decoder and the input independently of any cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NativeView<'a> {
    /// An x86 compact view.
    #[cfg(feature = "x86")]
    X86(x86::CompactInstruction<'a>),
    /// An A64 compact view.
    #[cfg(feature = "arm")]
    Arm(arm::CompactInstruction<'a>),
}

impl NativeDecoder {
    /// Validate the complete profile, even when no input is available.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unsupported`] for a target that is not enabled and
    /// the backend's profile errors, such as [`Error::Profile`], otherwise.
    pub fn new(profile: Profile) -> Result<Self> {
        match profile.target {
            #[cfg(feature = "x86")]
            Target::X86 => x86::CompactDecoder::new(profile).map(Self::X86),
            #[cfg(feature = "arm")]
            Target::Arm => arm::CompactDecoder::new(profile).map(Self::Arm),
            _ => Err(Error::Unsupported),
        }
    }

    /// The validated profile.
    pub const fn profile(&self) -> Profile {
        match self {
            #[cfg(feature = "x86")]
            Self::X86(d) => d.profile(),
            #[cfg(feature = "arm")]
            Self::Arm(d) => d.profile(),
        }
    }

    /// Visit at most `limit` instructions. A failed callback, truncated
    /// instruction or overflow leaves the cursor on the first unaccepted
    /// input byte. Retry at the same checkpoint with that suffix.
    #[inline]
    pub fn visit<'a>(
        &'a self,
        bytes: &'a [u8],
        cursor: &mut Checkpoint,
        final_input: bool,
        limit: usize,
        mut accept: impl FnMut(Checkpoint, NativeView<'a>) -> Result<()>,
    ) -> Result<usize> {
        match self {
            #[cfg(feature = "x86")]
            Self::X86(d) => visit_compact(d, bytes, cursor, final_input, limit, |at, view| {
                accept(at, NativeView::X86(view))
            }),
            #[cfg(feature = "arm")]
            Self::Arm(d) => visit_compact(d, bytes, cursor, final_input, limit, |at, view| {
                accept(at, NativeView::Arm(view))
            }),
        }
    }
}

impl CompactReader for NativeDecoder {
    type View<'a> = NativeView<'a>;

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
    ) -> Result<(NativeView<'a>, State)> {
        match self {
            #[cfg(feature = "x86")]
            Self::X86(d) => d
                .read_at(bytes, at, final_input)
                .map(|(v, s)| (NativeView::X86(v), s)),
            #[cfg(feature = "arm")]
            Self::Arm(d) => d
                .read_at(bytes, at, final_input)
                .map(|(v, s)| (NativeView::Arm(v), s)),
        }
    }

    #[inline]
    fn scan_at(&self, bytes: &[u8], at: Checkpoint, final_input: bool) -> Result<(Summary, State)> {
        match self {
            #[cfg(feature = "x86")]
            Self::X86(d) => d.scan_at(bytes, at, final_input),
            #[cfg(feature = "arm")]
            Self::Arm(d) => d.scan_at(bytes, at, final_input),
        }
    }
}

// Forward projections directly to both native records. No recognition or
// operand decisions live in this adapter.
macro_rules! project {
    ($view:expr, $method:ident($($arg:expr),*)) => {
        match $view {
            #[cfg(feature = "x86")]
            NativeView::X86(v) => v.$method($($arg),*),
            #[cfg(feature = "arm")]
            NativeView::Arm(v) => v.$method($($arg),*),
        }
    }
}

impl<'a> NativeView<'a> {
    /// The decoder's profile.
    pub const fn profile(&self) -> &'a Profile {
        project!(self, profile())
    }
    /// The encoded bytes, borrowed from the input.
    pub const fn bytes(&self) -> &'a [u8] {
        project!(self, bytes())
    }
    /// Address of the instruction.
    pub const fn ip(&self) -> u64 {
        project!(self, ip())
    }
    /// Length of the encoding in bytes.
    pub const fn len(&self) -> usize {
        project!(self, len())
    }
    /// Whether the encoding is empty. Decoded views never are.
    pub const fn is_empty(&self) -> bool {
        project!(self, is_empty())
    }
    /// Form ID.
    pub const fn code(&self) -> u32 {
        project!(self, code())
    }
    /// Structural control flow.
    pub const fn flow(&self) -> Flow {
        project!(self, flow())
    }
    /// Whether the form is available on the decoder's profile.
    pub const fn is_available(&self) -> bool {
        project!(self, is_available())
    }
    /// Target-specific modifier bits.
    pub const fn modifiers(&self) -> u64 {
        project!(self, modifiers())
    }
    /// Byte offset from this instruction's start. A64 has no prefix bytes.
    pub const fn opcode_offset(&self) -> usize {
        match self {
            #[cfg(feature = "x86")]
            Self::X86(v) => v.opcode_offset(),
            #[cfg(feature = "arm")]
            Self::Arm(_) => 0,
        }
    }
    /// Mnemonic of the form.
    pub fn mnemonic(&self) -> &'static str {
        project!(self, mnemonic())
    }
    /// Explicit operand slots, padded with [`Operand::None`].
    pub fn operands(&self) -> [Operand<'a>; 5] {
        project!(self, operands())
    }
    /// The [`Summary`] of this view, found at `position` in the input.
    #[inline]
    pub fn summary(&self, position: usize) -> Summary {
        project!(self, summary(position))
    }
    /// Copy the exact span and incoming checkpoint without expanding the
    /// operands. Use the checkpoint passed to [NativeDecoder::visit] or
    /// captured just before reading this view. The byte position is supplied
    /// by the caller. A different IP or inconsistent A64 state is rejected.
    pub fn snapshot(&self, at: Checkpoint) -> Result<Snapshot> {
        if at.ip != self.ip() {
            return Err(Error::Context);
        }
        #[cfg(feature = "arm")]
        if matches!(self, Self::Arm(v) if v.state() != at.state) {
            return Err(Error::Context);
        }
        Ok(Snapshot::capture(*self.profile(), at, self.bytes()))
    }

    /// The complete, editable [`Instruction`], including its ordinary effects.
    pub fn expand(&self) -> Instruction<'a> {
        project!(self, expand())
    }
}

impl<'a> CompactView<'a> for NativeView<'a> {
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
