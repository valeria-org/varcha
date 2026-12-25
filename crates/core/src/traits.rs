//! Target-neutral traits implemented by every backend's compact decoder,
//! borrowed view, and owned packed record.
#[cfg(feature = "format")]
use crate::Syntax;
use crate::{Effects, Flow, Instruction, Operand, Profile, Result, State, Summary, Target};

/// Owned, compact instruction record shared across all backends.
///
/// Implementations are plain `Copy` values with no borrowed input bytes or
/// heap allocations. Methods mirror the facade's `NativeRecord` accessors
/// without requiring dynamic target dispatch.
pub trait PackedRecord: Copy + Eq + core::fmt::Debug {
    /// Target architecture represented by this record type.
    const TARGET: Target;

    /// Pack an expanded [`Instruction`] into this compact representation.
    fn from_instruction(inst: &Instruction<'_>) -> Result<Self>;

    /// Address of the instruction.
    fn ip(&self) -> u64;

    /// Encoded length in bytes, or zero for a constructed or detached record.
    fn len(&self) -> usize;

    /// Whether [`len`](Self::len) is zero.
    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Logical address advance in bytes (may exceed [`len`](Self::len) on
    /// truncated EVM `PUSH` immediates).
    #[inline]
    fn advance(&self) -> u64 {
        self.len() as u64
    }

    /// Byte offset of the primary opcode from the start of the instruction.
    #[inline]
    fn opcode_offset(&self) -> usize {
        0
    }

    /// Address immediately following the instruction under its mode rules.
    fn next_ip(&self) -> u64;

    /// Stable backend-assigned form ID.
    fn code(&self) -> u32;

    /// Target-specific modifier bits.
    fn modifiers(&self) -> u64;

    /// Structural control-flow class.
    fn flow(&self) -> Flow;

    /// Whether this form is available on the decoding profile.
    fn is_available(&self) -> bool;

    /// Form mnemonic.
    fn mnemonic(&self) -> &'static str;

    /// Number of explicit operands populated by this record.
    fn operand_count(&self) -> usize;

    /// Explicit operand at `index`, or [`Operand::None`] when out of range.
    fn operand(&self, index: usize) -> Operand<'_>;

    /// Explicit operand slots padded with [`Operand::None`].
    fn operands(&self) -> [Operand<'_>; 5];

    /// Expand into a general [`Instruction`] under `profile` and optional `source` bytes.
    fn to_instruction<'a>(&self, profile: Profile, source: &'a [u8]) -> Instruction<'a>;

    /// Compute ordinary instruction effects under `profile`.
    fn effects(&self, profile: Profile) -> Result<Effects>;

    /// Format this record directly into `out` without allocating.
    #[cfg(feature = "format")]
    fn format_record(
        &self,
        profile: Profile,
        source: &[u8],
        syntax: Syntax,
        out: &mut dyn core::fmt::Write,
    ) -> core::fmt::Result;
}

/// Optional encoding capability for a [`PackedRecord`].
///
/// Always defined in `varcha-core` so downstream code can write generic bounds
/// without adding extra features to `varcha-core`; backends implement it under
/// their `encode` feature.
pub trait EncodeRecord: PackedRecord {
    /// Encode this record at `ip` under `profile`.
    ///
    /// Implementations validate that `profile` matches the record and that
    /// [`is_available`](PackedRecord::is_available) is true, returning
    /// [`crate::Error::Profile`] otherwise.
    fn encode_record(&self, profile: Profile, ip: u64, out: &mut [u8]) -> Result<usize>;
}

/// Borrowed compact instruction view returned by [`CompactBackend::read_view`].
pub trait CompactRecordView<'a>: Sized {
    /// Owned packed record produced by [`try_record`](Self::try_record).
    type Record: PackedRecord;

    /// Profile that decoded this view.
    fn profile(&self) -> Profile;

    /// Address of the instruction.
    fn ip(&self) -> u64;

    /// Encoded source slice belonging to this instruction.
    fn bytes(&self) -> &'a [u8];

    /// Encoded byte length.
    #[inline]
    fn len(&self) -> usize {
        self.bytes().len()
    }

    /// Whether [`bytes`](Self::bytes) is empty.
    #[inline]
    fn is_empty(&self) -> bool {
        self.bytes().is_empty()
    }

    /// Logical address advance in bytes.
    fn advance(&self) -> u64;

    /// Stable backend-assigned form ID.
    fn code(&self) -> u32;

    /// Target-specific modifier bits.
    fn modifiers(&self) -> u64;

    /// Structural control-flow class.
    fn flow(&self) -> Flow;

    /// Whether this form is available on the decoding profile.
    fn is_available(&self) -> bool;

    /// Form mnemonic.
    fn mnemonic(&self) -> &'static str;

    /// Byte offset of the primary opcode from the start of the instruction.
    #[inline]
    fn opcode_offset(&self) -> usize {
        0
    }

    /// Explicit operand slots padded with [`Operand::None`].
    fn operands(&self) -> [Operand<'a>; 5];

    /// Number of explicit operands populated by this view.
    #[inline]
    fn operand_count(&self) -> usize {
        self.operands()
            .iter()
            .position(|o| matches!(o, Operand::None))
            .unwrap_or(5)
    }

    /// Explicit operand at `index`, or [`Operand::None`] when out of range.
    #[inline]
    fn operand(&self, index: usize) -> Operand<'a> {
        self.operands().get(index).copied().unwrap_or(Operand::None)
    }

    /// Expand this view into a general [`Instruction`] borrowing the input bytes.
    fn expand(&self) -> Instruction<'a>;

    /// Convert this borrowed view into its owned [`PackedRecord`].
    fn try_record(&self) -> Result<Self::Record>;

    /// Format this borrowed compact view directly into `out` without allocating.
    #[cfg(feature = "format")]
    fn format_view(&self, syntax: Syntax, out: &mut dyn core::fmt::Write) -> core::fmt::Result;
}

/// Target-neutral compact decoder implemented by every backend's `CompactDecoder`.
pub trait CompactBackend: Copy + Eq + core::fmt::Debug {
    /// Target architecture decoded by this backend.
    const TARGET: Target;

    /// Borrowed view type returned by [`read_view`](Self::read_view).
    type View<'a>: CompactRecordView<'a, Record = Self::Record>
    where
        Self: 'a;

    /// Owned record type returned by [`decode_record`](Self::decode_record).
    type Record: PackedRecord;

    /// Validate `profile` once and build a compact decoder.
    fn new(profile: Profile) -> Result<Self>;

    /// Validated profile stored by this decoder.
    fn profile(&self) -> Profile;

    /// Decode one borrowed compact view at `ip` and `state`.
    fn read_view<'a>(
        &'a self,
        bytes: &'a [u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(Self::View<'a>, State)>;

    /// Scan one [`Summary`] without constructing operands or a full record.
    fn scan_summary(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        position: usize,
        final_input: bool,
    ) -> Result<(Summary, State)>;

    /// Decode one owned packed record along with its byte length, advance, and next state.
    fn decode_record(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(Self::Record, usize, u64, State)>;
}

/// Generic [`core::fmt::Display`] adapter for any [`PackedRecord`].
#[cfg(feature = "format")]
#[derive(Clone, Copy, Debug)]
pub struct InstText<'a, R: PackedRecord>(pub &'a R, pub Profile, pub &'a [u8], pub Syntax);

#[cfg(feature = "format")]
impl<'a, R: PackedRecord> InstText<'a, R> {
    /// Format `record` under `profile` with empty source bytes and [`Syntax::Default`].
    #[inline]
    pub const fn new(record: &'a R, profile: Profile) -> Self {
        Self(record, profile, &[], Syntax::Default)
    }
}

#[cfg(feature = "format")]
impl<R: PackedRecord> core::fmt::Display for InstText<'_, R> {
    #[inline]
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.format_record(self.1, self.2, self.3, out)
    }
}

/// Generic [`core::fmt::Display`] adapter for any [`CompactRecordView`].
#[cfg(feature = "format")]
#[derive(Clone, Copy, Debug)]
pub struct ViewText<'a, V>(pub &'a V, pub Syntax);

#[cfg(feature = "format")]
impl<'a, V> ViewText<'a, V> {
    /// Format `view` with [`Syntax::Default`].
    #[inline]
    pub const fn new(view: &'a V) -> Self {
        Self(view, Syntax::Default)
    }
}

#[cfg(feature = "format")]
impl<'a, V: CompactRecordView<'a>> core::fmt::Display for ViewText<'_, V> {
    #[inline]
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.format_view(self.1, out)
    }
}
