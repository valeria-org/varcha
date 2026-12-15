//! Owned, packed records. Unlike compact views, a record keeps neither the
//! input nor the reader alive, so callers can store and edit it freely.
use super::*;

/// A reader producing owned architecture-specific records. The record
/// carries its operands. Derived information such as effects and text is
/// computed on request from the record.
pub trait RecordReader {
    /// The owned record type.
    type Record: Copy;

    /// The profile every read uses.
    fn profile(&self) -> Profile;

    /// Decode one record at `at`. Returns the record, its encoded length in
    /// bytes, the address advance and the outgoing state.
    fn record_at(
        &self,
        bytes: &[u8],
        at: Checkpoint,
        final_input: bool,
    ) -> Result<(Self::Record, usize, u64, State)>;
}

/// Visit at most `limit` records with the cursor and retry rules of
/// [`visit_compact`]. The first byte of `bytes` corresponds to
/// `cursor.position`. A callback error, overflow or incomplete instruction
/// leaves the cursor on the first unaccepted instruction.
// Always inline, so that the loop keeps the caller's constant arguments:
// with the vector heads in the x86 reader's frame it outgrew the
// inliner's threshold and ran 7 to 30% slower as a call.
#[inline(always)]
pub fn visit_records<D: RecordReader>(
    decoder: &D,
    mut bytes: &[u8],
    cursor: &mut Checkpoint,
    final_input: bool,
    limit: usize,
    mut accept: impl FnMut(Checkpoint, D::Record) -> Result<()>,
) -> Result<usize> {
    if limit != 0 && bytes.is_empty() && !final_input {
        return Err(Error::NeedMore(1));
    }
    // The address mask once, rather than the target and mode per record.
    let mask = crate::ip_mask(decoder.profile());
    let mut count = 0;
    while count < limit && !bytes.is_empty() {
        let (record, len, advance, state) = decoder.record_at(bytes, *cursor, final_input)?;
        let (after, rest) = cursor.after_masked(mask, bytes, len, advance, state)?;
        accept(*cursor, record)?;
        *cursor = after;
        bytes = rest;
        count += 1;
    }
    Ok(count)
}

#[cfg(feature = "x86")]
impl RecordReader for x86::CompactDecoder {
    type Record = x86::Inst;

    #[inline]
    fn profile(&self) -> Profile {
        self.profile()
    }

    // Inline into the stream loop like `decode_inst_next`. As an ordinary
    // call the record and its length return through memory.
    #[inline(always)]
    fn record_at(
        &self,
        bytes: &[u8],
        at: Checkpoint,
        final_input: bool,
    ) -> Result<(x86::Inst, usize, u64, State)> {
        // The cursor form returns the length the reader measured, so the
        // caller's next read does not wait on the packed length field.
        let (mut len, mut ip) = (0, at.ip);
        let i = self.decode_inst_next(bytes, &mut len, &mut ip, final_input)?;
        Ok((i, len, len as u64, at.state))
    }
}

#[cfg(feature = "arm")]
impl RecordReader for arm::CompactDecoder {
    type Record = arm::Inst;

    #[inline]
    fn profile(&self) -> Profile {
        self.profile()
    }

    #[inline]
    fn record_at(
        &self,
        bytes: &[u8],
        at: Checkpoint,
        final_input: bool,
    ) -> Result<(arm::Inst, usize, u64, State)> {
        let (view, state) = self.read(bytes, at.ip, at.state, final_input)?;
        Ok((view.inst(), 4, 4, state))
    }
}

/// An owned record from a [`NativeDecoder`]. Match the variant for
/// target-specific fields. Both variants are plain values.
#[cfg(any(feature = "x86", feature = "arm"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NativeRecord {
    /// A packed x86 record.
    #[cfg(feature = "x86")]
    X86(x86::Inst),
    /// An owned A64 record.
    #[cfg(feature = "arm")]
    Arm(arm::Inst),
}

#[cfg(any(feature = "x86", feature = "arm"))]
impl NativeRecord {
    /// Address of the instruction.
    pub fn ip(&self) -> u64 {
        match self {
            #[cfg(feature = "x86")]
            Self::X86(i) => i.ip(),
            #[cfg(feature = "arm")]
            Self::Arm(i) => i.ip(),
        }
    }
    /// Length of the encoding in bytes: always four on A64, and zero for a
    /// constructed x86 record.
    pub fn len(&self) -> usize {
        match self {
            #[cfg(feature = "x86")]
            Self::X86(i) => i.len(),
            #[cfg(feature = "arm")]
            Self::Arm(i) => i.len(),
        }
    }
    /// Whether [`len`](Self::len) is zero.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Form ID.
    pub fn code(&self) -> u32 {
        match self {
            #[cfg(feature = "x86")]
            Self::X86(i) => i.code(),
            #[cfg(feature = "arm")]
            Self::Arm(i) => i.code(),
        }
    }
    /// Target-specific modifier bits.
    pub fn modifiers(&self) -> u64 {
        match self {
            #[cfg(feature = "x86")]
            Self::X86(i) => i.modifiers(),
            #[cfg(feature = "arm")]
            Self::Arm(i) => i.modifiers(),
        }
    }
    /// Structural control flow.
    pub fn flow(&self) -> Flow {
        match self {
            #[cfg(feature = "x86")]
            Self::X86(i) => i.flow(),
            #[cfg(feature = "arm")]
            Self::Arm(i) => i.flow(),
        }
    }
    /// Whether the form is available on the decoding profile.
    pub fn is_available(&self) -> bool {
        match self {
            #[cfg(feature = "x86")]
            Self::X86(i) => i.is_available(),
            #[cfg(feature = "arm")]
            Self::Arm(i) => i.is_available(),
        }
    }
    /// Mnemonic of the form.
    pub fn mnemonic(&self) -> &'static str {
        match self {
            #[cfg(feature = "x86")]
            Self::X86(i) => i.mnemonic(),
            #[cfg(feature = "arm")]
            Self::Arm(i) => i.mnemonic(),
        }
    }
    /// Explicit operand slots, padded with [`Operand::None`].
    pub fn operands(&self) -> [Operand<'static>; 5] {
        match self {
            #[cfg(feature = "x86")]
            Self::X86(i) => i.operands(),
            #[cfg(feature = "arm")]
            Self::Arm(i) => i.operands(),
        }
    }
    /// The general record under `profile`. `source` supplies the original
    /// bytes, or an empty slice for an edited record. x86 records leave the
    /// effects empty; use `x86_effects` for them.
    pub fn to_instruction<'a>(&self, profile: Profile, source: &'a [u8]) -> Instruction<'a> {
        match self {
            #[cfg(feature = "x86")]
            Self::X86(i) => i.to_instruction(profile, source),
            #[cfg(feature = "arm")]
            Self::Arm(i) => i.to_instruction(profile, source),
        }
    }
}

#[cfg(any(feature = "x86", feature = "arm"))]
impl RecordReader for NativeDecoder {
    type Record = NativeRecord;

    #[inline]
    fn profile(&self) -> Profile {
        self.profile()
    }

    #[inline]
    fn record_at(
        &self,
        bytes: &[u8],
        at: Checkpoint,
        final_input: bool,
    ) -> Result<(NativeRecord, usize, u64, State)> {
        match self {
            #[cfg(feature = "x86")]
            Self::X86(d) => d
                .record_at(bytes, at, final_input)
                .map(|(r, n, a, s)| (NativeRecord::X86(r), n, a, s)),
            #[cfg(feature = "arm")]
            Self::Arm(d) => d
                .record_at(bytes, at, final_input)
                .map(|(r, n, a, s)| (NativeRecord::Arm(r), n, a, s)),
        }
    }
}

/// Effects of a packed x86 record, computed on request. `cl` supplies a
/// known shift or rotate count. The profile must match the record's mode.
#[cfg(feature = "x86")]
pub fn x86_effects(profile: Profile, record: &x86::Inst, cl: Option<u8>) -> Result<Effects> {
    if profile.target != Target::X86 || profile.mode != record.mode() {
        return Err(Error::Profile);
    }
    // Equal to `analyze` on the expansion, without expanding common forms.
    Ok(x86::analyze_inst(record, profile, cl))
}
