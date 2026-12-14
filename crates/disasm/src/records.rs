//! Owned, packed records. Unlike compact views, a record keeps neither the
//! input nor the reader alive, so callers can store and edit it freely.
use super::*;

/// A reader producing owned architecture-specific records. The record
/// carries its operands. Derived information such as effects and text is
/// computed on request from the record.
pub trait RecordReader {
    type Record: Copy;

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
#[inline]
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
    let profile = decoder.profile();
    let mut count = 0;
    while count < limit && !bytes.is_empty() {
        let (record, len, advance, state) = decoder.record_at(bytes, *cursor, final_input)?;
        let after = cursor.after(profile, bytes, len, advance, state)?;
        accept(*cursor, record)?;
        *cursor = after;
        bytes = &bytes[len..];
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

    #[inline]
    fn record_at(
        &self,
        bytes: &[u8],
        at: Checkpoint,
        final_input: bool,
    ) -> Result<(x86::Inst, usize, u64, State)> {
        let i = self.decode_inst(bytes, at.ip, final_input)?;
        let len = i.len();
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

/// Effects of a packed x86 record, computed on request. `cl` supplies a
/// known shift or rotate count. The profile must match the record's mode.
#[cfg(feature = "x86")]
pub fn x86_effects(profile: Profile, record: &x86::Inst, cl: Option<u8>) -> Result<Effects> {
    if profile.target != Target::X86 || profile.mode != record.mode() {
        return Err(Error::Profile);
    }
    Ok(x86::analyze(&record.to_instruction(profile, &[]), cl))
}
