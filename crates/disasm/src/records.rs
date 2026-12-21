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
        let len = view.len();
        Ok((view.inst(), len, len as u64, state))
    }
}

#[cfg(feature = "cil")]
impl RecordReader for cil::CompactDecoder {
    type Record = cil::Inst;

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
    ) -> Result<(cil::Inst, usize, u64, State)> {
        let inst = self.decode_inst(bytes, at.ip, final_input)?;
        let len = inst.len();
        Ok((inst, len, len as u64, at.state))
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
    /// Pack an expanded instruction into its target-specific owned record.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unsupported`] when the target is not enabled or the
    /// record cannot be packed, plus the validation errors of the backend's
    /// `Inst::from_instruction`.
    pub fn from_instruction(i: &Instruction<'_>) -> Result<Self> {
        #[allow(unreachable_patterns)]
        match i.profile.target {
            #[cfg(feature = "x86")]
            Target::X86 => x86::Inst::from_instruction(i).map(Self::X86),
            #[cfg(feature = "arm")]
            Target::Arm => arm::Inst::from_instruction(i).map(Self::Arm),
            _ => Err(Error::Unsupported),
        }
    }
    /// Address immediately following the instruction.
    pub fn next_ip(&self) -> u64 {
        self.ip().wrapping_add(self.len() as u64)
    }
    /// Explicit operand `n`, or [`Operand::None`] past the last one.
    pub fn operand(&self, n: usize) -> Operand<'static> {
        match self {
            #[cfg(feature = "x86")]
            Self::X86(i) => i.operand(n),
            #[cfg(feature = "arm")]
            Self::Arm(i) => i.operand(n),
        }
    }
    /// Number of explicit operands.
    pub fn operand_count(&self) -> usize {
        self.operands()
            .iter()
            .position(|o| matches!(o, Operand::None))
            .unwrap_or(5)
    }
    /// Ordinary effects of the record under `profile`. For x86 this leaves
    /// shift/rotate count `CL` unknown; call [`x86_effects`] to supply it.
    pub fn effects(&self, profile: Profile) -> Result<Effects> {
        match self {
            #[cfg(feature = "x86")]
            Self::X86(i) => x86_effects(profile, i, None),
            #[cfg(feature = "arm")]
            Self::Arm(i) => arm_effects(profile, i),
        }
    }
    /// Format the record directly without expanding it to [`Instruction`].
    /// `source` supplies the original x86 bytes (or an empty slice for an
    /// edited or A64 record).
    #[cfg(feature = "format")]
    pub fn format(
        &self,
        profile: Profile,
        source: &[u8],
        syntax: Syntax,
        out: &mut dyn core::fmt::Write,
    ) -> core::fmt::Result {
        check_extensions(profile).map_err(|_| core::fmt::Error)?;
        match self {
            #[cfg(feature = "x86")]
            Self::X86(i) => {
                if profile.target != Target::X86 || profile.mode != i.mode() {
                    return Err(core::fmt::Error);
                }
                x86::format_inst(i, source, syntax, out)
            }
            #[cfg(feature = "arm")]
            Self::Arm(i) => {
                let _ = (source, syntax);
                arm::format_inst(i, profile, out)
            }
        }
    }
    /// Format the record directly into a caller-supplied UTF-8 buffer without
    /// expanding it or allocating.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Profile`] for invalid profiles or target/mode
    /// mismatches, [`Error::Capacity`] with the required byte length when
    /// `out` is too short, and [`Error::Unsupported`] if formatting fails.
    #[cfg(feature = "format")]
    pub fn format_into<'a>(
        &self,
        profile: Profile,
        source: &[u8],
        syntax: Syntax,
        out: &'a mut [u8],
    ) -> Result<&'a str> {
        check_extensions(profile)?;
        match self {
            #[cfg(feature = "x86")]
            Self::X86(i) => {
                if profile.target != Target::X86 || profile.mode != i.mode() {
                    return Err(Error::Profile);
                }
            }
            #[cfg(feature = "arm")]
            Self::Arm(_) => {
                if profile.target != Target::Arm || !matches!(profile.mode, 16 | 32 | 64) {
                    return Err(Error::Profile);
                }
                arm::check_profile(profile)?;
            }
        }
        let mut sink = Buffer::new(out);
        self.format(profile, source, syntax, &mut sink)
            .map_err(|_| Error::Unsupported)?;
        sink.finish()
    }
    /// Encode the record directly at `ip` under `profile`, returning the byte
    /// length written.
    #[cfg(feature = "encode")]
    pub fn encode(&self, profile: Profile, ip: u64, out: &mut [u8]) -> Result<usize> {
        match self {
            #[cfg(feature = "x86")]
            Self::X86(i) => x86::encode_inst(i, profile, ip, out),
            #[cfg(feature = "arm")]
            Self::Arm(i) => arm::encode_inst(i, profile, ip, out),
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

/// Ordinary effects of an owned A64 record under `profile`.
#[cfg(feature = "arm")]
pub fn arm_effects(profile: Profile, record: &arm::Inst) -> Result<Effects> {
    arm::check_profile(profile)?;
    if profile.mode != 64 {
        return Err(Error::Profile);
    }
    Ok(record.to_instruction(profile, &[]).effects)
}

/// Ordinary effects of an owned CIL record under its stored profile.
#[cfg(feature = "cil")]
pub fn cil_effects(record: &cil::Inst) -> Effects {
    record.to_instruction(record.profile(), &[]).effects
}

#[cfg(test)]
mod tests {
    #[cfg(any(feature = "x86", feature = "arm"))]
    use super::*;

    #[cfg(all(feature = "x86", feature = "arm"))]
    #[test]
    fn native_record_helpers_and_display_adapters() {
        let x86_bytes = [0x48u8, 0x89, 0xd8]; // mov rax, rbx
        let (x_full, _) =
            x86::decode(x86::DEFAULT, &x86_bytes, 0x1000, State::default(), true).unwrap();
        let x_rec = NativeRecord::from_instruction(&x_full).unwrap();
        assert_eq!(x_rec.next_ip(), 0x1003);
        assert_eq!(x_rec.operand_count(), 2);
        assert_eq!(x_rec.operand(0), x_full.operands[0]);
        assert_eq!(x_rec.operand(9), Operand::None);
        assert_eq!(x_rec.effects(x86::DEFAULT), Ok(x_full.effects));
        assert_eq!(x_rec.effects(arm::A64), Err(Error::Profile));
        #[cfg(feature = "format")]
        {
            let mut buf = [0u8; 64];
            let s = x_rec
                .format_into(x86::DEFAULT, &x86_bytes, Syntax::Intel, &mut buf)
                .unwrap();
            assert_eq!(s, "mov rax, rbx");
            assert!(matches!(
                x_rec.format_into(x86::DEFAULT, &x86_bytes, Syntax::Intel, &mut buf[..4]),
                Err(Error::Capacity(12))
            ));
            let NativeRecord::X86(ref xi) = x_rec else {
                unreachable!()
            };
            let mut out = [0u8; 64];
            let mut sink = Buffer::new(&mut out);
            core::fmt::Write::write_fmt(
                &mut sink,
                format_args!("{}", X86InstText(xi, &x86_bytes, Syntax::Intel)),
            )
            .unwrap();
            assert_eq!(sink.finish().unwrap(), "mov rax, rbx");
            let mut sink2 = Buffer::new(&mut out);
            core::fmt::Write::write_fmt(
                &mut sink2,
                format_args!(
                    "{}",
                    NativeRecordText(&x_rec, x86::DEFAULT, &x86_bytes, Syntax::Intel)
                ),
            )
            .unwrap();
            assert_eq!(sink2.finish().unwrap(), "mov rax, rbx");
        }
        #[cfg(feature = "encode")]
        {
            let mut enc = [0u8; 15];
            assert_eq!(x_rec.encode(x86::DEFAULT, 0x2000, &mut enc), Ok(3));
            assert_eq!(&enc[..3], &x86_bytes);
        }

        let arm_bytes = 0x9100_0420u32.to_le_bytes(); // add x0, x1, #1
        let (a_full, _) =
            arm::decode(arm::A64, &arm_bytes, 0x4000, State::default(), true).unwrap();
        let a_rec = NativeRecord::from_instruction(&a_full).unwrap();
        assert_eq!(a_rec.next_ip(), 0x4004);
        assert_eq!(a_rec.operand_count(), 4);
        assert_eq!(a_rec.operand(2), Operand::Imm(1));
        assert_eq!(a_rec.operand(5), Operand::None);
        assert_eq!(a_rec.effects(arm::A64), Ok(a_full.effects));
        assert_eq!(
            arm_effects(
                x86::DEFAULT,
                match a_rec {
                    NativeRecord::Arm(ref ai) => ai,
                    _ => unreachable!(),
                }
            ),
            Err(Error::Profile)
        );
        #[cfg(feature = "format")]
        {
            let mut buf = [0u8; 64];
            let s = a_rec
                .format_into(arm::A64, &[], Syntax::Default, &mut buf)
                .unwrap();
            assert_eq!(s, "add x0, x1, #1");
            let NativeRecord::Arm(ref ai) = a_rec else {
                unreachable!()
            };
            let mut out = [0u8; 64];
            let mut sink = Buffer::new(&mut out);
            core::fmt::Write::write_fmt(&mut sink, format_args!("{}", ArmInstText(ai, arm::A64)))
                .unwrap();
            assert_eq!(sink.finish().unwrap(), "add x0, x1, #1");
            let mut sink2 = Buffer::new(&mut out);
            core::fmt::Write::write_fmt(
                &mut sink2,
                format_args!(
                    "{}",
                    NativeRecordText(&a_rec, arm::A64, &[], Syntax::Default)
                ),
            )
            .unwrap();
            assert_eq!(sink2.finish().unwrap(), "add x0, x1, #1");
        }
        #[cfg(feature = "encode")]
        {
            let mut enc = [0u8; 4];
            assert_eq!(a_rec.encode(arm::A64, 0x5000, &mut enc), Ok(4));
            assert_eq!(enc, arm_bytes);
        }
    }
}
