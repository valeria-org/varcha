//! Owned A64 records.
//!
//! An `Inst` keeps the 32-bit instruction word, its address, form ID,
//! modifiers, flow and availability in 32 bytes. It borrows neither the input
//! nor a decoder. Operands, the mnemonic, effects and the expanded record are
//! rebuilt from the word on request.
//!
//! The decoded form, mnemonic and operands of a word do not depend on the
//! profile: profiles only decide acceptance and availability. The record
//! therefore stores availability and rebuilds everything else under a profile
//! with every extension enabled. `tests/inst.rs` checks this for every preset.
use super::*;
use crate::compact::CompactInstruction;
use a64::base::Kind;

/// Profile used to rebuild operands and names. Every extension is enabled
/// so that no supported word is rejected.
const FULL: Profile = A64.with_extensions(ext::MASK);

/// An owned A64 instruction of 32 bytes. It stores the instruction word,
/// address, form ID, modifiers, flow and availability, and rebuilds operands,
/// the mnemonic and effects from the word on request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inst {
    ip: u64,
    modifiers: u64,
    word: u32,
    code: u32,
    kind: Kind,
    flow: Flow,
    available: bool,
}

impl Inst {
    pub(crate) fn from_view(v: &CompactInstruction<'_>) -> Self {
        Self {
            ip: v.ip(),
            modifiers: v.modifiers(),
            word: v.a64_word(),
            code: v.code(),
            kind: v.kind(),
            flow: v.flow(),
            available: v.is_available(),
        }
    }

    // A view over a local copy of the word. Only the profile and the word
    // are borrowed, and only for the duration of the caller.
    pub(crate) fn with_view<T>(
        &self,
        profile: &Profile,
        f: impl FnOnce(&CompactInstruction<'_>) -> T,
    ) -> T {
        let bytes = self.word.to_le_bytes();
        let view = CompactInstruction::from_parts(
            profile,
            &bytes,
            self.ip,
            self.modifiers,
            self.code,
            self.flow,
            self.kind,
            self.available,
        );
        f(&view)
    }

    /// Address of the instruction.
    #[inline]
    pub const fn ip(&self) -> u64 {
        self.ip
    }
    /// Encoded length, always four bytes.
    #[inline]
    pub const fn len(&self) -> usize {
        4
    }
    /// Always false. A64 instructions are never empty.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        false
    }
    /// The little-endian instruction word.
    #[inline]
    pub const fn word(&self) -> u32 {
        self.word
    }
    /// Form ID.
    #[inline]
    pub const fn code(&self) -> u32 {
        self.code
    }
    /// Decoder modifiers.
    #[inline]
    pub const fn modifiers(&self) -> u64 {
        self.modifiers
    }
    /// Structural control flow.
    #[inline]
    pub const fn flow(&self) -> Flow {
        self.flow
    }
    /// Whether the decoding profile supports this form.
    #[inline]
    pub const fn is_available(&self) -> bool {
        self.available
    }
    /// Address following the instruction.
    #[inline]
    pub const fn next_ip(&self) -> u64 {
        self.ip.wrapping_add(4)
    }

    /// Mnemonic in lower case.
    pub fn mnemonic(&self) -> &'static str {
        self.with_view(&FULL, |v| v.mnemonic())
    }

    /// Explicit operands followed by `Operand::None`.
    pub fn operands(&self) -> [Operand<'static>; 5] {
        self.with_view(&FULL, |v| v.operands().map(detach))
    }

    /// Explicit operand `n`, or `Operand::None` past the last one.
    pub fn operand(&self, n: usize) -> Operand<'static> {
        if n < 5 {
            self.operands()[n]
        } else {
            Operand::None
        }
    }

    /// Number of explicit operands.
    pub fn operand_count(&self) -> usize {
        self.operands()
            .iter()
            .position(|o| matches!(o, Operand::None))
            .unwrap_or(5)
    }

    /// The general record under `profile`, including the ordinary effects.
    /// `source` supplies the original word when available and is truncated
    /// to four bytes. Pass an empty slice for an edited record.
    pub fn to_instruction<'a>(&self, profile: Profile, source: &'a [u8]) -> Instruction<'a> {
        let expanded = self.with_view(&profile, |v| {
            let i = v.expand();
            (
                i.mnemonic,
                i.operands.map(detach),
                i.effects,
                i.opcode_offset,
            )
        });
        let bytes = &source[..source.len().min(4)];
        let mut i = Instruction::new(profile, self.ip, bytes, self.code, expanded.0);
        i.advance = 4;
        i.opcode_offset = expanded.3;
        i.operands = expanded.1;
        i.modifiers = self.modifiers;
        i.flow = self.flow;
        i.effects = expanded.2;
        i.available = self.available;
        i
    }

    /// Replace explicit operand `n` and re-encode the word under `profile`.
    /// The form must stay the same, otherwise this returns `Operand` and
    /// leaves the record unchanged.
    #[cfg(feature = "encode")]
    pub fn set_operand(&mut self, profile: Profile, n: usize, value: Operand<'_>) -> Result<()> {
        let mut i = self.to_instruction(profile, &[]);
        let slot = i.operands.get_mut(n).ok_or(Error::Operand)?;
        *slot = detach(value);
        let mut out = [0; 4];
        encode(&i, self.ip, &mut out)?;
        let d = CompactDecoder::new(profile)?;
        let (v, _) = d.read(&out, self.ip, State::default(), true)?;
        let next = Self::from_view(&v);
        if next.code != self.code {
            return Err(Error::Operand);
        }
        *self = next;
        Ok(())
    }

    /// The record as four words, for storage or exchange across a language
    /// boundary. [`Inst::from_bits`] restores it.
    pub const fn to_bits(&self) -> [u64; 4] {
        [
            self.ip,
            self.modifiers,
            self.word as u64 | (self.code as u64) << 32,
            self.kind as u64 | (self.flow as u64) << 8 | (self.available as u64) << 16,
        ]
    }

    /// Restore a record from [`Inst::to_bits`]. Returns `None` for words that
    /// no record produces. The word and form ID are not re-validated; pass
    /// only values obtained from `to_bits`.
    pub fn from_bits(bits: [u64; 4]) -> Option<Self> {
        let meta = bits[3];
        if meta >> 17 != 0 {
            return None;
        }
        Some(Self {
            ip: bits[0],
            modifiers: bits[1],
            word: bits[2] as u32,
            code: (bits[2] >> 32) as u32,
            kind: *KINDS.get((meta & 0xff) as usize)?,
            flow: *FLOWS.get(((meta >> 8) & 0xff) as usize)?,
            available: meta & (1 << 16) != 0,
        })
    }

    /// Set the address. PC-relative operands keep their absolute targets,
    /// so their encoded offsets change when re-encoded.
    #[inline]
    pub fn set_ip(&mut self, ip: u64) {
        self.ip = ip;
    }
}

// Discriminant order of the layout kinds and flows, for from_bits.
const KINDS: [Kind; 24] = {
    use Kind::*;
    [
        Branch,
        Cond,
        Compare,
        Test,
        Indirect,
        Address,
        Add,
        Shift,
        Mask,
        Bitfield,
        Extract,
        Move,
        Triple,
        Select,
        FlagCompare,
        Multiply,
        Transfer,
        FpTransfer,
        Integer,
        FpScalar,
        Simd,
        Extended,
        Scalable,
        Matrix,
    ]
};
const FLOWS: [Flow; 8] = [
    Flow::Next,
    Flow::Branch,
    Flow::Conditional,
    Flow::Call,
    Flow::Return,
    Flow::Indirect,
    Flow::Trap,
    Flow::Stop,
];

// A64 operands never borrow input bytes.
fn detach(o: Operand<'_>) -> Operand<'static> {
    match o {
        Operand::None | Operand::Bytes(_) => Operand::None,
        Operand::Reg(r) => Operand::Reg(r),
        Operand::Imm(v) => Operand::Imm(v),
        Operand::Signed(v) => Operand::Signed(v),
        Operand::Target(t) => Operand::Target(t),
        Operand::Mem(m) => Operand::Mem(m),
        Operand::Index(v) => Operand::Index(v),
        Operand::Depth(v) => Operand::Depth(v),
    }
}

impl CompactInstruction<'_> {
    /// The owned record for this view.
    #[inline]
    pub fn inst(&self) -> Inst {
        Inst::from_view(self)
    }
}

impl CompactDecoder {
    /// Decode one A64 instruction into an owned record. Errors match `read`.
    #[inline]
    pub fn decode_inst(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<Inst> {
        let (v, _) = self.read(bytes, ip, State::default(), final_input)?;
        Ok(Inst::from_view(&v))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_tables_follow_discriminants() {
        for (n, k) in KINDS.iter().enumerate() {
            assert_eq!(*k as usize, n);
        }
        for (n, f) in FLOWS.iter().enumerate() {
            assert_eq!(*f as usize, n);
        }
    }

    #[test]
    fn size_and_full_profile() {
        assert_eq!(core::mem::size_of::<Inst>(), 32);
        assert!(check_profile(FULL).is_ok());
    }
}
