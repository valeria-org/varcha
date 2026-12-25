//! Owned Arm records.
//!
//! An `Inst` keeps the instruction word (or zero-extended 16-bit Thumb
//! halfword), its address, form ID, modifiers, flow, availability, profile
//! tag and incoming Thumb IT/VPT state in 32 bytes. It borrows neither the
//! input nor a decoder. Operands, the mnemonic, effects and the expanded
//! record are rebuilt from the word on request.
//!
//! For A64 (`tag == 0`), the decoded form, mnemonic and operands of a word do
//! not depend on the profile: profiles only decide acceptance and
//! availability. For A32, T32 and 16-bit Thumb (`tag != 0`), `tag` records
//! ISA/width, byte order and profile family (including M-profile MVE, CDE and
//! Mainline bits) so `mnemonic()` and `operands()` reproduce accurately.
use super::*;
use crate::compact::CompactInstruction;
use a64::base::Kind;

/// Profile used to rebuild A64 operands and names. Every extension is enabled
/// so that no supported word is rejected.
const FULL: Profile = A64.with_extensions(ext::MASK);

/// An owned Arm instruction of 32 bytes. It stores the instruction word (or
/// zero-extended 16-bit Thumb halfword), address, form ID, modifiers, flow,
/// availability, compact profile tag and incoming IT/VPT state, and rebuilds
/// operands, the mnemonic and effects from the word on request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inst {
    ip: u64,
    modifiers: u64,
    word: u32,
    code: u32,
    kind: Kind,
    flow: Flow,
    available: bool,
    // 0 for A64 (keeping to_bits()/from_bits() identical with bits[3] >> 17 == 0).
    // Nonzero: bits 0..=1 ISA/len (1=A32, 2=T16 len 2, 3=T32 len 4),
    // bit 2 = BIG_ENDIAN, bits 3..=4 family (0=A, 1=R, 2=M-Mainline, 3=M-Baseline),
    // and for family 2 only: bit 5 = MVE, bit 6 = CDE, bit 7 = MAIN.
    tag: u8,
    it: u8,
    vpt: u8,
}

fn tag_of(profile: Profile, len: usize) -> u8 {
    if profile.mode == 64 {
        return 0;
    }
    let isa = if profile.mode == 32 {
        1
    } else if len == 2 {
        2
    } else {
        3
    };
    let be = if profile.options & BIG_ENDIAN != 0 {
        4
    } else {
        0
    };
    let fam = if profile.extensions_1 & R_PROFILE != 0 {
        1 << 3
    } else if thumb16::baseline(profile) {
        3 << 3
    } else if profile.options & M_PROFILE != 0 {
        2 << 3
    } else {
        0
    };
    let extra = if fam == 2 << 3 {
        (if profile.options & MVE != 0 { 0x20 } else { 0 })
            | (if profile.extensions_1 & cde::MASK != 0 {
                0x40
            } else {
                0
            })
            | (if profile.extensions_1 & mve::MAIN != 0 {
                0x80
            } else {
                0
            })
    } else {
        0
    };
    isa | be | fam | extra
}

fn valid_tag(tag: u8) -> bool {
    if tag == 0 {
        return true;
    }
    let isa = tag & 3;
    let fam = (tag >> 3) & 3;
    if isa == 0 || (isa == 1 && fam >= 2) {
        return false;
    }
    fam == 2 || (tag & 0xe0) == 0
}

fn replay_profile(tag: u8) -> Profile {
    if tag == 0 {
        return FULL;
    }
    let mode = if tag & 3 == 1 { 32 } else { 16 };
    let be = if tag & 4 != 0 { BIG_ENDIAN } else { 0 };
    match (tag >> 3) & 3 {
        0 => Profile::new(Target::Arm, mode).with_options(
            be | CRYPTO | CRC32 | FP16 | BF16 | JSCVT | RDM | DOTPROD | I8MM | FCMA | FHM,
        ),
        1 => Profile::new(Target::Arm, mode)
            .with_options(be | CRYPTO | CRC32)
            .with_extensions_1(R_PROFILE),
        2 => {
            let mve = if tag & 0x20 != 0 { MVE } else { 0 };
            let cde = if tag & 0x40 != 0 { cde::MASK } else { 0 };
            let main = if tag & 0x80 != 0 { mve::MAIN } else { 0 };
            let pac = if mve != 0 || main != 0 {
                status::PACBTI
            } else {
                0
            };
            let mve_fp = if mve != 0 { mve::FLOAT } else { 0 };
            THUMB
                .with_options(be | M_PROFILE | mve | DSP | M_FP | M_FP64 | FP16)
                .with_extensions_1(main | mve_fp | status::SECURITY | pac | cde)
        }
        _ => THUMB
            .with_options(be | M_PROFILE)
            .with_extensions_1(thumb16::BASELINE | status::SECURITY),
    }
}

impl Inst {
    #[inline(always)]
    pub(crate) const fn from_a64(ip: u64, word: u32, h: a64::base::Head) -> Self {
        Self {
            ip,
            modifiers: h.modifiers,
            word,
            code: h.code(),
            kind: h.kind(),
            flow: h.flow(),
            available: h.available(),
            tag: 0,
            it: 0,
            vpt: 0,
        }
    }

    #[inline]
    pub(crate) fn from_view(v: &CompactInstruction<'_>) -> Self {
        if v.profile().mode != 64 {
            return Self::from_legacy_view(v);
        }
        Self {
            ip: v.ip(),
            modifiers: v.modifiers(),
            word: v.a64_word(),
            code: v.code(),
            kind: v.kind(),
            flow: v.flow(),
            available: v.is_available(),
            tag: 0,
            it: 0,
            vpt: 0,
        }
    }

    #[inline(never)]
    fn from_legacy_view(v: &CompactInstruction<'_>) -> Self {
        let p = *v.profile();
        let state = v.state();
        Self {
            ip: v.ip(),
            modifiers: v.modifiers(),
            word: v.legacy_word(),
            code: v.code(),
            kind: v.kind(),
            flow: v.flow(),
            available: v.is_available(),
            tag: tag_of(p, v.len()),
            it: state.a as u8,
            vpt: state.b as u8,
        }
    }

    // A view over a local copy of the word. Only the profile and the word
    // are borrowed, and only for the duration of the caller.
    #[inline]
    pub(crate) fn with_view<T>(
        &self,
        profile: &Profile,
        f: impl FnOnce(&CompactInstruction<'_>) -> T,
    ) -> T {
        if self.tag == 0 {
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
            return f(&view);
        }
        self.with_legacy_view(profile, f)
    }

    #[cold]
    #[inline(never)]
    fn with_legacy_view<T>(
        &self,
        profile: &Profile,
        f: impl FnOnce(&CompactInstruction<'_>) -> T,
    ) -> T {
        let (bytes, len) = pack_word(*profile, self.word, self.len());
        let state = self.state();
        if len == 2 {
            let b2 = [bytes[0], bytes[1]];
            let view = CompactInstruction::from_parts_two(
                profile,
                &b2,
                self.ip,
                self.modifiers,
                self.code,
                state,
                self.flow,
                self.available,
            );
            f(&view)
        } else {
            let view = CompactInstruction::from_parts_four_legacy(
                profile,
                &bytes,
                self.ip,
                self.modifiers,
                self.code,
                state,
                self.flow,
                self.available,
            );
            f(&view)
        }
    }

    /// Execution-state width in bits: 64 for A64, 32 for A32, and 16 for T32/Thumb.
    pub const fn mode(&self) -> u32 {
        match self.tag & 3 {
            0 => 64,
            1 => 32,
            _ => 16,
        }
    }

    /// Address of the instruction.
    #[inline]
    pub const fn ip(&self) -> u64 {
        self.ip
    }
    /// Offset of the opcode byte within the encoding (always `0` for Arm).
    #[inline]
    pub const fn opcode_offset(&self) -> u8 {
        0
    }
    /// Encoded length in bytes: two for narrow Thumb, four otherwise.
    #[inline]
    pub const fn len(&self) -> usize {
        if self.tag & 3 == 2 { 2 } else { 4 }
    }
    /// Always false. Arm instructions are never empty.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        false
    }
    /// Logical address advance in bytes (`2` for narrow Thumb, `4` otherwise).
    #[inline]
    pub const fn advance(&self) -> u64 {
        self.len() as u64
    }
    /// The canonical instruction word, or zero-extended 16-bit halfword for narrow Thumb.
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
    /// Incoming Thumb `ITSTATE` (`a`) and MVE `VPTSTATE` (`b`). Always default for A64 and A32.
    #[inline]
    pub const fn state(&self) -> State {
        State {
            a: self.it as u64,
            b: self.vpt as u64,
        }
    }
    /// Address following the instruction, wrapping at 32 bits for A32 and Thumb.
    #[inline]
    pub const fn next_ip(&self) -> u64 {
        if self.tag == 0 {
            self.ip.wrapping_add(4)
        } else {
            (self.ip as u32).wrapping_add(self.len() as u32) as u64
        }
    }

    /// Mnemonic in lower case.
    pub fn mnemonic(&self) -> &'static str {
        let p = replay_profile(self.tag);
        self.with_view(&p, |v| v.mnemonic())
    }

    /// Explicit operands followed by `Operand::None`.
    pub fn operands(&self) -> [Operand<'static>; 5] {
        let p = replay_profile(self.tag);
        self.with_view(&p, |v| v.operands().map(detach))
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
    /// `source` supplies the original bytes when available and is truncated
    /// to the instruction length. Pass an empty slice for an edited record.
    pub fn to_instruction<'a>(&self, profile: Profile, source: &'a [u8]) -> Instruction<'a> {
        if self.tag != 0 {
            return self.expand_legacy(profile, source);
        }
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

    #[cold]
    #[inline(never)]
    pub(crate) fn replay_legacy_fields(&self, i: &mut Instruction<'_>) {
        let fallback = replay_profile(self.tag);
        let mut tmp = Instruction::new(fallback, self.ip, &[], 0, "");
        legacy(&mut tmp, self.word, self.state()).expect("validated Arm instruction");
        i.code = tmp.code;
        i.mnemonic = tmp.mnemonic;
        i.operands = tmp.operands;
        i.modifiers = tmp.modifiers;
        i.flow = tmp.flow;
        i.effects = tmp.effects;
        i.opcode_offset = tmp.opcode_offset;
    }

    #[cold]
    #[inline(never)]
    fn expand_legacy<'a>(&self, profile: Profile, source: &'a [u8]) -> Instruction<'a> {
        let len = self.len();
        let bytes = &source[..source.len().min(len)];
        let mut i = Instruction::new(profile, self.ip, bytes, 0, "");
        let ok = profile.target == Target::Arm
            && profile.mode == self.mode()
            && check_profile(profile).is_ok()
            && legacy(&mut i, self.word, self.state()).is_ok();
        if !ok {
            self.replay_legacy_fields(&mut i);
        }
        i.advance = len as u64;
        i.available = self.available;
        i
    }

    /// Replace explicit operand `n` and re-encode the word under `profile`.
    /// The form must stay the same, otherwise this returns `Operand` and
    /// leaves the record unchanged.
    #[cfg(feature = "encode")]
    pub fn set_operand(&mut self, profile: Profile, n: usize, value: Operand<'_>) -> Result<()> {
        validate(profile, self.ip)?;
        if profile.mode != self.mode() {
            return Err(Error::Profile);
        }
        let mut i = self.to_instruction(profile, &[]);
        let slot = i.operands.get_mut(n).ok_or(Error::Operand)?;
        *slot = detach(value);
        let mut out = [0; 4];
        let len = encode(&i, self.ip, &mut out)?;
        let d = CompactDecoder::new(profile)?;
        let state = if profile.mode == 16 {
            self.state()
        } else {
            State::default()
        };
        let (v, _) = d.read(&out[..len], self.ip, state, true)?;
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
            self.kind as u64
                | (self.flow as u64) << 8
                | (self.available as u64) << 16
                | (self.tag as u64) << 17
                | (self.it as u64) << 25
                | (self.vpt as u64) << 33,
        ]
    }

    /// Restore a record from [`Inst::to_bits`]. Returns `None` for words that
    /// no record produces. The word and form ID are not re-validated; pass
    /// only values obtained from `to_bits`.
    pub fn from_bits(bits: [u64; 4]) -> Option<Self> {
        let meta = bits[3];
        if meta >> 41 != 0 {
            return None;
        }
        let kind = *KINDS.get((meta & 0xff) as usize)?;
        let flow = *FLOWS.get(((meta >> 8) & 0xff) as usize)?;
        let available = meta & (1 << 16) != 0;
        let tag = ((meta >> 17) & 0xff) as u8;
        let it = ((meta >> 25) & 0xff) as u8;
        let vpt = ((meta >> 33) & 0xff) as u8;
        if !valid_tag(tag)
            || (tag == 0 && (it != 0 || vpt != 0))
            || (tag != 0 && kind != Kind::Extended)
            || (tag & 3 == 1 && (it != 0 || vpt != 0))
            || (it != 0 && vpt != 0)
            || vpt > 31
        {
            return None;
        }
        Some(Self {
            ip: bits[0],
            modifiers: bits[1],
            word: bits[2] as u32,
            code: (bits[2] >> 32) as u32,
            kind,
            flow,
            available,
            tag,
            it,
            vpt,
        })
    }

    /// Pack an expanded Arm instruction into an owned 32-byte record.
    /// Ordinary effects are not stored; they are rebuilt by
    /// [`to_instruction`](Self::to_instruction). Uses `i.bytes` directly when
    /// they already decode to the exact same instruction; otherwise re-encodes
    /// with the `encode` feature.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unsupported`] for non-Arm targets or when an edited
    /// instruction needs the `encode` feature, [`Error::Profile`] for
    /// invalid profiles, [`Error::Alignment`] for unaligned addresses, and
    /// [`Error::Operand`] when the encoded word does not reproduce the
    /// instruction.
    pub fn from_instruction(i: &Instruction<'_>) -> Result<Self> {
        if i.profile.target != Target::Arm {
            return Err(Error::Unsupported);
        }
        validate(i.profile, i.ip)?;
        let decoder = CompactDecoder::new(i.profile)?;
        let state = if i.profile.mode == 16 {
            predicate_state(i)
        } else {
            State::default()
        };
        let valid_len = match i.profile.mode {
            64 | 32 => i.bytes.len() == 4,
            16 => matches!(i.bytes.len(), 2 | 4),
            _ => false,
        };
        if valid_len
            && let Ok((view, _)) = decoder.read(i.bytes, i.ip, state, true)
            && view.code() == i.code
            && view.modifiers() == i.modifiers
            && (i.mnemonic.is_empty() || view.mnemonic() == i.mnemonic)
            && view.operands() == i.operands
        {
            let mut out = Self::from_view(&view);
            out.available = i.available;
            return Ok(out);
        }
        #[cfg(feature = "encode")]
        {
            let (bytes, len, enc_state) = encode_bytes(i, i.ip)?;
            let (view, _) = decoder.read(&bytes[..len], i.ip, enc_state, true)?;
            if view.code() != i.code
                || view.modifiers() != i.modifiers
                || (!i.mnemonic.is_empty() && view.mnemonic() != i.mnemonic)
                || view.operands() != i.operands
            {
                return Err(Error::Operand);
            }
            let mut out = Self::from_view(&view);
            out.available = i.available;
            Ok(out)
        }
        #[cfg(not(feature = "encode"))]
        {
            Err(Error::Unsupported)
        }
    }

    /// Compute ordinary instruction effects under `profile`.
    #[inline]
    pub fn effects(&self, profile: Profile) -> Result<varcha_core::Effects> {
        effects_inst(self, profile)
    }

    /// Set the address. PC-relative operands keep their absolute targets,
    /// so their encoded offsets change when re-encoded.
    #[inline]
    pub fn set_ip(&mut self, ip: u64) {
        self.ip = ip;
    }
}

/// Compute ordinary effects of an owned Arm record under `profile`.
#[inline]
pub fn effects_inst(inst: &Inst, profile: Profile) -> Result<varcha_core::Effects> {
    check_profile(profile)?;
    if profile.mode != inst.mode() {
        return Err(Error::Profile);
    }
    Ok(inst.to_instruction(profile, &[]).effects)
}

impl varcha_core::PackedRecord for Inst {
    const TARGET: Target = Target::Arm;

    #[inline]
    fn from_instruction(inst: &Instruction<'_>) -> Result<Self> {
        Self::from_instruction(inst)
    }

    #[inline]
    fn ip(&self) -> u64 {
        self.ip()
    }

    #[inline]
    fn len(&self) -> usize {
        self.len()
    }

    #[inline]
    fn next_ip(&self) -> u64 {
        self.next_ip()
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
    fn operand_count(&self) -> usize {
        self.operand_count()
    }

    #[inline]
    fn operand(&self, index: usize) -> Operand<'_> {
        self.operand(index)
    }

    #[inline]
    fn operands(&self) -> [Operand<'_>; 5] {
        self.operands()
    }

    #[inline]
    fn to_instruction<'a>(&self, profile: Profile, source: &'a [u8]) -> Instruction<'a> {
        self.to_instruction(profile, source)
    }

    #[inline]
    fn effects(&self, profile: Profile) -> Result<varcha_core::Effects> {
        effects_inst(self, profile)
    }

    #[cfg(feature = "format")]
    #[inline]
    fn format_record(
        &self,
        profile: Profile,
        source: &[u8],
        syntax: varcha_core::Syntax,
        out: &mut dyn core::fmt::Write,
    ) -> core::fmt::Result {
        if syntax != varcha_core::Syntax::Default
            || check_profile(profile).is_err()
            || profile.mode != self.mode()
        {
            return Err(core::fmt::Error);
        }
        let _ = source;
        crate::format_inst(self, profile, out)
    }
}

#[cfg(feature = "encode")]
impl varcha_core::EncodeRecord for Inst {
    #[inline]
    fn encode_record(&self, profile: Profile, ip: u64, out: &mut [u8]) -> Result<usize> {
        crate::encode_inst(self, profile, ip, out)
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
    /// Offset of the opcode byte within the encoding (always `0` for Arm).
    #[inline]
    pub const fn opcode_offset(&self) -> u8 {
        0
    }
    /// The owned record for this view.
    #[inline]
    pub fn inst(&self) -> Inst {
        Inst::from_view(self)
    }
    /// Alias for [`Self::inst`].
    #[inline]
    pub fn to_inst(&self) -> Inst {
        self.inst()
    }
    /// Convert this borrowed view into its owned [`Inst`] record.
    #[inline]
    pub fn try_inst(&self) -> Result<Inst> {
        Ok(self.inst())
    }
}

impl CompactDecoder {
    /// Decode one instruction into an owned record with default incoming state.
    /// Errors match `read`.
    #[inline(always)]
    pub fn decode_inst(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<Inst> {
        if self.profile.mode != 64 {
            let (meta, wc) = self.decode_inst_legacy_packed(bytes, ip, final_input);
            if (meta as i64) < 0 {
                return Err(unpack_legacy_err(meta, wc));
            }
            return Ok(Inst {
                ip,
                modifiers: meta & ((1u64 << 50) - 1),
                word: wc as u32,
                code: (wc >> 32) as u32,
                kind: Kind::Extended,
                flow: FLOWS[((meta >> 50) & 7) as usize],
                available: (meta & (1u64 << 53)) != 0,
                tag: ((meta >> 54) & 0xff) as u8,
                it: 0,
                vpt: 0,
            });
        }
        let (source, h) = self.recognize(bytes, ip, State::default(), final_input)?;
        Ok(Inst::from_a64(ip, u32::from_le_bytes(*source), h))
    }

    #[inline(never)]
    fn decode_inst_legacy_packed(&self, bytes: &[u8], ip: u64, final_input: bool) -> (u64, u64) {
        let p = &self.profile;
        if p.mode == 32 {
            if ip & 3 != 0 {
                return pack_legacy_err(Error::Alignment);
            }
            if ip >> 32 != 0 {
                return pack_legacy_err(Error::Range);
            }
            if let Err(e) = require(bytes, 4, final_input) {
                return pack_legacy_err(e);
            }
            let b4 = bytes.first_chunk::<4>().expect("checked four-byte input");
            let w = if p.options & BIG_ENDIAN != 0 {
                u32::from_be_bytes(*b4)
            } else {
                u32::from_le_bytes(*b4)
            };
            let (code, modifiers, flow, available, _next) = match arm32::recognize_a32(p, ip, w) {
                Ok(r) => r,
                Err(e) => return pack_legacy_err(e),
            };
            let tag = if p.extensions_1 == 0 && p.options & BIG_ENDIAN == 0 {
                1
            } else {
                tag_of(*p, 4)
            };
            debug_assert!(modifiers >> 50 == 0);
            return (
                modifiers
                    | ((flow as u64) << 50)
                    | ((available as u64) << 53)
                    | ((tag as u64) << 54),
                u64::from(w) | (u64::from(code) << 32),
            );
        }
        let state = State::default();
        let (source, w) = match word_legacy_checked(p, bytes, ip, state, final_input) {
            Ok(r) => r,
            Err(e) => return pack_legacy_err(e),
        };
        let len = source.len();
        let rec = if len == 2 {
            arm32::recognize_thumb16(p, ip, w, state)
        } else {
            arm32::recognize_t32(p, ip, w, state)
        };
        let (code, modifiers, flow, available, _next) = match rec {
            Ok(r) => r,
            Err(e) => return pack_legacy_err(e),
        };
        let tag = if p.extensions_1 == 0 && p.options & (BIG_ENDIAN | M_PROFILE) == 0 {
            if len == 2 { 2 } else { 3 }
        } else {
            tag_of(*p, len)
        };
        debug_assert!(modifiers >> 50 == 0);
        (
            modifiers | ((flow as u64) << 50) | ((available as u64) << 53) | ((tag as u64) << 54),
            u64::from(w) | (u64::from(code) << 32),
        )
    }
}

const LEGACY_ERR_BIT: u64 = 1 << 63;

#[cold]
#[inline(never)]
fn pack_legacy_err(e: Error) -> (u64, u64) {
    let (tag, payload): (u64, usize) = match e {
        Error::NeedMore(n) => (0, n),
        Error::Truncated => (1, 0),
        Error::Invalid => (2, 0),
        Error::Unsupported => (3, 0),
        Error::Profile => (4, 0),
        Error::Operand => (5, 0),
        Error::Range => (6, 0),
        Error::Capacity(n) => (7, n),
        Error::Scratch(n) => (8, n),
        Error::Context => (9, 0),
        Error::Unbound => (10, 0),
        Error::Overlap => (11, 0),
        Error::Alignment => (12, 0),
        Error::Overflow => (13, 0),
    };
    (LEGACY_ERR_BIT | tag, payload as u64)
}

#[cold]
#[inline(never)]
fn unpack_legacy_err(meta: u64, payload: u64) -> Error {
    let n = payload as usize;
    match meta & 0x0f {
        0 => Error::NeedMore(n),
        1 => Error::Truncated,
        2 => Error::Invalid,
        3 => Error::Unsupported,
        4 => Error::Profile,
        5 => Error::Operand,
        6 => Error::Range,
        7 => Error::Capacity(n),
        8 => Error::Scratch(n),
        9 => Error::Context,
        10 => Error::Unbound,
        11 => Error::Overlap,
        12 => Error::Alignment,
        _ => Error::Overflow,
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
        for tag in 0..=255u8 {
            if valid_tag(tag) {
                assert!(check_profile(replay_profile(tag)).is_ok(), "tag={tag:#x}");
            }
        }
    }

    #[test]
    fn a32_t32_thumb16_round_trips() {
        // A32 LE & BE: add r0, r1, #1
        for p in [A32, A32.with_options(BIG_ENDIAN)] {
            let w = 0xe281_0001u32;
            let bytes = if p.options & BIG_ENDIAN != 0 {
                w.to_be_bytes()
            } else {
                w.to_le_bytes()
            };
            let d = CompactDecoder::new(p).unwrap();
            let inst = d.decode_inst(&bytes, 0xffff_fffc, true).unwrap();
            assert_eq!(inst.len(), 4);
            assert_eq!(inst.next_ip(), 0);
            assert_eq!(inst.word(), w);
            assert_eq!(inst.mnemonic(), "add");
            assert_eq!(inst.to_bits()[3] >> 17, u64::from(inst.tag));
            assert_eq!(Inst::from_bits(inst.to_bits()), Some(inst));
            let expanded = inst.to_instruction(p, &bytes);
            assert_eq!(
                expanded,
                decode(p, &bytes, 0xffff_fffc, State::default(), true)
                    .unwrap()
                    .0
            );
            assert_eq!(Inst::from_instruction(&expanded).unwrap(), inst);
            #[cfg(feature = "format")]
            {
                let mut a_raw = [0u8; 64];
                let mut b_raw = [0u8; 64];
                let mut a = varcha_core::printing::SliceWriter::new(&mut a_raw);
                let mut b = varcha_core::printing::SliceWriter::new(&mut b_raw);
                format_inst(&inst, p, &mut a).unwrap();
                format(&expanded, varcha_core::Syntax::Default, &mut b).unwrap();
                assert_eq!(a.as_str(), "add r0, r1, #1");
                assert_eq!(a.as_str(), b.as_str());
                let mut err_raw = [0u8; 64];
                assert!(
                    format_inst(
                        &inst,
                        A64,
                        &mut varcha_core::printing::SliceWriter::new(&mut err_raw)
                    )
                    .is_err()
                );
            }
            #[cfg(feature = "encode")]
            {
                let mut out = [0u8; 4];
                assert_eq!(encode_inst(&inst, p, 0x1000, &mut out), Ok(4));
                assert_eq!(out, bytes);
                assert_eq!(
                    encode_inst(&inst, A64, 0x1000, &mut out),
                    Err(Error::Profile)
                );
                let mut edited = inst;
                edited.set_operand(p, 2, Operand::Imm(2)).unwrap();
                assert_eq!(edited.word(), 0xe281_0002);
            }
            #[cfg(feature = "asm")]
            {
                let ex = exact(&expanded).unwrap();
                assert_eq!(ex.operands, expanded.operands);
                assert_eq!(ex.bytes, &[]);
            }
        }

        // Thumb16 LE & BE inside IT block, plus wrap at 0xffff_fffe.
        for big in [0, BIG_ENDIAN] {
            let p = THUMB.with_options(big);
            let pair = if big != 0 {
                0xbf18_2001u32.to_be_bytes()
            } else {
                0xbf18_2001u32.rotate_left(16).to_le_bytes()
            };
            let d = CompactDecoder::new(p).unwrap();
            let (it_v, st) = d.read(&pair, 0x1000, State::default(), true).unwrap();
            let it_inst = it_v.inst();
            assert_eq!(it_inst.len(), 2);
            assert_eq!(it_inst.next_ip(), 0x1002);
            assert_eq!(it_inst.state(), State::default());
            assert_eq!(Inst::from_bits(it_inst.to_bits()), Some(it_inst));

            let (slot_v, after) = d.read(&pair[2..], 0x1002, st, true).unwrap();
            assert_eq!(after, State::default());
            let slot = slot_v.inst();
            assert_eq!(slot.len(), 2);
            assert_eq!(slot.state(), State { a: 0x18, b: 0 });
            assert_eq!(slot.word(), 0x2001);
            assert_eq!(Inst::from_bits(slot.to_bits()), Some(slot));
            let expanded = slot.to_instruction(p, &pair[2..]);
            assert_eq!(expanded, decode(p, &pair[2..], 0x1002, st, true).unwrap().0);
            assert_eq!(Inst::from_instruction(&expanded).unwrap(), slot);
            #[cfg(feature = "format")]
            {
                let mut raw = [0u8; 64];
                let mut text = varcha_core::printing::SliceWriter::new(&mut raw);
                format_inst(&slot, p, &mut text).unwrap();
                assert_eq!(text.as_str(), "movne r0, #1");
            }
            #[cfg(feature = "encode")]
            {
                let mut out = [0u8; 4];
                assert_eq!(encode_inst(&slot, p, 0x1002, &mut out), Ok(2));
                assert_eq!(&out[..2], &pair[2..]);
                let mut edited = slot;
                edited.set_operand(p, 1, Operand::Imm(7)).unwrap();
                assert_eq!(edited.word(), 0x2007);
                assert_eq!(edited.state(), State { a: 0x18, b: 0 });
            }
            #[cfg(feature = "asm")]
            {
                let ex = exact(&expanded).unwrap();
                assert_eq!(ex.advance, 2);
                assert_eq!(predicate_state(&ex), st);
            }
        }

        // Wide T32 MVE inside VPT block (LE & BE).
        for big in [0, BIG_ENDIAN] {
            let p = THUMB.with_options(M_PROFILE | MVE | big);
            let raw = if big != 0 {
                0xef22_0844u32.to_be_bytes()
            } else {
                0xef22_0844u32.rotate_left(16).to_le_bytes()
            };
            let vpt = State { a: 0, b: 8 };
            let d = CompactDecoder::new(p).unwrap();
            let (v, after) = d.read(&raw, 0x2004, vpt, true).unwrap();
            assert_eq!(after, State::default());
            let inst = v.inst();
            assert_eq!(inst.len(), 4);
            assert_eq!(inst.state(), vpt);
            assert_eq!(inst.word(), 0xef22_0844);
            assert_eq!(Inst::from_bits(inst.to_bits()), Some(inst));
            assert_eq!(inst.mnemonic(), v.mnemonic());
            assert_eq!(inst.operands(), v.operands().map(detach));
            let expanded = inst.to_instruction(p, &raw);
            assert_eq!(Inst::from_instruction(&expanded).unwrap(), inst);
            #[cfg(feature = "format")]
            {
                let mut a_raw = [0u8; 64];
                let mut b_raw = [0u8; 64];
                let mut a = varcha_core::printing::SliceWriter::new(&mut a_raw);
                let mut b = varcha_core::printing::SliceWriter::new(&mut b_raw);
                format_inst(&inst, p, &mut a).unwrap();
                format(&expanded, varcha_core::Syntax::Default, &mut b).unwrap();
                assert_eq!(a.as_str(), b.as_str());
            }
            #[cfg(feature = "encode")]
            {
                let mut out = [0u8; 4];
                assert_eq!(encode_inst(&inst, p, 0x2004, &mut out), Ok(4));
                assert_eq!(out, raw);
            }
        }

        // Distinguish NEON vs MVE / R-profile / M-Baseline / CDE tags.
        let r_p = A32_R;
        let r_d = CompactDecoder::new(r_p).unwrap();
        let dsb_dfb = 0xf57f_f04cu32.to_le_bytes(); // dfb on R-profile
        let r_inst = r_d.decode_inst(&dsb_dfb, 0x100, true).unwrap();
        assert_eq!(
            r_inst.mnemonic(),
            decode(r_p, &dsb_dfb, 0x100, State::default(), true)
                .unwrap()
                .0
                .mnemonic
        );
        assert_eq!(Inst::from_bits(r_inst.to_bits()), Some(r_inst));

        let m_base = THUMB
            .with_options(M_PROFILE)
            .with_extensions_1(thumb16::BASELINE);
        let b_d = CompactDecoder::new(m_base).unwrap();
        let b_bytes = 0x2001u16.to_le_bytes();
        let b_inst = b_d.decode_inst(&b_bytes, 0x100, true).unwrap();
        assert_eq!(b_inst.len(), 2);
        assert_eq!(b_inst.mnemonic(), "movs");
        assert_eq!(Inst::from_bits(b_inst.to_bits()), Some(b_inst));

        // Invalid tag/state combinations rejected by from_bits.
        let mut bits = b_inst.to_bits();
        bits[3] |= 1 << 41;
        assert_eq!(Inst::from_bits(bits), None);
        let mut a64_bits = CompactDecoder::new(A64)
            .unwrap()
            .decode_inst(&0xd503_201fu32.to_le_bytes(), 0, true)
            .unwrap()
            .to_bits();
        assert_eq!(a64_bits[3] >> 17, 0);
        a64_bits[3] |= 1 << 25; // nonzero it on tag == 0
        assert_eq!(Inst::from_bits(a64_bits), None);
    }

    #[test]
    fn a64_a32_t32_mode_len_and_it_block() {
        // A64: add x0, x1, #1
        let a64_bytes = 0x9100_0420u32.to_le_bytes();
        let a64_inst = CompactDecoder::new(A64)
            .unwrap()
            .decode_inst(&a64_bytes, 0x1000, true)
            .unwrap();
        assert_eq!(a64_inst.mode(), 64);
        assert_eq!(a64_inst.len(), 4);
        assert_eq!(Inst::from_bits(a64_inst.to_bits()), Some(a64_inst));
        let a64_exp = a64_inst.to_instruction(A64, &a64_bytes);
        assert_eq!(
            a64_exp,
            decode(A64, &a64_bytes, 0x1000, State::default(), true)
                .unwrap()
                .0
        );
        #[cfg(feature = "format")]
        {
            let mut raw = [0u8; 64];
            let mut text = varcha_core::printing::SliceWriter::new(&mut raw);
            format_inst(&a64_inst, A64, &mut text).unwrap();
            assert_eq!(text.as_str(), "add x0, x1, #1");
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0u8; 4];
            assert_eq!(encode_inst(&a64_inst, A64, 0x1000, &mut out), Ok(4));
            assert_eq!(out, a64_bytes);
        }

        // A32: add r0, r1, #1
        let a32_bytes = 0xe281_0001u32.to_le_bytes();
        let a32_inst = CompactDecoder::new(A32)
            .unwrap()
            .decode_inst(&a32_bytes, 0x2000, true)
            .unwrap();
        assert_eq!(a32_inst.mode(), 32);
        assert_eq!(a32_inst.len(), 4);
        assert_eq!(Inst::from_bits(a32_inst.to_bits()), Some(a32_inst));
        let a32_exp = a32_inst.to_instruction(A32, &a32_bytes);
        assert_eq!(
            a32_exp,
            decode(A32, &a32_bytes, 0x2000, State::default(), true)
                .unwrap()
                .0
        );
        #[cfg(feature = "format")]
        {
            let mut raw = [0u8; 64];
            let mut text = varcha_core::printing::SliceWriter::new(&mut raw);
            format_inst(&a32_inst, A32, &mut text).unwrap();
            assert_eq!(text.as_str(), "add r0, r1, #1");
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0u8; 4];
            assert_eq!(encode_inst(&a32_inst, A32, 0x2000, &mut out), Ok(4));
            assert_eq!(out, a32_bytes);
        }

        // T32: itt ne; movne r0, #1 (2 bytes); addne.w r0, r1, #1 (4 bytes)
        let mut t32_seq = [0u8; 8];
        t32_seq[0..2].copy_from_slice(&0xbf1cu16.to_le_bytes());
        t32_seq[2..4].copy_from_slice(&0x2001u16.to_le_bytes());
        t32_seq[4..6].copy_from_slice(&0xf101u16.to_le_bytes());
        t32_seq[6..8].copy_from_slice(&0x0001u16.to_le_bytes());
        let d = CompactDecoder::new(THUMB).unwrap();
        let (it_v, st1) = d.read(&t32_seq, 0x3000, State::default(), true).unwrap();
        let it_inst = it_v.inst();
        assert_eq!(it_inst.mode(), 16);
        assert_eq!(it_inst.len(), 2);
        assert_eq!(Inst::from_bits(it_inst.to_bits()), Some(it_inst));

        let (narrow_v, st2) = d.read(&t32_seq[2..], 0x3002, st1, true).unwrap();
        let narrow = narrow_v.inst();
        assert_eq!(narrow.mode(), 16);
        assert_eq!(narrow.len(), 2);
        assert_eq!(narrow.state(), st1);
        assert_eq!(Inst::from_bits(narrow.to_bits()), Some(narrow));
        let narrow_exp = narrow.to_instruction(THUMB, &t32_seq[2..4]);
        assert_eq!(
            narrow_exp,
            decode(THUMB, &t32_seq[2..4], 0x3002, st1, true).unwrap().0
        );

        let (wide_v, st3) = d.read(&t32_seq[4..], 0x3004, st2, true).unwrap();
        assert_eq!(st3, State::default());
        let wide = wide_v.inst();
        assert_eq!(wide.mode(), 16);
        assert_eq!(wide.len(), 4);
        assert_eq!(wide.state(), st2);
        assert_eq!(Inst::from_bits(wide.to_bits()), Some(wide));
        let wide_exp = wide.to_instruction(THUMB, &t32_seq[4..8]);
        assert_eq!(
            wide_exp,
            decode(THUMB, &t32_seq[4..8], 0x3004, st2, true).unwrap().0
        );
        #[cfg(feature = "format")]
        {
            let mut a_raw = [0u8; 64];
            let mut b_raw = [0u8; 64];
            let mut a = varcha_core::printing::SliceWriter::new(&mut a_raw);
            let mut b = varcha_core::printing::SliceWriter::new(&mut b_raw);
            format_inst(&narrow, THUMB, &mut a).unwrap();
            format(&narrow_exp, varcha_core::Syntax::Default, &mut b).unwrap();
            assert_eq!(a.as_str(), "movne r0, #1");
            assert_eq!(a.as_str(), b.as_str());

            let mut c_raw = [0u8; 64];
            let mut d_raw = [0u8; 64];
            let mut c = varcha_core::printing::SliceWriter::new(&mut c_raw);
            let mut d_buf = varcha_core::printing::SliceWriter::new(&mut d_raw);
            format_inst(&wide, THUMB, &mut c).unwrap();
            format(&wide_exp, varcha_core::Syntax::Default, &mut d_buf).unwrap();
            assert_eq!(c.as_str(), d_buf.as_str());
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0u8; 4];
            assert_eq!(encode_inst(&narrow, THUMB, 0x3002, &mut out), Ok(2));
            assert_eq!(&out[..2], &t32_seq[2..4]);
            assert_eq!(encode_inst(&wide, THUMB, 0x3004, &mut out), Ok(4));
            assert_eq!(&out[..4], &t32_seq[4..8]);
            assert_eq!(
                encode_inst(&wide, A32, 0x3004, &mut out),
                Err(Error::Profile)
            );
        }
    }

    #[test]
    fn from_instruction_and_encode_inst() {
        // Decoded instruction packs without re-encoding.
        let add = 0x9100_0420u32.to_le_bytes();
        let (decoded, _) = decode(A64, &add, 0x1000, State::default(), true).unwrap();
        let packed = Inst::from_instruction(&decoded).unwrap();
        assert_eq!(packed.word(), 0x9100_0420);
        assert_eq!(packed.ip(), 0x1000);
        assert_eq!(packed.mnemonic(), "add");
        assert!(packed.is_available());

        // Unavailable form (UNALLOCATED_PSTATE) preserves availability.
        let hole = 0xd501_449fu32.to_le_bytes();
        let (bad, _) = decode(A64, &hole, 0x2000, State::default(), true).unwrap();
        assert!(!bad.available);
        let bad_packed = Inst::from_instruction(&bad).unwrap();
        assert_eq!(bad_packed.code(), system::UNALLOCATED_PSTATE);
        assert!(!bad_packed.is_available());

        // Wrong target rejected.
        let mut wrong = decoded;
        wrong.profile = Profile::new(Target::X86, 64);
        assert_eq!(Inst::from_instruction(&wrong), Err(Error::Unsupported));

        // Tampered operand without matching bytes fails under non-encode builds
        // or re-encodes when `encode` is enabled.
        #[cfg(feature = "encode")]
        {
            let mut edited = decoded;
            edited.operands[2] = Operand::Imm(2);
            let repacked = Inst::from_instruction(&edited).unwrap();
            assert_eq!(repacked.word(), 0x9100_0820);
            let mut out = [0u8; 4];
            assert_eq!(encode_inst(&repacked, A64, 0x3000, &mut out), Ok(4));
            assert_eq!(out, 0x9100_0820u32.to_le_bytes());

            // PC-relative branch relocates cleanly via encode_inst.
            let b_bytes = 0x1400_0004u32.to_le_bytes(); // b 0x1010 from 0x1000
            let (b_inst, _) = decode(A64, &b_bytes, 0x1000, State::default(), true).unwrap();
            let b_packed = Inst::from_instruction(&b_inst).unwrap();
            assert_eq!(encode_inst(&b_packed, A64, 0x1008, &mut out), Ok(4));
            assert_eq!(out, 0x1400_0002u32.to_le_bytes()); // b 0x1010 from 0x1008
            // Out-of-range PC-relative move fails.
            assert_eq!(
                encode_inst(&b_packed, A64, 0x2000_0000, &mut out),
                Err(Error::Range)
            );
            // Wrong profile mode rejected.
            assert_eq!(
                encode_inst(&b_packed, Profile::new(Target::X86, 64), 0x1000, &mut out),
                Err(Error::Profile)
            );
        }
    }

    #[cfg(feature = "format")]
    #[test]
    fn format_inst_legacy_preserves_negative_zero_offset() {
        for (profile, ip, raw, expected) in [
            (
                A32,
                0xffff_ffe4,
                [0x00, 0xba, 0x5f, 0x6d],
                "vldrvs s23, [pc, #-0]",
            ),
            (
                THUMB,
                0x82e7_6862,
                [0x57, 0xe9, 0x00, 0x11],
                "ldrd r1, r1, [r7, #-0]",
            ),
        ] {
            let (full, _) = decode(profile, &raw, ip, State::default(), true).unwrap();
            let rec = Inst::from_instruction(&full).unwrap();
            let mut full_raw = [0u8; 64];
            let mut full_text = varcha_core::printing::SliceWriter::new(&mut full_raw);
            format(&full, varcha_core::Syntax::Default, &mut full_text).unwrap();
            let mut inst_raw = [0u8; 64];
            let mut inst_text = varcha_core::printing::SliceWriter::new(&mut inst_raw);
            format_inst(&rec, profile, &mut inst_text).unwrap();
            assert_eq!(full_text.as_str(), expected);
            assert_eq!(inst_text.as_str(), expected);
        }
    }

    #[test]
    fn decode_inst_legacy_packed_matches_read_and_errors() {
        let profiles = [
            A32,
            A32.with_options(BIG_ENDIAN),
            A32_R,
            THUMB,
            THUMB.with_options(BIG_ENDIAN),
            THUMB_R,
            THUMB.with_options(M_PROFILE | MVE),
        ];
        for p in profiles {
            let d = CompactDecoder::new(p).unwrap();
            let ip = 0x1000u64;
            // Error cases
            assert_eq!(
                d.decode_inst(&[], ip, false),
                d.read(&[], ip, State::default(), false)
                    .map(|(v, _)| v.inst())
            );
            assert_eq!(
                d.decode_inst(&[], ip, true),
                d.read(&[], ip, State::default(), true)
                    .map(|(v, _)| v.inst())
            );
            assert_eq!(
                d.decode_inst(&[0, 0, 0, 0], ip | 1, true),
                d.read(&[0, 0, 0, 0], ip | 1, State::default(), true)
                    .map(|(v, _)| v.inst())
            );
            assert_eq!(
                d.decode_inst(&[0, 0, 0, 0], 1 << 32, true),
                d.read(&[0, 0, 0, 0], 1 << 32, State::default(), true)
                    .map(|(v, _)| v.inst())
            );
        }
        let text = include_str!("../FORMS32.psv");
        let mut checked = 0usize;
        for line in text.lines().skip(1) {
            let mut parts = line.split('|');
            let (Some(mode), Some(prof), Some(_form), Some(word_hex)) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let Ok(word) = u32::from_str_radix(word_hex, 16) else {
                continue;
            };
            let profiles: &[Profile] = match (mode, prof) {
                ("32", "a") => &[A32, A32.with_options(BIG_ENDIAN)],
                ("32", "r") => &[A32_R],
                ("16", "a") => &[THUMB, THUMB.with_options(BIG_ENDIAN)],
                ("16", "r") => &[THUMB_R],
                ("16", "m") => &[THUMB.with_options(M_PROFILE | MVE | DSP | M_FP | M_FP64 | FP16)],
                _ => continue,
            };
            for &p in profiles {
                let is_t16 =
                    mode == "16" && word <= 0xffff && !matches!(word >> 11, 0b11101..=0b11111);
                let mut raw = [0u8; 4];
                let len = if is_t16 {
                    let h = word as u16;
                    raw[..2].copy_from_slice(&if p.options & BIG_ENDIAN != 0 {
                        h.to_be_bytes()
                    } else {
                        h.to_le_bytes()
                    });
                    2
                } else if mode == "16" {
                    let h1 = (word >> 16) as u16;
                    let h2 = word as u16;
                    if p.options & BIG_ENDIAN != 0 {
                        raw[..2].copy_from_slice(&h1.to_be_bytes());
                        raw[2..4].copy_from_slice(&h2.to_be_bytes());
                    } else {
                        raw[..2].copy_from_slice(&h1.to_le_bytes());
                        raw[2..4].copy_from_slice(&h2.to_le_bytes());
                    }
                    4
                } else {
                    raw = if p.options & BIG_ENDIAN != 0 {
                        word.to_be_bytes()
                    } else {
                        word.to_le_bytes()
                    };
                    4
                };
                let d = CompactDecoder::new(p).unwrap();
                let a = d.decode_inst(&raw[..len], 0x2000, true);
                let b = d
                    .read(&raw[..len], 0x2000, State::default(), true)
                    .map(|(v, _)| v.inst());
                assert_eq!(a, b, "mode={mode} prof={prof} word={word_hex}");
                checked += 1;
            }
        }
        assert!(
            checked > 1000,
            "expected >1000 FORMS32 checks, got {checked}"
        );
    }
}
