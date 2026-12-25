//! Owned 32-byte MIPS instruction records.
//!
//! Every 16-bit and 32-bit standard MIPS, microMIPS, and MIPS16e/MIPS16e2
//! instruction packs losslessly into 32 bytes together with its address,
//! encoded wire bytes, profile, incoming delay-slot descriptor, modifiers,
//! form ID, flow, availability, and operand count.

use crate::{
    MODIFIERS_MASK, MipsHead, check, check_ip_checked, check_profile, decode, decode_checked,
    detach_instruction, pack_profile_slot, pack_slot_desc, unpack_profile, unpack_state,
    validate_slot_desc,
};
#[cfg(feature = "format")]
use varcha_core::Syntax;
use varcha_core::{Effects, Error, Flow, Instruction, Operand, Profile, Result, State};

/// Owned 32-byte record for any 2-byte or 4-byte MIPS instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inst {
    ip: u64,
    modifiers: u64,
    wire: [u8; 4],
    code: u32,
    // Bits 0..18: packed options; bit 18: mode == 64; bits 19..24: incoming
    // delay-slot descriptor; bits 24..32: 0.
    profile_slot: u32,
    // Bits 0..3: Flow; bit 3: available; bit 4: len == 4 (else 2);
    // bits 5..8: operand_count (0..=5); bits 8..32: 0.
    flags: u32,
}

const _: () = assert!(core::mem::size_of::<Inst>() == 32);

const FLAG_AVAIL: u32 = 1 << 3;
const FLAG_LEN4: u32 = 1 << 4;
const FLAG_OPS_SHIFT: u32 = 5;

impl Inst {
    #[inline(always)]
    pub(crate) const fn from_raw(
        ip: u64,
        modifiers: u64,
        wire: [u8; 4],
        code: u32,
        profile_slot: u32,
        flags: u32,
    ) -> Self {
        Self {
            ip,
            modifiers,
            wire,
            code,
            profile_slot,
            flags,
        }
    }

    #[inline(always)]
    pub(crate) const fn zeroed_stub() -> Self {
        Self {
            ip: 0,
            modifiers: 0,
            wire: [0; 4],
            code: 0,
            profile_slot: 0,
            flags: 0,
        }
    }
}

#[inline(always)]
pub(crate) fn from_head(profile: &Profile, ip: u64, slot_desc: u8, head: &MipsHead) -> Inst {
    debug_assert!(head.len == 2 || head.len == 4);
    debug_assert!(head.op_count <= 5);
    let flags = u32::from(head.flow as u8)
        | if head.available { FLAG_AVAIL } else { 0 }
        | if head.len == 4 { FLAG_LEN4 } else { 0 }
        | (u32::from(head.op_count) << FLAG_OPS_SHIFT);
    Inst {
        ip,
        modifiers: head.modifiers,
        wire: head.wire,
        code: head.code,
        profile_slot: pack_profile_slot(profile, slot_desc),
        flags,
    }
}

#[inline(always)]
pub(crate) fn from_decoded(
    profile: &Profile,
    ip: u64,
    slot_desc: u8,
    inst: &Instruction<'_>,
) -> Inst {
    let mut wire = [0u8; 4];
    let len = inst.bytes.len();
    debug_assert!(len == 2 || len == 4);
    wire[..len].copy_from_slice(&inst.bytes[..len]);
    let op_count = inst.operands().len() as u32;
    debug_assert!(op_count <= 5);
    let flags = u32::from(inst.flow as u8)
        | if inst.available { FLAG_AVAIL } else { 0 }
        | if len == 4 { FLAG_LEN4 } else { 0 }
        | (op_count << FLAG_OPS_SHIFT);
    Inst {
        ip,
        modifiers: inst.modifiers,
        wire,
        code: inst.code,
        profile_slot: pack_profile_slot(profile, slot_desc),
        flags,
    }
}

#[inline]
fn decode_flow(bits: u8) -> Result<Flow> {
    Ok(match bits {
        0 => Flow::Next,
        1 => Flow::Branch,
        2 => Flow::Conditional,
        3 => Flow::Call,
        4 => Flow::Return,
        5 => Flow::Indirect,
        6 => Flow::Trap,
        7 => Flow::Stop,
        _ => return Err(Error::Invalid),
    })
}

impl Inst {
    /// Validate and pack an [`Instruction`] into an owned 32-byte record.
    ///
    /// Decoded records (with `bytes.len()` of `2` or `4`) are validated by
    /// re-decoding their bytes under the reconstructed delay-slot state.
    /// Synthetic records (with empty `bytes`) are encoded when the `encode`
    /// feature is enabled; otherwise [`Error::Unsupported`] is returned.
    pub fn from_instruction(i: &Instruction<'_>) -> Result<Self> {
        check(i.profile, i.ip)?;
        if i.opcode_offset != 0 {
            return Err(Error::Operand);
        }
        if i.modifiers & !MODIFIERS_MASK != 0 {
            return Err(Error::Invalid);
        }
        let slot_desc = pack_slot_desc(i.profile, i.modifiers)?;
        let state = unpack_state(i.profile, i.ip, slot_desc);
        if !i.bytes.is_empty() {
            if !matches!(i.bytes.len(), 2 | 4) {
                return Err(Error::Invalid);
            }
            let (dec, _) = decode(i.profile, i.bytes, i.ip, state, true)?;
            if dec.bytes.len() != i.bytes.len()
                || dec.code != i.code
                || dec.modifiers != i.modifiers
                || dec.flow != i.flow
                || dec.available != i.available
                || dec.mnemonic != i.mnemonic
                || dec.operands != i.operands
            {
                return Err(Error::Operand);
            }
            return Ok(from_decoded(&i.profile, i.ip, slot_desc, &dec));
        }

        #[cfg(feature = "encode")]
        {
            if !i.available {
                return Err(Error::Profile);
            }
            let mut wire = [0u8; 4];
            let n = crate::encode(i, i.ip, &mut wire)?;
            let (dec, _) = decode(i.profile, &wire[..n], i.ip, state, true)?;
            if dec.code != i.code || dec.operands != i.operands || dec.modifiers != i.modifiers {
                return Err(Error::Operand);
            }
            Ok(from_decoded(&i.profile, i.ip, slot_desc, &dec))
        }

        #[cfg(not(feature = "encode"))]
        {
            Err(Error::Unsupported)
        }
    }

    /// Expand this owned record into a detached [`Instruction`] with empty `bytes`.
    pub fn to_instruction(self) -> Instruction<'static> {
        let len = self.len();
        let (dec, _) = decode_checked(
            self.profile(),
            &self.wire[..len],
            self.ip,
            self.state(),
            true,
        )
        .expect("validated MIPS Inst");
        detach_instruction(&dec).expect("MIPS operands never borrow bytes")
    }

    /// Alias for [`Self::to_instruction`].
    #[inline]
    pub fn expand(&self) -> Instruction<'static> {
        (*self).to_instruction()
    }

    /// Pack this record into four canonical `u64` words.
    #[inline]
    pub const fn to_bits(self) -> [u64; 4] {
        [
            self.ip,
            self.modifiers,
            (u32::from_le_bytes(self.wire) as u64) | ((self.code as u64) << 32),
            (self.profile_slot as u64) | ((self.flags as u64) << 32),
        ]
    }

    /// Validate and restore a record produced by [`Self::to_bits`].
    ///
    /// Rejects noncanonical reserved bits, invalid profiles or addresses,
    /// invalid delay-slot descriptors, nonzero padding bytes for 2-byte
    /// encodings, and any mismatch against decoding the stored wire bytes.
    pub fn from_bits(words: [u64; 4]) -> Result<Self> {
        let ip = words[0];
        let modifiers = words[1];
        let wire = (words[2] as u32).to_le_bytes();
        let code = (words[2] >> 32) as u32;
        let profile_slot = words[3] as u32;
        let flags = (words[3] >> 32) as u32;

        if profile_slot >> 24 != 0 || flags >> 8 != 0 || modifiers & !MODIFIERS_MASK != 0 {
            return Err(Error::Invalid);
        }
        let flow = decode_flow((flags & 7) as u8)?;
        let available = flags & FLAG_AVAIL != 0;
        let len = if flags & FLAG_LEN4 != 0 { 4 } else { 2 };
        let op_count = (flags >> FLAG_OPS_SHIFT) & 7;
        if op_count > 5 {
            return Err(Error::Invalid);
        }
        if len == 2 && (wire[2] != 0 || wire[3] != 0) {
            return Err(Error::Invalid);
        }
        let profile = unpack_profile(profile_slot & 0x0007_ffff);
        check_profile(profile)?;
        check_ip_checked(&profile, ip)?;
        let slot_desc = ((profile_slot >> 19) & 0x1f) as u8;
        validate_slot_desc(profile, slot_desc).map_err(|_| Error::Invalid)?;
        let state = unpack_state(profile, ip, slot_desc);
        let (dec, _) =
            decode_checked(profile, &wire[..len], ip, state, true).map_err(|_| Error::Invalid)?;
        if dec.bytes.len() != len
            || dec.code != code
            || dec.flow != flow
            || dec.available != available
            || dec.modifiers != modifiers
            || dec.operands().len() as u32 != op_count
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            ip,
            modifiers,
            wire,
            code,
            profile_slot,
            flags,
        })
    }

    /// Return the profile stored in this record.
    #[inline]
    pub const fn profile(self) -> Profile {
        unpack_profile(self.profile_slot & 0x0007_ffff)
    }

    #[inline]
    const fn slot_desc(self) -> u8 {
        ((self.profile_slot >> 19) & 0x1f) as u8
    }

    /// Return the exact incoming delay-slot [`State`] active before this instruction.
    #[inline]
    pub fn state(self) -> State {
        unpack_state(self.profile(), self.ip, self.slot_desc())
    }

    /// Return the instruction address.
    #[inline]
    pub const fn ip(self) -> u64 {
        self.ip
    }

    /// Return the encoded byte length (`2` or `4`).
    #[inline]
    pub const fn len(self) -> usize {
        if self.flags & FLAG_LEN4 != 0 { 4 } else { 2 }
    }

    /// Return whether [`Self::len`] is zero (always `false` for valid MIPS records).
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.len() == 0
    }

    /// Return the distance in bytes to the next sequential instruction (`2` or `4`).
    #[inline]
    pub const fn advance(self) -> u64 {
        self.len() as u64
    }

    /// Byte offset of the primary opcode within the encoding (always `0` for MIPS).
    #[inline]
    pub const fn opcode_offset(&self) -> usize {
        0
    }

    /// Return the next sequential address, masked to 32 bits on MIPS32.
    #[inline]
    pub fn next_ip(self) -> u64 {
        self.profile().next_ip(self.ip, self.advance())
    }

    /// Return the form ID matching [`Instruction::code`].
    #[inline]
    pub const fn code(self) -> u32 {
        self.code
    }

    /// Return the canonical mnemonic.
    pub fn mnemonic(self) -> &'static str {
        self.to_instruction().mnemonic
    }

    /// Return the structural control-flow class.
    #[inline]
    pub const fn flow(self) -> Flow {
        match self.flags & 7 {
            0 => Flow::Next,
            1 => Flow::Branch,
            2 => Flow::Conditional,
            3 => Flow::Call,
            4 => Flow::Return,
            5 => Flow::Indirect,
            6 => Flow::Trap,
            _ => Flow::Stop,
        }
    }

    /// Return the modifier bitmask matching [`Instruction::modifiers`].
    #[inline]
    pub const fn modifiers(self) -> u64 {
        self.modifiers
    }

    /// Return whether this instruction is available under its profile.
    #[inline]
    pub const fn available(self) -> bool {
        self.flags & FLAG_AVAIL != 0
    }

    /// Return whether this instruction is available under its profile.
    #[inline]
    pub const fn is_available(self) -> bool {
        self.available()
    }

    /// Return the explicit operand count (`0..=5`).
    #[inline]
    pub const fn operand_count(self) -> usize {
        ((self.flags >> FLAG_OPS_SHIFT) & 7) as usize
    }

    /// Return the five-slot owned operand array.
    pub fn operands(&self) -> [Operand<'static>; 5] {
        (*self).to_instruction().operands
    }

    /// Return explicit operand `index`, or [`Operand::None`] when out of range.
    #[inline]
    pub fn operand(&self, index: usize) -> Operand<'static> {
        self.operands().get(index).copied().unwrap_or(Operand::None)
    }

    /// Expand this owned record under `profile`, attaching `source` bytes when
    /// `profile` matches the stored profile and `source` matches [`Self::wire_bytes`].
    pub fn to_instruction_with<'a>(&self, profile: Profile, source: &'a [u8]) -> Instruction<'a> {
        let mut full = self.to_instruction();
        let (wire, exact) = self.wire_bytes();
        if profile == self.profile() && source.len() >= exact && source[..exact] == wire[..exact] {
            full.bytes = &source[..exact];
        } else {
            full.profile = profile;
        }
        full
    }

    /// Compute ordinary instruction effects under the stored profile.
    #[inline]
    pub fn effects(&self) -> Effects {
        effects_inst(self)
    }

    /// Return the stored raw/encoded wire bytes (zero-padded beyond `len`) and length (`2` or `4`).
    #[inline]
    pub const fn wire_bytes(self) -> ([u8; 4], usize) {
        (self.wire, self.len())
    }
}

impl varcha_core::PackedRecord for Inst {
    const TARGET: varcha_core::Target = varcha_core::Target::Mips;

    #[inline]
    fn from_instruction(inst: &Instruction<'_>) -> Result<Self> {
        Self::from_instruction(inst)
    }

    #[inline]
    fn ip(&self) -> u64 {
        (*self).ip()
    }

    #[inline]
    fn len(&self) -> usize {
        (*self).len()
    }

    #[inline]
    fn advance(&self) -> u64 {
        (*self).advance()
    }

    #[inline]
    fn next_ip(&self) -> u64 {
        (*self).next_ip()
    }

    #[inline]
    fn code(&self) -> u32 {
        (*self).code()
    }

    #[inline]
    fn modifiers(&self) -> u64 {
        (*self).modifiers()
    }

    #[inline]
    fn flow(&self) -> Flow {
        (*self).flow()
    }

    #[inline]
    fn is_available(&self) -> bool {
        (*self).is_available()
    }

    #[inline]
    fn mnemonic(&self) -> &'static str {
        (*self).mnemonic()
    }

    #[inline]
    fn operand_count(&self) -> usize {
        (*self).operand_count()
    }

    #[inline]
    fn operand(&self, index: usize) -> Operand<'_> {
        Inst::operand(self, index)
    }

    #[inline]
    fn operands(&self) -> [Operand<'_>; 5] {
        (*self).operands()
    }

    #[inline]
    fn to_instruction<'a>(&self, profile: Profile, source: &'a [u8]) -> Instruction<'a> {
        self.to_instruction_with(profile, source)
    }

    #[inline]
    fn effects(&self, profile: Profile) -> Result<Effects> {
        if profile != (*self).profile() {
            return Err(Error::Profile);
        }
        Ok(effects_inst(self))
    }

    #[cfg(feature = "format")]
    #[inline]
    fn format_record(
        &self,
        profile: Profile,
        source: &[u8],
        syntax: Syntax,
        out: &mut dyn core::fmt::Write,
    ) -> core::fmt::Result {
        if profile != (*self).profile() {
            return Err(core::fmt::Error);
        }
        let _ = source;
        format_inst(self, syntax, out)
    }
}

#[cfg(feature = "encode")]
impl varcha_core::EncodeRecord for Inst {
    #[inline]
    fn encode_record(&self, profile: Profile, ip: u64, out: &mut [u8]) -> Result<usize> {
        if profile != (*self).profile() || !self.is_available() {
            return Err(Error::Profile);
        }
        if ip == (*self).ip() {
            encode_inst(self, out)
        } else {
            crate::encode(&(*self).to_instruction(), ip, out)
        }
    }
}

/// Compute [`Effects`] directly from an owned [`Inst`].
pub fn effects_inst(inst: &Inst) -> Effects {
    inst.to_instruction().effects
}

#[cold]
#[inline(never)]
#[cfg(feature = "format")]
fn format_inst_fallback(
    inst: &Inst,
    syntax: Syntax,
    out: &mut dyn core::fmt::Write,
) -> core::fmt::Result {
    let profile = inst.profile();
    let len = inst.len();
    let (dec, _) = decode_checked(profile, &inst.wire[..len], inst.ip, inst.state(), true)
        .expect("validated MIPS Inst");
    crate::format(&dec, syntax, out)
}

/// Format an owned [`Inst`] using `syntax`.
#[cfg(feature = "format")]
#[inline]
pub fn format_inst(
    inst: &Inst,
    syntax: Syntax,
    out: &mut dyn core::fmt::Write,
) -> core::fmt::Result {
    let slot = inst.profile_slot;
    if syntax == Syntax::Default && slot & crate::SUBISA_PACKED_MASK == 0 {
        let w = if slot & 1 != 0 {
            u32::from_be_bytes(inst.wire)
        } else {
            u32::from_le_bytes(inst.wire)
        };
        let r6 = slot & 2 != 0;
        let wide = slot & (1 << 18) != 0;
        let mut buf = crate::StdBuf::new();
        if crate::format_standard_fast_raw(r6, wide, inst.ip, w, &mut buf) {
            return out.write_str(buf.as_str());
        }
    }
    format_inst_fallback(inst, syntax, out)
}

/// Encode an owned [`Inst`] into `out` at its stored address, returning bytes written (`2` or `4`).
#[cfg(feature = "encode")]
pub fn encode_inst(inst: &Inst, out: &mut [u8]) -> Result<usize> {
    if !inst.is_available() {
        return Err(Error::Profile);
    }
    crate::encode(&inst.to_instruction(), inst.ip, out)
}
