//! Owned 32-byte Lua and LuaJIT instruction records.
//!
//! [`Inst`] packs any instruction across all six dialects without borrowing
//! source bytes: the primary 32-bit word (with unused modifier bits intact),
//! either a full 64-bit branch target, a 32-bit companion payload word
//! (`LOADKX`, extended `SETLIST`, Lua 5.4 `NEWTABLE`), or up to four Lua 5.1
//! `CLOSURE` capture binding words.
use crate::{
    BIG_ENDIAN, Dialect, Extra, Field, Form, Kind, RAW_WORDS, TAG_AVAILABLE, TAG_BIG_ENDIAN,
    TAG_RAW_WORDS, annotate, companion, companion_operand, dialect, dialect_from_tag, flow_of,
    form_has_target, layout, place_field, profile_from_tag, profile_tag, unpack, unpack_fields,
};
#[cfg(feature = "encode")]
use varcha_core::EncodeRecord;
#[cfg(feature = "format")]
use varcha_core::Syntax;
use varcha_core::{
    Effects, Error, Flow, Instruction, Operand, PackedRecord, Profile, Result, Target,
};

/// Maximum number of Lua 5.1 `CLOSURE` capture binding words stored inline.
pub(crate) const MAX_INLINE_CAPTURES: usize = 4;

/// An owned 32-byte record for a PUC Lua or LuaJIT instruction.
///
/// Stores the primary word in logical host byte order together with either:
/// - a full 64-bit absolute branch target (in `tail[0..2]`, with the encoded
///   displacement bits cleared in `primary`),
/// - a 32-bit companion payload word (`tail[0]`), or
/// - up to four 32-bit Lua 5.1 `CLOSURE` capture binding words
///   (`tail[0..extra_words]`).
///
/// A grouped Lua 5.1 `CLOSURE` with more than four capture binding words
/// returns [`Error::Unsupported`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Inst {
    ip: u64,
    primary: u32,
    tail: [u32; MAX_INLINE_CAPTURES],
    // Bits 0..3: dialect tag (0..=5).
    // Bit 4: BIG_ENDIAN.
    // Bit 5: RAW_WORDS.
    // Bit 6: available (always 1).
    // Bit 7: reserved (always 0).
    tag: u8,
    flow: Flow,
    // 0 for constructed/detached records; otherwise exact encoded byte length.
    len: u8,
    // 0 for ordinary/branch/0-capture closure; 1 for companion; 1..=4 for 5.1 closure captures.
    extra_words: u8,
}

const _: () = assert!(core::mem::size_of::<Inst>() == 32);

fn target_field_mask(d: Dialect, form: &Form) -> Option<u32> {
    for (field, kind) in layout(d, form.shape).into_iter().zip(form.fields) {
        if matches!(
            kind,
            Kind::Relative | Kind::Forward | Kind::Backward | Kind::SkipLoop
        ) {
            return Some(field.mask() << field.0);
        }
    }
    None
}

fn target_of(tail: [u32; MAX_INLINE_CAPTURES]) -> u64 {
    u64::from(tail[0]) | (u64::from(tail[1]) << 32)
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn pack_target_decoded(
    d: Dialect,
    tag: u8,
    ip: u64,
    word: u32,
    form: &Form,
    byte_len: usize,
) -> Result<Inst> {
    let mut primary = word;
    let mut tail = [0u32; MAX_INLINE_CAPTURES];
    if let Some(mask) = target_field_mask(d, form) {
        let mut target = 0u64;
        for (field, kind) in layout(d, form.shape).into_iter().zip(form.fields) {
            if matches!(
                kind,
                Kind::Relative | Kind::Forward | Kind::Backward | Kind::SkipLoop
            ) && let Operand::Target(t) = crate::to_operand(d, word, ip, kind, field)
            {
                target = t;
            }
        }
        primary &= !mask;
        tail[0] = target as u32;
        tail[1] = (target >> 32) as u32;
    }
    let len = u8::try_from(byte_len).map_err(|_| Error::Overflow)?;
    Ok(Inst {
        ip,
        primary,
        tail,
        tag: tag | TAG_AVAILABLE,
        flow: flow_of(d, form, word),
        len,
        extra_words: 0,
    })
}

#[allow(clippy::too_many_arguments)]
#[inline(always)]
pub(crate) fn pack_decoded(
    d: Dialect,
    tag: u8,
    ip: u64,
    word: u32,
    form: &Form,
    extra: Extra,
    payload: u32,
    byte_len: usize,
    _op: u8,
) -> Result<Inst> {
    if form_has_target(form) {
        return pack_target_decoded(d, tag, ip, word, form, byte_len);
    }
    if byte_len > u8::MAX as usize {
        return Err(Error::Overflow);
    }
    let has_extra = extra != Extra::None;
    Ok(Inst {
        ip,
        primary: word,
        tail: [if has_extra { payload } else { 0 }, 0, 0, 0],
        tag: tag | TAG_AVAILABLE,
        flow: flow_of(d, form, word),
        len: byte_len as u8,
        extra_words: u8::from(has_extra),
    })
}

pub(crate) fn pack_closure(
    tag: u8,
    ip: u64,
    word: u32,
    form: &Form,
    tail: [u32; MAX_INLINE_CAPTURES],
    extra_words: u8,
    len: u8,
) -> Inst {
    Inst {
        ip,
        primary: word,
        tail,
        tag: tag | TAG_AVAILABLE,
        flow: flow_of(Dialect::Lua51, form, word),
        len,
        extra_words,
    }
}

fn validate_closure_word(profile: Profile, word: u32) -> Result<()> {
    let raw = if profile.options & BIG_ENDIAN != 0 {
        word.to_be_bytes()
    } else {
        word.to_le_bytes()
    };
    crate::chunk::Capture::from_word(profile, &raw).map(|_| ())
}

fn reconstruct<'a>(
    inst: &Inst,
    profile: Profile,
    source: &'a [u8],
    captures: Option<&'a [u8]>,
) -> Instruction<'a> {
    let d = inst.dialect();
    let op = inst.opcode();
    let form = d.form(op).expect("validated Lua Inst form");
    let mut i = Instruction::new(profile, inst.ip, &[], d.form_id(op), form.name);
    let slot = unpack_fields(&mut i, d, form, inst.primary);
    if form_has_target(form) {
        let target = target_of(inst.tail);
        for (field_slot, kind) in form
            .fields
            .iter()
            .filter(|&&k| k != Kind::Unused)
            .enumerate()
        {
            if matches!(
                kind,
                Kind::Relative | Kind::Forward | Kind::Backward | Kind::SkipLoop
            ) {
                i.operands[field_slot] = Operand::Target(target);
            }
        }
    } else if inst.extra_words != 0 {
        let raw = profile.options & RAW_WORDS != 0;
        let extra = if raw {
            Extra::None
        } else {
            companion(d, op, inst.primary)
        };
        if extra != Extra::None {
            i.operands[slot] =
                companion_operand(d, extra, inst.tail[0]).expect("validated Lua Inst companion");
        } else if d == Dialect::Lua51
            && op == 36
            && !raw
            && let Some(bindings) = captures
        {
            i.operands[slot] = Operand::Bytes(bindings);
        }
    }
    i.advance = inst.advance();
    if inst.len != 0 && source.len() >= inst.len as usize {
        i.bytes = &source[..inst.len as usize];
    }
    annotate(&mut i, d, form);
    if d == Dialect::Lua51 && op == 36 && profile.options & RAW_WORDS == 0 && inst.extra_words > 0 {
        i.effects.reads |= 4;
    }
    i
}

impl Inst {
    /// Validate and pack an [`Instruction`] into an owned 32-byte record.
    ///
    /// Works without the `encode` feature. Branch targets are stored as full
    /// 64-bit addresses so unplaced instructions validate independently of `ip`;
    /// [`encode_inst`] checks target alignment and range at placement time.
    ///
    /// Returns [`Error::Profile`] if `i.available` is `false` or `i.profile`
    /// is invalid, and [`Error::Unsupported`] for a grouped Lua 5.1 `CLOSURE`
    /// with more than four capture binding words.
    pub fn from_instruction(i: &Instruction<'_>) -> Result<Self> {
        if !i.available {
            return Err(Error::Profile);
        }
        let d = dialect(i.profile)?;
        let op = i.code as u8;
        if i.code != d.form_id(op) {
            return Err(Error::Invalid);
        }
        let form = d.form(op).ok_or(Error::Invalid)?;
        let mut primary = u32::from(op);
        let mut used = Field(0, d.opcode_bits()).mask();
        let mut slot = 0usize;
        let mut target = None;
        for (field, kind) in layout(d, form.shape).into_iter().zip(form.fields) {
            if kind == Kind::Unused {
                continue;
            }
            if matches!(
                kind,
                Kind::Relative | Kind::Forward | Kind::Backward | Kind::SkipLoop
            ) {
                let Operand::Target(t) = i.operands[slot] else {
                    return Err(Error::Operand);
                };
                target = Some(t);
            } else {
                primary |= place_field(d, i.ip, field, kind, i.operands[slot])?;
            }
            slot += 1;
            used |= field.mask() << field.0;
            if d == Dialect::Lua54 && kind == Kind::Rk {
                used |= 0x8000;
            }
        }
        let unused = u32::try_from(i.modifiers).map_err(|_| Error::Operand)?;
        if unused & used != 0 {
            return Err(Error::Operand);
        }
        primary |= unused;
        let raw = i.profile.options & RAW_WORDS != 0;
        let extra = if raw {
            Extra::None
        } else {
            if d.extra_code() == Some(op) {
                return Err(Error::Context);
            }
            companion(d, op, primary)
        };
        let mut tail = [0u32; MAX_INLINE_CAPTURES];
        let mut extra_words = 0u8;
        if let Some(t) = target {
            tail[0] = t as u32;
            tail[1] = (t >> 32) as u32;
        } else if extra != Extra::None {
            let n = match (extra, i.operands[slot]) {
                (Extra::Raw | Extra::Ax, Operand::Imm(n)) => {
                    u32::try_from(n).map_err(|_| Error::Range)?
                }
                (Extra::Constant, Operand::Index(n)) => n,
                _ => return Err(Error::Operand),
            };
            tail[0] = if extra == Extra::Raw {
                n
            } else {
                if n > u32::MAX >> d.opcode_bits() {
                    return Err(Error::Range);
                }
                (n << d.opcode_bits()) | u32::from(d.extra_code().ok_or(Error::Profile)?)
            };
            extra_words = 1;
            slot += 1;
        } else if d == Dialect::Lua51
            && op == 36
            && !raw
            && let Operand::Bytes(bindings) = i.operands[slot]
        {
            if bindings.is_empty()
                || !bindings.len().is_multiple_of(4)
                || bindings.len() > 255 * 4
                || i.operands[slot + 1..].iter().any(|o| *o != Operand::None)
            {
                return Err(Error::Operand);
            }
            for binding in bindings.as_chunks::<4>().0 {
                crate::chunk::Capture::from_word(i.profile, binding)?;
            }
            let count = bindings.len() / 4;
            if count > MAX_INLINE_CAPTURES {
                return Err(Error::Unsupported);
            }
            for (dst, src) in tail.iter_mut().zip(bindings.as_chunks::<4>().0) {
                *dst = unpack(i.profile, src);
            }
            extra_words = count as u8;
            slot += 1;
        }
        if i.operands[slot..].iter().any(|o| *o != Operand::None) {
            return Err(Error::Operand);
        }
        let exact_len = 4 * (1 + usize::from(extra_words));
        let len = if !i.bytes.is_empty()
            && i.bytes.len() == i.advance as usize
            && i.bytes.len() == exact_len
        {
            exact_len as u8
        } else {
            0
        };
        Ok(Self {
            ip: i.ip,
            primary,
            tail,
            tag: profile_tag(i.profile, d) | TAG_AVAILABLE,
            flow: flow_of(d, form, primary),
            len,
            extra_words,
        })
    }

    /// Pack this record into four `u64` words for storage or FFI exchange.
    /// [`Self::from_bits`] validates every bit and restores it.
    pub const fn to_bits(&self) -> [u64; 4] {
        [
            self.ip,
            self.primary as u64 | ((self.tail[0] as u64) << 32),
            self.tail[1] as u64 | ((self.tail[2] as u64) << 32),
            self.tail[3] as u64
                | ((self.tag as u64) << 32)
                | ((self.flow as u64) << 40)
                | ((self.len as u64) << 48)
                | ((self.extra_words as u64) << 56),
        ]
    }

    /// Validate and restore a record produced by [`Self::to_bits`].
    ///
    /// Returns `None` if any reserved bit is set or any field violates the Lua
    /// dialect, opcode, companion, capture, flow, or length invariants. Works
    /// without the `encode` feature.
    pub fn from_bits(words: [u64; 4]) -> Option<Self> {
        let ip = words[0];
        let primary = words[1] as u32;
        let tail = [
            (words[1] >> 32) as u32,
            words[2] as u32,
            (words[2] >> 32) as u32,
            words[3] as u32,
        ];
        let tag = (words[3] >> 32) as u8;
        let flow_byte = (words[3] >> 40) as u8;
        let len = (words[3] >> 48) as u8;
        let extra_words = (words[3] >> 56) as u8;
        if tag & TAG_AVAILABLE == 0 || tag & 0x80 != 0 {
            return None;
        }
        let base_tag = tag & !TAG_AVAILABLE;
        let d = dialect_from_tag(base_tag)?;
        let profile = profile_from_tag(base_tag)?;
        let mask = (1u32 << d.opcode_bits()) - 1;
        let op = (primary & mask) as u8;
        let form = d.form(op)?;
        let raw = tag & TAG_RAW_WORDS != 0;
        if !raw && d.extra_code() == Some(op) {
            return None;
        }
        let flow = flow_of(d, form, primary);
        if flow as u8 != flow_byte {
            return None;
        }
        let extra = if raw {
            Extra::None
        } else {
            companion(d, op, primary)
        };
        if let Some(target_mask) = target_field_mask(d, form) {
            if (primary & target_mask) != 0
                || extra != Extra::None
                || extra_words != 0
                || tail[2] != 0
                || tail[3] != 0
            {
                return None;
            }
        } else if extra != Extra::None {
            if extra_words != 1 || tail[1] != 0 || tail[2] != 0 || tail[3] != 0 {
                return None;
            }
            if extra != Extra::Raw && Some((tail[0] & mask) as u8) != d.extra_code() {
                return None;
            }
        } else if d == Dialect::Lua51 && op == 36 && !raw {
            if usize::from(extra_words) > MAX_INLINE_CAPTURES {
                return None;
            }
            for &word in &tail[..usize::from(extra_words)] {
                validate_closure_word(profile, word).ok()?;
            }
            if tail[usize::from(extra_words)..].iter().any(|&w| w != 0) {
                return None;
            }
        } else if extra_words != 0 || tail != [0; MAX_INLINE_CAPTURES] {
            return None;
        }
        let exact_len = 4 * (1 + extra_words);
        if len != 0 && len != exact_len {
            return None;
        }
        Some(Self {
            ip,
            primary,
            tail,
            tag,
            flow,
            len,
            extra_words,
        })
    }

    /// Return the instruction address.
    #[inline]
    pub const fn ip(&self) -> u64 {
        self.ip
    }

    /// Return the original encoded byte length, or `0` for constructed or detached records.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Return whether [`Self::len`] is zero (constructed or detached record).
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Return the exact encoded byte length of this instruction (`4`, `8`, `12`, `16`, or `20`).
    #[inline]
    pub const fn advance(&self) -> u64 {
        4 * (1 + self.extra_words as u64)
    }

    /// Return the address immediately following this instruction (wrapping at 64 bits).
    #[inline]
    pub const fn next_ip(&self) -> u64 {
        self.ip.wrapping_add(self.advance())
    }

    /// Return the number of explicit operands, including any grouped companion
    /// payload or inline Lua 5.1 `CLOSURE` capture slice.
    #[inline]
    pub fn operand_count(&self) -> usize {
        let d = self.dialect();
        let op = self.opcode();
        let form = d.form(op).expect("validated Lua Inst form");
        let base = form.fields.iter().filter(|&&k| k != Kind::Unused).count();
        base + usize::from(self.extra_words != 0)
    }

    /// Return the dialect-scoped form ID `(mode << 8) | opcode`.
    #[inline]
    pub fn code(&self) -> u32 {
        self.dialect().form_id(self.opcode())
    }

    /// Return the raw opcode number within [`Self::dialect`].
    #[inline]
    pub fn opcode(&self) -> u8 {
        let mask = (1u32 << self.dialect().opcode_bits()) - 1;
        (self.primary & mask) as u8
    }

    /// Return the semantically unused modifier bits from the primary word.
    #[inline]
    pub fn modifiers(&self) -> u64 {
        let d = self.dialect();
        let form = d.form(self.opcode()).expect("validated Lua Inst form");
        let mut used = Field(0, d.opcode_bits()).mask();
        for (field, kind) in layout(d, form.shape).into_iter().zip(form.fields) {
            if kind == Kind::Unused {
                continue;
            }
            used |= field.mask() << field.0;
            if d == Dialect::Lua54 && kind == Kind::Rk {
                used |= 0x8000;
            }
        }
        u64::from(self.primary & !used)
    }

    /// Return the structural control-flow class.
    #[inline]
    pub const fn flow(&self) -> Flow {
        self.flow
    }

    /// Return whether this instruction is available under its profile.
    #[inline]
    pub const fn is_available(&self) -> bool {
        self.tag & TAG_AVAILABLE != 0
    }

    /// Return the byte offset of the opcode word (always `0` for Lua).
    #[inline]
    pub const fn opcode_offset(&self) -> usize {
        0
    }

    /// Return the instruction's dialect.
    #[inline]
    pub fn dialect(&self) -> Dialect {
        dialect_from_tag(self.tag & !TAG_AVAILABLE).expect("validated Lua Inst dialect")
    }

    /// Return the instruction's profile.
    #[inline]
    pub fn profile(&self) -> Profile {
        profile_from_tag(self.tag & !TAG_AVAILABLE).expect("validated Lua Inst profile")
    }

    /// Return the mnemonic for this instruction's dialect and opcode.
    #[inline]
    pub fn mnemonic(&self) -> &'static str {
        self.dialect()
            .form(self.opcode())
            .map_or("", |form| form.name)
    }

    /// Return the inline companion payload word for grouped `LOADKX`, extended
    /// `SETLIST`, or Lua 5.4 `NEWTABLE` instructions.
    #[inline]
    pub fn companion_word(&self) -> Option<u32> {
        let d = self.dialect();
        let op = self.opcode();
        if self.tag & TAG_RAW_WORDS != 0 {
            return None;
        }
        if companion(d, op, self.primary) != Extra::None && self.extra_words == 1 {
            Some(self.tail[0])
        } else {
            None
        }
    }

    /// Return the inline Lua 5.1 `CLOSURE` capture binding words in logical
    /// byte order (empty for all other instructions and 0-capture closures).
    #[inline]
    pub fn capture_words(&self) -> &[u32] {
        if self.dialect() == Dialect::Lua51
            && self.opcode() == 36
            && self.tag & TAG_RAW_WORDS == 0
            && self.extra_words != 0
        {
            &self.tail[..usize::from(self.extra_words)]
        } else {
            &[]
        }
    }

    /// Encode inline Lua 5.1 `CLOSURE` capture binding words in the profile's
    /// byte order into `out`, returning the number of bytes written (`0..=16`).
    pub fn capture_bytes(&self, out: &mut [u8; 16]) -> usize {
        let words = self.capture_words();
        let big = self.tag & TAG_BIG_ENDIAN != 0;
        for (i, &w) in words.iter().enumerate() {
            let encoded = if big {
                w.to_be_bytes()
            } else {
                w.to_le_bytes()
            };
            out[i * 4..(i + 1) * 4].copy_from_slice(&encoded);
        }
        words.len() * 4
    }

    /// Return scalar operand slot `n` without borrowing source bytes.
    ///
    /// For grouped Lua 5.1 `CLOSURE` capture bindings (`Operand::Bytes`), use
    /// [`Self::capture_words`], [`Self::capture_bytes`], or [`Self::to_instruction`].
    pub fn operand(&self, n: usize) -> Operand<'static> {
        if n >= 5 {
            return Operand::None;
        }
        self.operands()[n]
    }

    /// Return the five-slot owned operand array.
    ///
    /// Grouped Lua 5.1 `CLOSURE` capture bindings cannot be returned as
    /// `Operand<'static>::Bytes`; slot `2` is [`Operand::None`] there. Use
    /// [`Self::capture_words`], [`Self::capture_bytes`], or [`Self::to_instruction`].
    pub fn operands(&self) -> [Operand<'static>; 5] {
        reconstruct(self, self.profile(), &[], None).operands
    }

    /// Return explicit field read/write effects matching [`crate::decode`].
    #[inline]
    pub fn effects(&self) -> Effects {
        effects_inst(self)
    }

    /// Expand this owned record into an [`Instruction`] with empty replay bytes.
    pub fn expand(&self) -> Instruction<'static> {
        self.to_instruction(self.profile(), &[])
    }

    /// Expand this owned record into an [`Instruction`] borrowing `source`.
    ///
    /// When `self` is a grouped Lua 5.1 `CLOSURE` and `source` covers the
    /// capture binding bytes past the primary word, `operands[2]` is populated
    /// with `Operand::Bytes(&source[4..4 + captures * 4])`. When `self.len()`
    /// is nonzero and `source` covers it, `bytes` is attached.
    pub fn to_instruction<'a>(&self, profile: Profile, source: &'a [u8]) -> Instruction<'a> {
        let cap_len = self.capture_words().len() * 4;
        let captures = if cap_len != 0 && source.len() >= 4 + cap_len {
            Some(&source[4..4 + cap_len])
        } else {
            None
        };
        reconstruct(self, profile, source, captures)
    }
}

impl PackedRecord for Inst {
    const TARGET: Target = Target::Lua;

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
    fn advance(&self) -> u64 {
        self.advance()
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
    fn effects(&self, profile: Profile) -> Result<Effects> {
        if profile != self.profile() {
            return Err(Error::Profile);
        }
        Ok(self.effects())
    }

    #[cfg(feature = "format")]
    #[inline]
    fn format_record(
        &self,
        profile: Profile,
        _source: &[u8],
        syntax: Syntax,
        out: &mut dyn core::fmt::Write,
    ) -> core::fmt::Result {
        if profile != self.profile() || syntax != Syntax::Default {
            return Err(core::fmt::Error);
        }
        format_inst(self, out)
    }
}

#[cfg(feature = "encode")]
impl EncodeRecord for Inst {
    #[inline]
    fn encode_record(&self, profile: Profile, ip: u64, out: &mut [u8]) -> Result<usize> {
        if profile != self.profile() || !self.is_available() {
            return Err(Error::Profile);
        }
        encode_inst(self, ip, out)
    }
}

/// Return explicit field read/write effects for an owned [`Inst`].
///
/// Matches [`Instruction::effects`] produced by [`crate::decode`] and
/// `chunk::Prototype::instruction` without borrowing source bytes.
pub fn effects_inst(inst: &Inst) -> Effects {
    reconstruct(inst, inst.profile(), &[], None).effects
}

/// Format an owned [`Inst`] directly from its packed fields without source bytes.
#[cfg(feature = "format")]
pub fn format_inst(inst: &Inst, out: &mut dyn core::fmt::Write) -> core::fmt::Result {
    let mut buf = crate::StackBuf::<160>::new(out);
    let d = inst.dialect();
    let op = inst.opcode();
    let form = d.form(op).ok_or(core::fmt::Error)?;
    buf.push_str(form.name)?;
    let mut slot = 0usize;
    let mut has_target = false;
    for (field, kind) in layout(d, form.shape).into_iter().zip(form.fields) {
        if kind == Kind::Unused {
            continue;
        }
        buf.push_str(if slot == 0 { " " } else { ", " })?;
        match kind {
            Kind::Relative | Kind::Forward | Kind::Backward | Kind::SkipLoop => {
                has_target = true;
                buf.push_u64_hex(target_of(inst.tail))?;
            }
            Kind::Destination | Kind::Register | Kind::InOut => {
                buf.push_byte(b'R')?;
                buf.push_u64_dec(u64::from(field.get(inst.primary)))?;
            }
            Kind::Upvalue | Kind::SetUpvalue => {
                buf.push_byte(b'U')?;
                buf.push_u64_dec(u64::from(field.get(inst.primary)))?;
            }
            Kind::Prototype => {
                buf.push_byte(b'P')?;
                buf.push_u64_dec(u64::from(field.get(inst.primary)))?;
            }
            Kind::Constant => {
                buf.push_byte(b'K')?;
                buf.push_u64_dec(u64::from(field.get(inst.primary)))?;
            }
            Kind::Literal => {
                buf.push_u64_dec(u64::from(field.get(inst.primary)))?;
            }
            Kind::Signed => {
                let n = field.get(inst.primary);
                let v = if d.jit() {
                    n as i16 as i64
                } else {
                    n as i64 - field.bias()
                };
                buf.push_i64_dec(v)?;
            }
            Kind::Rk => {
                let n = field.get(inst.primary);
                if d == Dialect::Lua54 && (inst.primary & 0x8000) != 0 {
                    buf.push_byte(b'K')?;
                    buf.push_u64_dec(u64::from(n))?;
                } else if n >= 256 {
                    buf.push_byte(b'K')?;
                    buf.push_u64_dec(u64::from(n - 256))?;
                } else {
                    buf.push_byte(b'R')?;
                    buf.push_u64_dec(u64::from(n))?;
                }
            }
            Kind::Unused => unreachable!(),
        }
        slot += 1;
    }
    if !has_target && inst.extra_words != 0 {
        let raw = inst.tag & TAG_RAW_WORDS != 0;
        let extra = if raw {
            Extra::None
        } else {
            companion(d, op, inst.primary)
        };
        if extra != Extra::None {
            buf.push_str(if slot == 0 { " " } else { ", " })?;
            match companion_operand(d, extra, inst.tail[0]).map_err(|_| core::fmt::Error)? {
                Operand::Index(n) => {
                    buf.push_byte(b'K')?;
                    buf.push_u64_dec(u64::from(n))?;
                }
                Operand::Imm(n) => buf.push_u64_dec(n)?,
                _ => return Err(core::fmt::Error),
            }
        } else if d == Dialect::Lua51 && op == 36 && !raw {
            buf.push_str(if slot == 0 { " " } else { ", " })?;
            buf.push_byte(b'[')?;
            let big = inst.tag & TAG_BIG_ENDIAN != 0;
            let profile = inst.profile();
            for (n, &w) in inst.tail[..usize::from(inst.extra_words)]
                .iter()
                .enumerate()
            {
                if n > 0 {
                    buf.push_str(", ")?;
                }
                let raw_bytes = if big {
                    w.to_be_bytes()
                } else {
                    w.to_le_bytes()
                };
                let capture = crate::chunk::Capture::from_word(profile, &raw_bytes)
                    .map_err(|_| core::fmt::Error)?;
                buf.push_byte(if capture.in_stack { b'R' } else { b'U' })?;
                buf.push_u64_dec(u64::from(capture.index))?;
            }
            buf.push_byte(b']')?;
        }
    }
    buf.finish()
}

/// Encode an owned [`Inst`] at address `ip` directly from its packed fields.
///
/// Returns [`Error::Capacity`] with the required byte count when `out` is too
/// small, [`Error::Alignment`] when a branch target is not 4-byte aligned from
/// `ip`, and [`Error::Range`] when a branch target is unreachable from `ip`.
#[cfg(feature = "encode")]
pub fn encode_inst(inst: &Inst, ip: u64, out: &mut [u8]) -> Result<usize> {
    let mut cap_buf = [0u8; 16];
    let cap_len = inst.capture_bytes(&mut cap_buf);
    let captures = (cap_len != 0).then_some(&cap_buf[..cap_len]);
    let expanded = reconstruct(inst, inst.profile(), &[], captures);
    crate::encode(&expanded, ip, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CompactDecoder;

    #[test]
    fn decode_inst_matches_from_instruction_across_forms_psv() {
        let text = include_str!("../FORMS.psv");
        let mut checked = 0usize;
        for line in text.lines().skip(1) {
            let mut parts = line.split('|');
            let (Some(mode_s), Some(_id_s), Some(hex), Some(_name)) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let mode: u32 = mode_s.parse().unwrap();
            let raw_le: [u8; 8] = parse_hex_8(hex);
            let len = hex.len() / 2;
            let raw = &raw_le[..len];
            for opts in [0u64, RAW_WORDS, BIG_ENDIAN, RAW_WORDS | BIG_ENDIAN] {
                let p = Profile::new(Target::Lua, mode).with_options(opts);
                let mut bytes = [0u8; 8];
                if opts & BIG_ENDIAN != 0 {
                    for chunk in 0..len / 4 {
                        let b = &raw[chunk * 4..chunk * 4 + 4];
                        bytes[chunk * 4..chunk * 4 + 4].copy_from_slice(&[b[3], b[2], b[1], b[0]]);
                    }
                } else {
                    bytes[..len].copy_from_slice(raw);
                }
                let dec = CompactDecoder::new(p).unwrap();
                let a = dec.decode_inst(&bytes[..len], 0x100, true);
                let b = crate::decode(p, &bytes[..len], 0x100, varcha_core::State::default(), true)
                    .and_then(|(i, _)| Inst::from_instruction(&i));
                assert_eq!(a, b, "mode={mode} opts={opts:#x} hex={hex}");
                checked += 1;
            }
        }
        assert_eq!(checked, 409 * 4);
    }

    fn parse_hex_8(hex: &str) -> [u8; 8] {
        let mut out = [0u8; 8];
        for (i, pair) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let s = core::str::from_utf8(pair).unwrap();
            out[i] = u8::from_str_radix(s, 16).unwrap();
        }
        out
    }
}
