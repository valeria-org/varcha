#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! PUC Lua and LuaJIT bytecode words. Positions and branch targets are byte addresses.
pub mod arithmetic;
pub mod chunk;
pub mod compact;
pub mod inst;
pub mod jit;
pub mod pairs;
pub use compact::{CompactDecoder, CompactInstruction};
#[cfg(feature = "encode")]
pub use inst::encode_inst;
#[cfg(feature = "format")]
pub use inst::format_inst;
pub use inst::{Inst, effects_inst};
/// Compatibility entry point for callers that require a Lua 5.4 chunk.
pub mod chunk54 {
    #[cfg(feature = "encode")]
    pub use crate::chunk::DebugPolicy;
    pub use crate::chunk::{Constant, MAX_DEPTH, Prototype};

    /// Validated borrowed view of a Lua 5.4 binary chunk.
    #[derive(Clone, Copy, Debug)]
    pub struct Chunk<'a>(crate::chunk::Chunk<'a>);

    impl<'a> Chunk<'a> {
        /// Parse one complete Lua 5.4 binary chunk, rejecting other versions with [`varcha_core::Error::Profile`].
        pub fn parse(bytes: &'a [u8]) -> varcha_core::Result<Self> {
            if bytes.get(4).is_some_and(|&version| version != 0x54) {
                return Err(varcha_core::Error::Profile);
            }
            crate::chunk::Chunk::parse(bytes).map(Self)
        }
    }

    impl<'a> core::ops::Deref for Chunk<'a> {
        type Target = crate::chunk::Chunk<'a>;
        fn deref(&self) -> &Self::Target {
            &self.0
        }
    }
}
mod forms;
pub use forms::{Form, Kind, Shape};
#[cfg(feature = "format")]
use varcha_core::Syntax;
use varcha_core::{Error, Flow, Instruction, Operand, Profile, Result, State, Target, require};

/// Supported PUC Lua and LuaJIT bytecode dialects. Discriminants are [`Profile::mode`] values.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Dialect {
    /// PUC Lua 5.1 (6-bit opcode, 38 forms).
    Lua51 = 51,
    /// PUC Lua 5.2 (6-bit opcode, 40 forms).
    Lua52,
    /// PUC Lua 5.3 (6-bit opcode, 47 forms).
    Lua53,
    /// PUC Lua 5.4 (7-bit opcode, 83 forms).
    Lua54,
    /// Classic LuaJIT 2.1 (8-bit opcode, 97 forms).
    Jit21 = 210,
    /// LuaJIT 2.1 with the 7 bit-operation opcodes (8-bit opcode, 104 forms).
    Jit21BitOps,
}
use Dialect::*;
/// All six supported bytecode dialects in canonical order.
pub const DIALECTS: [Dialect; 6] = [Lua51, Lua52, Lua53, Lua54, Jit21, Jit21BitOps];
/// Option flag selecting big-endian 32-bit instruction words.
pub const BIG_ENDIAN: u64 = 1;
/// Decode or encode individual opcode words without reading companion data.
pub const RAW_WORDS: u64 = 2;
/// Default Lua profile (PUC Lua 5.4, little-endian, grouped companions).
pub const DEFAULT: Profile = Lua54.profile();

/// Lua option bits in [`varcha_core::Profile::options`].
///
/// Mirrors `varcha_cil::opt`, `varcha_x86::opt`, and `varcha_arm::opt` so callers
/// can discover accepted option bits without mixing constants across targets.
pub mod opt {
    pub use crate::{BIG_ENDIAN, RAW_WORDS};

    /// The `Profile::options` bits of [`crate::DEFAULT`]: none.
    pub const DEFAULT: u64 = 0;

    /// Every accepted Lua bit of `Profile::options`.
    pub const MASK: u64 = BIG_ENDIAN | RAW_WORDS;
}

pub(crate) const TAG_BIG_ENDIAN: u8 = 1 << 4;
pub(crate) const TAG_RAW_WORDS: u8 = 1 << 5;
pub(crate) const TAG_AVAILABLE: u8 = 1 << 6;

pub(crate) const fn dialect_from_tag(tag: u8) -> Option<Dialect> {
    match tag & 0x0f {
        0 => Some(Lua51),
        1 => Some(Lua52),
        2 => Some(Lua53),
        3 => Some(Lua54),
        4 => Some(Jit21),
        5 => Some(Jit21BitOps),
        _ => None,
    }
}

pub(crate) const fn profile_tag(p: Profile, d: Dialect) -> u8 {
    let base = match d {
        Lua51 => 0,
        Lua52 => 1,
        Lua53 => 2,
        Lua54 => 3,
        Jit21 => 4,
        Jit21BitOps => 5,
    };
    let mut tag = base;
    if p.options & BIG_ENDIAN != 0 {
        tag |= TAG_BIG_ENDIAN;
    }
    if p.options & RAW_WORDS != 0 {
        tag |= TAG_RAW_WORDS;
    }
    tag
}

pub(crate) const fn profile_from_tag(tag: u8) -> Option<Profile> {
    let Some(d) = dialect_from_tag(tag) else {
        return None;
    };
    if tag & !(0x0f | TAG_BIG_ENDIAN | TAG_RAW_WORDS) != 0 {
        return None;
    }
    let mut options = 0u64;
    if tag & TAG_BIG_ENDIAN != 0 {
        options |= BIG_ENDIAN;
    }
    if tag & TAG_RAW_WORDS != 0 {
        options |= RAW_WORDS;
    }
    Some(d.profile().with_options(options))
}

impl Dialect {
    /// Return the default [`Profile`] for this dialect (little-endian, grouped companions).
    pub const fn profile(self) -> Profile {
        Profile::new(Target::Lua, self as u32)
    }
    /// Return the width of the opcode field in bits (`6`, `7`, or `8`).
    pub const fn opcode_bits(self) -> u32 {
        match self {
            Jit21 | Jit21BitOps => 8,
            Lua54 => 7,
            _ => 6,
        }
    }
    /// Return the stable dialect-scoped form ID `(dialect << 8) | opcode`.
    pub const fn form_id(self, byte: u8) -> u32 {
        ((self as u32) << 8) | byte as u32
    }
    /// Look up the static operand descriptor for raw opcode `byte`.
    pub fn form(self, byte: u8) -> Option<&'static Form> {
        forms::lookup(self as u32, byte as u32)
    }
    fn extra_code(self) -> Option<u8> {
        match self {
            Lua52 => Some(39),
            Lua53 => Some(46),
            Lua54 => Some(82),
            _ => None,
        }
    }
    fn jit(self) -> bool {
        matches!(self, Jit21 | Jit21BitOps)
    }
}

/// Validate a Lua or LuaJIT profile independently of any input bytes.
///
/// Returns [`Error::Unsupported`] for any non-Lua target and [`Error::Profile`]
/// for unsupported modes, extensions, or option bits.
pub fn check_profile(profile: Profile) -> Result<()> {
    if profile.target != Target::Lua {
        return Err(Error::Unsupported);
    }
    dialect(profile).map(|_| ())
}

fn dialect(p: Profile) -> Result<Dialect> {
    if p.target != Target::Lua
        || p.extensions != 0
        || p.extensions_1 != 0
        || p.extensions_2 != 0
        || p.options & !opt::MASK != 0
    {
        return Err(Error::Profile);
    }
    match p.mode {
        51 => Ok(Lua51),
        52 => Ok(Lua52),
        53 => Ok(Lua53),
        54 => Ok(Lua54),
        210 => Ok(Jit21),
        211 => Ok(Jit21BitOps),
        _ => Err(Error::Profile),
    }
}
pub(crate) fn unpack(p: Profile, bytes: &[u8]) -> u32 {
    let b = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if p.options & BIG_ENDIAN != 0 {
        u32::from_be_bytes(b)
    } else {
        u32::from_le_bytes(b)
    }
}
#[cfg(feature = "encode")]
fn pack(p: Profile, w: u32) -> [u8; 4] {
    if p.options & BIG_ENDIAN != 0 {
        w.to_be_bytes()
    } else {
        w.to_le_bytes()
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Field(u32, u32);
impl Field {
    pub(crate) fn mask(self) -> u32 {
        (1 << self.1) - 1
    }
    fn get(self, w: u32) -> u32 {
        (w >> self.0) & self.mask()
    }
    fn bias(self) -> i64 {
        (self.mask() / 2) as i64
    }
}
pub(crate) fn layout(d: Dialect, shape: Shape) -> [Field; 4] {
    let bits = d.opcode_bits();
    let a = Field(bits, 8);
    let z = Field(0, 0);
    match shape {
        Shape::Ax => [Field(bits, 32 - bits), z, z, z],
        Shape::Wide => [a, Field(bits + 8, 24 - bits), z, z],
        Shape::Abc if d.jit() => [a, Field(24, 8), Field(16, 8), z],
        Shape::Abc if d == Lua54 => [a, Field(16, 8), Field(24, 8), Field(15, 1)],
        Shape::Abc => [a, Field(23, 9), Field(14, 9), z],
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Extra {
    None,
    Raw,
    Ax,
    Constant,
}
pub(crate) fn companion(d: Dialect, op: u8, word: u32) -> Extra {
    match (d, op) {
        (Lua51, 34) if Field(14, 9).get(word) == 0 => Extra::Raw,
        (Lua52, 2) | (Lua53, 2) | (Lua54, 4) => Extra::Constant,
        (Lua52, 36) | (Lua53, 43) if Field(14, 9).get(word) == 0 => Extra::Ax,
        (Lua54, 19) => Extra::Ax,
        (Lua54, 78) if word & (1 << 15) != 0 => Extra::Ax,
        _ => Extra::None,
    }
}

pub(crate) fn form_has_target(f: &Form) -> bool {
    f.fields.iter().any(|&k| {
        matches!(
            k,
            Kind::Relative | Kind::Forward | Kind::Backward | Kind::SkipLoop
        )
    })
}

pub(crate) fn flow_of(d: Dialect, f: &Form, word: u32) -> Flow {
    if matches!(d, Lua51 | Lua52 | Lua53) && f.name == "LOADBOOL" && Field(14, 9).get(word) != 0 {
        Flow::Branch
    } else {
        f.flow
    }
}

pub(crate) fn companion_operand(
    d: Dialect,
    extra: Extra,
    payload: u32,
) -> Result<Operand<'static>> {
    if extra == Extra::Raw {
        return Ok(Operand::Imm(payload.into()));
    }
    let opcode = Field(0, d.opcode_bits());
    if Some(opcode.get(payload) as u8) != d.extra_code() {
        return Err(Error::Invalid);
    }
    let ax = payload >> d.opcode_bits();
    Ok(if extra == Extra::Constant {
        Operand::Index(ax)
    } else {
        Operand::Imm(ax.into())
    })
}

pub(crate) fn annotate(i: &mut Instruction<'_>, d: Dialect, f: &Form) {
    i.flow = f.flow;
    if matches!(d, Lua51 | Lua52 | Lua53)
        && f.name == "LOADBOOL"
        && i.operands[2] != Operand::Imm(0)
    {
        i.flow = Flow::Branch
    }
    let mut slot = 0;
    for kind in f.fields {
        if kind == Kind::Unused {
            continue;
        }
        if matches!(kind, Kind::Destination | Kind::SetUpvalue | Kind::InOut) {
            i.effects.writes |= 1 << slot;
        }
        if !matches!(kind, Kind::Destination | Kind::SetUpvalue) {
            i.effects.reads |= 1 << slot;
        }
        slot += 1;
    }
    if i.operands[slot] != Operand::None {
        i.effects.reads |= 1 << slot;
    }
}

pub(crate) fn to_operand(
    d: Dialect,
    word: u32,
    ip: u64,
    kind: Kind,
    field: Field,
) -> Operand<'static> {
    use Kind::*;
    let n = field.get(word);
    let offset = |delta: i64| Operand::Target(ip.wrapping_add_signed(4 + delta * 4));
    match kind {
        Unused => Operand::None,
        Destination | Register | InOut => Operand::Reg(n as u16),
        Constant | Prototype | Upvalue | SetUpvalue => Operand::Index(n),
        Literal => Operand::Imm(n.into()),
        Signed if d.jit() => Operand::Signed(n as i16 as i64),
        Signed => Operand::Signed(n as i64 - field.bias()),
        Rk if d == Lua54 && (word & 0x8000) != 0 => Operand::Index(n),
        Rk if n >= 256 => Operand::Index(n - 256),
        Rk => Operand::Reg(n as u16),
        Relative => offset(n as i64 - if d.jit() { 32768 } else { field.bias() }),
        Forward => offset(n.into()),
        Backward => offset(-(n as i64)),
        SkipLoop => offset(n as i64 + 1),
    }
}

pub(crate) fn unpack_fields(i: &mut Instruction<'_>, d: Dialect, f: &Form, w: u32) -> usize {
    let mut used = Field(0, d.opcode_bits()).mask();
    let mut slot = 0;
    for (field, kind) in layout(d, f.shape).into_iter().zip(f.fields) {
        if kind == Kind::Unused {
            continue;
        }
        i.operands[slot] = to_operand(d, w, i.ip, kind, field);
        slot += 1;
        used |= field.mask() << field.0;
        if d == Lua54 && kind == Kind::Rk {
            used |= 0x8000;
        }
    }
    // Preserve only semantically unused bits, never the previous values of live fields.
    i.modifiers = (w & !used).into();
    slot
}

/// Decode one Lua or LuaJIT instruction from `bytes` at byte address `ip`.
///
/// Groups companion words (`LOADKX`, extended `SETLIST`, Lua 5.4 `NEWTABLE`)
/// unless [`RAW_WORDS`] is set in `profile.options`. Standalone streams carry
/// no prototype context, so Lua 5.1 `CLOSURE` decodes as four bytes here; use
/// [`chunk::Prototype::instruction`] or [`CompactDecoder::read_closure`] when
/// the child capture count is known.
pub fn decode(
    profile: Profile,
    bytes: &[u8],
    ip: u64,
    state: State,
    final_input: bool,
) -> Result<(Instruction<'_>, State)> {
    let d = dialect(profile)?;
    require(bytes, 4, final_input)?;
    let w = unpack(profile, bytes);
    let opcode = Field(0, d.opcode_bits());
    let op = opcode.get(w) as u8;
    let f = d.form(op).ok_or(Error::Invalid)?;
    let extra = if profile.options & RAW_WORDS == 0 {
        if d.extra_code() == Some(op) {
            return Err(Error::Context);
        }
        companion(d, op, w)
    } else {
        Extra::None
    };
    let size = if extra == Extra::None { 4 } else { 8 };
    require(bytes, size, final_input)?;
    let mut i = Instruction::new(profile, ip, &bytes[..size], d.form_id(op), f.name);
    let slot = unpack_fields(&mut i, d, f, w);
    if extra != Extra::None {
        let payload = unpack(profile, &bytes[4..]);
        i.operands[slot] = companion_operand(d, extra, payload)?;
    }
    annotate(&mut i, d, f);
    Ok((i, state))
}

/// Which optional execution companion follows a Lua 5.4 arithmetic operation.
pub fn metamethod_companion(i: &Instruction<'_>) -> Option<u8> {
    if i.profile.target != Target::Lua || i.profile.mode != 54 {
        return None;
    }
    match i.code & 255 {
        21 | 32 | 33 => Some(47),
        22..=31 => Some(48),
        34..=45 => Some(46),
        _ => None,
    }
}

pub(crate) fn place_field(
    d: Dialect,
    ip: u64,
    field: Field,
    kind: Kind,
    operand: Operand<'_>,
) -> Result<u32> {
    use Kind::*;
    let n = match (kind, operand) {
        (Destination | Register | InOut, Operand::Reg(n)) => n.into(),
        (Literal, Operand::Imm(n)) => u32::try_from(n).map_err(|_| Error::Range)?,
        (Constant | Prototype | Upvalue | SetUpvalue, Operand::Index(n)) => n,
        (Signed, Operand::Signed(n)) if d.jit() => {
            i16::try_from(n).map_err(|_| Error::Range)? as u16 as u32
        }
        (Signed, Operand::Signed(n)) => {
            u32::try_from(n.checked_add(field.bias()).ok_or(Error::Range)?)
                .map_err(|_| Error::Range)?
        }
        (Rk, Operand::Reg(r)) if r <= 255 => r.into(),
        (Rk, Operand::Index(k)) if k <= 255 && d == Lua54 => return Ok(0x8000 | (k << field.0)),
        (Rk, Operand::Index(k)) if k <= 255 => k + 256,
        (Relative | Forward | Backward | SkipLoop, Operand::Target(target)) => {
            let delta = target.wrapping_sub(ip.wrapping_add(4)) as i64;
            if delta % 4 != 0 {
                return Err(Error::Alignment);
            }
            let words = delta / 4;
            let raw = match kind {
                Relative => words + if d.jit() { 32768 } else { field.bias() },
                Forward => words,
                Backward => -words,
                SkipLoop => words - 1,
                _ => unreachable!(),
            };
            u32::try_from(raw).map_err(|_| Error::Range)?
        }
        _ => return Err(Error::Operand),
    };
    if n > field.mask() {
        return Err(Error::Range);
    }
    Ok(n << field.0)
}

/// Encode `i` at byte address `ip` into `out`, returning the number of bytes written.
#[cfg(feature = "encode")]
pub fn encode(i: &Instruction<'_>, ip: u64, out: &mut [u8]) -> Result<usize> {
    let d = dialect(i.profile)?;
    let op = i.code as u8;
    if i.code != d.form_id(op) {
        return Err(Error::Invalid);
    }
    let f = d.form(op).ok_or(Error::Invalid)?;
    let mut word = u32::from(op);
    let mut used = Field(0, d.opcode_bits()).mask();
    let mut slot = 0;
    for (field, kind) in layout(d, f.shape).into_iter().zip(f.fields) {
        if kind == Kind::Unused {
            continue;
        }
        word |= place_field(d, ip, field, kind, i.operands[slot])?;
        slot += 1;
        used |= field.mask() << field.0;
        if d == Lua54 && kind == Kind::Rk {
            used |= 0x8000;
        }
    }
    let unused = u32::try_from(i.modifiers).map_err(|_| Error::Operand)?;
    if unused & used != 0 {
        return Err(Error::Operand);
    }
    word |= unused;
    let extra = if i.profile.options & RAW_WORDS == 0 {
        if d.extra_code() == Some(op) {
            return Err(Error::Context);
        }
        companion(d, op, word)
    } else {
        Extra::None
    };
    let mut tmp = [0; 8];
    tmp[..4].copy_from_slice(&pack(i.profile, word));
    let mut len = 4;
    if extra != Extra::None {
        let n = match (extra, i.operands[slot]) {
            (Extra::Raw | Extra::Ax, Operand::Imm(n)) => {
                u32::try_from(n).map_err(|_| Error::Range)?
            }
            (Extra::Constant, Operand::Index(n)) => n,
            _ => return Err(Error::Operand),
        };
        let payload = if extra == Extra::Raw {
            n
        } else {
            if n > u32::MAX >> d.opcode_bits() {
                return Err(Error::Range);
            }
            n << d.opcode_bits() | u32::from(d.extra_code().ok_or(Error::Profile)?)
        };
        tmp[4..].copy_from_slice(&pack(i.profile, payload));
        len = 8;
        slot += 1;
    }
    // Only the enclosing Lua 5.1 prototype knows how many binding words
    // follow a CLOSURE. The chunk iterator supplies this borrowed operand.
    if d == Lua51
        && op == 36
        && i.profile.options & RAW_WORDS == 0
        && let Operand::Bytes(bindings) = i.operands[slot]
    {
        if bindings.is_empty()
            || bindings.len() % 4 != 0
            || bindings.len() > 255 * 4
            || i.operands[slot + 1..].iter().any(|o| *o != Operand::None)
        {
            return Err(Error::Operand);
        }
        for binding in bindings.as_chunks::<4>().0 {
            chunk::Capture::from_word(i.profile, binding)?;
        }
        let size = 4 + bindings.len();
        if out.len() < size {
            return Err(Error::Capacity(size));
        }
        out[..4].copy_from_slice(&tmp[..4]);
        out[4..size].copy_from_slice(bindings);
        return Ok(size);
    }
    if i.operands[slot..].iter().any(|o| *o != Operand::None) {
        return Err(Error::Operand);
    }
    varcha_core::emit(out, &tmp[..len])
}

/// Construct and validate an instruction by raw opcode number and operands.
#[cfg(feature = "asm")]
pub fn assemble<'a>(
    profile: Profile,
    opcode: u8,
    operands: &[Operand<'a>],
) -> Result<Instruction<'a>> {
    let d = dialect(profile)?;
    let f = d.form(opcode).ok_or(Error::Invalid)?;
    if operands.len() > 5 || operands.contains(&Operand::None) {
        return Err(Error::Operand);
    }
    let mut i = Instruction::new(profile, 0, &[], d.form_id(opcode), f.name);
    i.operands[..operands.len()].copy_from_slice(operands);
    checked(&i)
}

/// Select and assemble an instruction by dialect profile and ASCII mnemonic.
///
/// Covers all 409 dialect/opcode pairs across [`DIALECTS`]. Matches mnemonics
/// case-insensitively. Returns [`Error::Unsupported`] for non-Lua targets or
/// mnemonics absent from `profile`, and [`Error::Profile`] for invalid modes,
/// extensions, or option bits.
#[cfg(feature = "asm")]
pub fn select<'a>(
    profile: Profile,
    mnemonic: &str,
    operands: &[Operand<'a>],
) -> Result<Instruction<'a>> {
    check_profile(profile)?;
    let d = dialect(profile)?;
    let opcode = (0..forms::count(d as u32))
        .find(|&op| {
            d.form(op)
                .is_some_and(|form| form.name.eq_ignore_ascii_case(mnemonic))
        })
        .ok_or(Error::Unsupported)?;
    assemble(profile, opcode, operands)
}

/// Validate `i` against its effective profile, opcode, operands, modifiers,
/// and companion payload, refresh derived fields, and detach `bytes`.
///
/// Returns [`Error::Profile`] when `i.available` is `false` or the profile is
/// invalid. Direct branch range and alignment are checked at placement by
/// [`encode`] so unplaced instructions validate independently of `ip`.
#[cfg(feature = "encode")]
pub fn exact<'a>(i: &Instruction<'a>) -> Result<Instruction<'a>> {
    let mut rebuilt = checked(i)?;
    rebuilt.bytes = &[];
    Ok(rebuilt)
}

/// Validate effective fields and refresh source-independent metadata. Keep
/// the original span of a decoded record, if present. A branch displacement
/// depends on its final placement and is checked by [encode].
#[cfg(feature = "encode")]
pub fn checked<'a>(i: &Instruction<'a>) -> Result<Instruction<'a>> {
    let d = dialect(i.profile)?;
    if !i.available {
        return Err(Error::Profile);
    }
    let f = d.form(i.code as u8).ok_or(Error::Invalid)?;
    let mut probe = *i;
    for (field, operand) in f
        .fields
        .iter()
        .filter(|&&k| k != Kind::Unused)
        .zip(&mut probe.operands)
    {
        if matches!(operand, Operand::Target(_)) {
            *operand = Operand::Target(if *field == Kind::SkipLoop { 8 } else { 4 });
        }
    }
    let mut result = Instruction::new(i.profile, i.ip, i.bytes, i.code, f.name);
    result.advance = match encode(&probe, 0, &mut []) {
        Err(Error::Capacity(size)) => size as u64,
        result => result? as u64,
    };
    result.operands = i.operands;
    result.modifiers = i.modifiers;
    annotate(&mut result, d, f);
    Ok(result)
}

#[cfg(feature = "format")]
pub(crate) struct StackBuf<'a, const N: usize> {
    out: &'a mut dyn core::fmt::Write,
    buf: [u8; N],
    len: usize,
}

#[cfg(feature = "format")]
impl<'a, const N: usize> StackBuf<'a, N> {
    #[inline]
    pub(crate) fn new(out: &'a mut dyn core::fmt::Write) -> Self {
        Self {
            out,
            buf: [0; N],
            len: 0,
        }
    }

    #[inline]
    fn flush(&mut self) -> core::fmt::Result {
        if self.len != 0 {
            let s = core::str::from_utf8(&self.buf[..self.len]).map_err(|_| core::fmt::Error)?;
            self.out.write_str(s)?;
            self.len = 0;
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn finish(mut self) -> core::fmt::Result {
        self.flush()
    }

    #[inline]
    pub(crate) fn push_bytes(&mut self, s: &[u8]) -> core::fmt::Result {
        if self.len + s.len() <= N {
            self.buf[self.len..self.len + s.len()].copy_from_slice(s);
            self.len += s.len();
            return Ok(());
        }
        self.flush()?;
        if s.len() <= N {
            self.buf[..s.len()].copy_from_slice(s);
            self.len = s.len();
            Ok(())
        } else {
            let text = core::str::from_utf8(s).map_err(|_| core::fmt::Error)?;
            self.out.write_str(text)
        }
    }

    #[inline]
    pub(crate) fn push_str(&mut self, s: &str) -> core::fmt::Result {
        self.push_bytes(s.as_bytes())
    }

    #[inline]
    pub(crate) fn push_byte(&mut self, b: u8) -> core::fmt::Result {
        if self.len == N {
            self.flush()?;
        }
        self.buf[self.len] = b;
        self.len += 1;
        Ok(())
    }

    #[inline]
    pub(crate) fn push_u64_dec(&mut self, mut v: u64) -> core::fmt::Result {
        let mut tmp = [0u8; 20];
        let mut i = 20;
        loop {
            i -= 1;
            tmp[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.push_bytes(&tmp[i..])
    }

    #[inline]
    pub(crate) fn push_i64_dec(&mut self, v: i64) -> core::fmt::Result {
        if v < 0 {
            self.push_byte(b'-')?;
        }
        self.push_u64_dec(v.unsigned_abs())
    }

    #[inline]
    pub(crate) fn push_u64_hex(&mut self, mut v: u64) -> core::fmt::Result {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut tmp = [0u8; 18];
        let mut i = 18;
        loop {
            i -= 1;
            tmp[i] = HEX[(v & 15) as usize];
            v >>= 4;
            if v == 0 {
                break;
            }
        }
        i -= 2;
        tmp[i] = b'0';
        tmp[i + 1] = b'x';
        self.push_bytes(&tmp[i..])
    }
}

/// Format `i` as plain text according to `syntax`.
#[cfg(feature = "format")]
pub fn format(
    i: &Instruction<'_>,
    _syntax: Syntax,
    out: &mut dyn core::fmt::Write,
) -> core::fmt::Result {
    let mut buf = StackBuf::<160>::new(out);
    let f = forms::lookup(i.profile.mode, i.code & 255).ok_or(core::fmt::Error)?;
    let mut fields = f.fields.iter().filter(|&&kind| kind != Kind::Unused);
    buf.push_str(i.mnemonic)?;
    for (slot, operand) in i.operands().iter().enumerate() {
        buf.push_str(if slot == 0 { " " } else { ", " })?;
        let kind = fields.next();
        match operand {
            Operand::Reg(r) => {
                buf.push_byte(b'R')?;
                buf.push_u64_dec(u64::from(*r))?;
            }
            Operand::Index(n) => {
                let tag = match kind {
                    Some(Kind::Upvalue | Kind::SetUpvalue) => b'U',
                    Some(Kind::Prototype) => b'P',
                    _ => b'K',
                };
                buf.push_byte(tag)?;
                buf.push_u64_dec(u64::from(*n))?;
            }
            Operand::Imm(n) => buf.push_u64_dec(*n)?,
            Operand::Signed(n) => buf.push_i64_dec(*n)?,
            Operand::Target(t) => buf.push_u64_hex(*t)?,
            Operand::Bytes(bindings) if i.profile.mode == 51 && i.code as u8 == 36 => {
                if !bindings.len().is_multiple_of(4) {
                    return Err(core::fmt::Error);
                }
                buf.push_byte(b'[')?;
                for (n, binding) in bindings.as_chunks::<4>().0.iter().enumerate() {
                    if n > 0 {
                        buf.push_str(", ")?;
                    }
                    let capture = chunk::Capture::from_word(i.profile, binding)
                        .map_err(|_| core::fmt::Error)?;
                    buf.push_byte(if capture.in_stack { b'R' } else { b'U' })?;
                    buf.push_u64_dec(u64::from(capture.index))?;
                }
                buf.push_byte(b']')?;
            }
            _ => return Err(core::fmt::Error),
        }
    }
    buf.finish()
}

/// Render `i` into a structured [`varcha_core::printing::Printer`].
#[cfg(feature = "format")]
pub fn render(
    i: &Instruction<'_>,
    out: &mut varcha_core::printing::Printer<'_, '_>,
) -> core::fmt::Result {
    use core::fmt::Write;
    out.begin(i.profile.target);
    use varcha_core::printing::Role;
    let f = forms::lookup(i.profile.mode, i.code & 255).ok_or(core::fmt::Error)?;
    let mut fields = f.fields.iter().filter(|&&kind| kind != Kind::Unused);
    out.tag(Role::Mnemonic, i.mnemonic)?;
    for (slot, operand) in i.operands().iter().enumerate() {
        out.separator(slot == 0)?;
        out.operand(slot);
        let kind = fields.next();
        match operand {
            Operand::Reg(r) => out.tag(Role::Register, format_args!("R{r}"))?,
            Operand::Index(n) => {
                let tag = match kind {
                    Some(Kind::Upvalue | Kind::SetUpvalue) => "U",
                    Some(Kind::Prototype) => "P",
                    _ => "K",
                };
                out.tag(Role::Index, format_args!("{tag}{n}"))?
            }
            Operand::Imm(n) => out.unsigned(*n)?,
            Operand::Signed(n) => out.integer(*n)?,
            Operand::Target(t) => out.address(*t, varcha_core::printing::ReferenceKind::Target)?,
            Operand::Bytes(bindings) if i.profile.mode == 51 && i.code as u8 == 36 => {
                if bindings.len() % 4 != 0 {
                    return Err(core::fmt::Error);
                }
                out.write_str("[")?;
                for (n, binding) in bindings.as_chunks::<4>().0.iter().enumerate() {
                    if n > 0 {
                        out.write_str(", ")?;
                    }
                    let capture = chunk::Capture::from_word(i.profile, binding)
                        .map_err(|_| core::fmt::Error)?;
                    let tag = if capture.in_stack { 'R' } else { 'U' };
                    out.tag(
                        if capture.in_stack {
                            Role::Register
                        } else {
                            Role::Index
                        },
                        format_args!("{tag}{}", capture.index),
                    )?;
                }
                out.write_str("]")?;
            }
            _ => return Err(core::fmt::Error),
        }
    }
    Ok(())
}
